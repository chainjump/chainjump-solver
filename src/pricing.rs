//! Exact autonomous bid calculation from public ETH/USD and XMR/USD markets.

use std::{collections::BTreeMap, time::Duration};

use alloy::primitives::U256;
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde::Deserialize;

use crate::config::PricingConfig;

const KRAKEN_TICKER_URL: &str =
    "https://api.kraken.com/0/public/Ticker?pair=ETHUSD%2CXMRUSD&assetVersion=1";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const PRICE_SCALE: u128 = 100_000_000;
const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
const ATOMIC_PER_XMR: u128 = 1_000_000_000_000;
const DISCOUNT_NUMERATOR: u128 = 99;
const DISCOUNT_DENOMINATOR: u128 = 100;
pub const FIXED_BID_RESERVE_ATOMIC: u64 = 3_000_000_000;

/// One coherent public market snapshot. The executable side is deliberate:
/// ETH is valued at the best bid and XMR at the best ask.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FiatQuote {
    pub eth_usd_bid: String,
    pub xmr_usd_ask: String,
    eth_usd_bid_scaled: u128,
    xmr_usd_ask_scaled: u128,
}

#[derive(Clone)]
pub struct PriceOracle {
    client: Client,
}

impl PriceOracle {
    pub fn new(config: &PricingConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_seconds))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building fiat price client")?;
        Ok(Self { client })
    }

    pub async fn quote(&self) -> Result<FiatQuote> {
        let response = self
            .client
            .get(KRAKEN_TICKER_URL)
            .send()
            .await
            .context("requesting Kraken ETH/XMR fiat tickers")?;
        let status = response.status();
        let mut response = response;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .context("reading Kraken ticker response")?
        {
            ensure!(
                body.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BYTES,
                "Kraken ticker response exceeds {MAX_RESPONSE_BYTES} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        ensure!(status.is_success(), "Kraken ticker HTTP failure {status}");
        parse_kraken_quote(&body)
    }
}

impl FiatQuote {
    /// Apply exactly: principal * (ETH fiat / XMR fiat) * 99% - 0.003 XMR.
    /// The result is floored once, in atomic XMR, without floating point.
    pub fn bid_xmr_atomic(&self, eth_principal_wei: U256) -> Result<u64> {
        ensure!(!eth_principal_wei.is_zero(), "ETH principal is zero");
        let numerator = eth_principal_wei
            .checked_mul(U256::from(self.eth_usd_bid_scaled))
            .and_then(|value| value.checked_mul(U256::from(ATOMIC_PER_XMR)))
            .and_then(|value| value.checked_mul(U256::from(DISCOUNT_NUMERATOR)))
            .context("fiat bid numerator overflows uint256")?;
        let denominator = U256::from(self.xmr_usd_ask_scaled)
            .checked_mul(U256::from(WEI_PER_ETH))
            .and_then(|value| value.checked_mul(U256::from(DISCOUNT_DENOMINATOR)))
            .context("fiat bid denominator overflows uint256")?;
        let discounted = numerator / denominator;
        ensure!(
            discounted > U256::from(FIXED_BID_RESERVE_ATOMIC),
            "fiat-derived bid does not cover the fixed 0.003 XMR reserve"
        );
        u64::try_from(discounted - U256::from(FIXED_BID_RESERVE_ATOMIC))
            .context("fiat-derived bid exceeds the protocol uint64 amount domain")
    }

    /// Conservative ETH cost of one atomic XMR, rounded up so economic policy
    /// never understates the XMR side of the swap.
    pub fn wei_per_atomic_xmr(&self) -> Result<u128> {
        let numerator = U256::from(self.xmr_usd_ask_scaled)
            .checked_mul(U256::from(WEI_PER_ETH))
            .context("XMR/ETH conversion numerator overflows uint256")?;
        let denominator = U256::from(self.eth_usd_bid_scaled)
            .checked_mul(U256::from(ATOMIC_PER_XMR))
            .context("XMR/ETH conversion denominator overflows uint256")?;
        let rounded = numerator
            .checked_add(denominator - U256::from(1))
            .context("XMR/ETH rounded conversion overflows uint256")?
            / denominator;
        u128::try_from(rounded).context("XMR/ETH conversion exceeds u128")
    }
}

#[derive(Deserialize)]
struct KrakenResponse {
    error: Vec<String>,
    result: BTreeMap<String, KrakenTicker>,
}

#[derive(Deserialize)]
struct KrakenTicker {
    a: Vec<String>,
    b: Vec<String>,
}

fn parse_kraken_quote(body: &[u8]) -> Result<FiatQuote> {
    let response: KrakenResponse =
        serde_json::from_slice(body).context("decoding Kraken ticker response")?;
    ensure!(
        response.error.is_empty(),
        "Kraken ticker error: {}",
        response.error.join(", ")
    );
    ensure!(
        response.result.len() == 2,
        "Kraken did not return exactly ETH/USD and XMR/USD"
    );
    let eth = response
        .result
        .get("ETH/USD")
        .context("Kraken response omitted ETH/USD")?;
    let xmr = response
        .result
        .get("XMR/USD")
        .context("Kraken response omitted XMR/USD")?;
    let eth_usd_bid = eth.b.first().context("Kraken ETH/USD bid is missing")?;
    let xmr_usd_ask = xmr.a.first().context("Kraken XMR/USD ask is missing")?;
    Ok(FiatQuote {
        eth_usd_bid: eth_usd_bid.clone(),
        xmr_usd_ask: xmr_usd_ask.clone(),
        eth_usd_bid_scaled: parse_decimal_price(eth_usd_bid)?,
        xmr_usd_ask_scaled: parse_decimal_price(xmr_usd_ask)?,
    })
}

fn parse_decimal_price(value: &str) -> Result<u128> {
    ensure!(!value.is_empty(), "fiat price is empty");
    ensure!(
        !value.starts_with(['+', '-']) && !value.contains(['e', 'E']),
        "fiat price must be an unsigned plain decimal"
    );
    let mut parts = value.split('.');
    let integer = parts.next().expect("split always has one part");
    let fraction = parts.next().unwrap_or("");
    ensure!(parts.next().is_none(), "fiat price has multiple decimals");
    ensure!(
        !integer.is_empty()
            && integer.bytes().all(|byte| byte.is_ascii_digit())
            && fraction.bytes().all(|byte| byte.is_ascii_digit()),
        "fiat price contains non-decimal characters"
    );
    ensure!(fraction.len() <= 8, "fiat price has more than 8 decimals");
    let whole = integer.parse::<u128>().context("fiat price is too large")?;
    let mut fractional = if fraction.is_empty() {
        0
    } else {
        fraction
            .parse::<u128>()
            .context("fiat price fraction is too large")?
    };
    for _ in fraction.len()..8 {
        fractional = fractional.checked_mul(10).context("fiat price overflow")?;
    }
    let scaled = whole
        .checked_mul(PRICE_SCALE)
        .and_then(|value| value.checked_add(fractional))
        .context("fiat price overflow")?;
    ensure!(scaled != 0, "fiat price is zero");
    Ok(scaled)
}

#[cfg(test)]
mod tests {
    use alloy::primitives::U256;

    use super::{FiatQuote, parse_decimal_price, parse_kraken_quote};

    fn quote(eth: &str, xmr: &str) -> FiatQuote {
        FiatQuote {
            eth_usd_bid: eth.to_owned(),
            xmr_usd_ask: xmr.to_owned(),
            eth_usd_bid_scaled: parse_decimal_price(eth).unwrap(),
            xmr_usd_ask_scaled: parse_decimal_price(xmr).unwrap(),
        }
    }

    #[test]
    fn bid_formula_is_exact_in_atomic_xmr() {
        let one_eth = U256::from(1_000_000_000_000_000_000_u128);
        assert_eq!(
            quote("3000", "150").bid_xmr_atomic(one_eth).unwrap(),
            19_797_000_000_000
        );
        assert_eq!(
            quote("3000", "150")
                .bid_xmr_atomic(one_eth / U256::from(10))
                .unwrap(),
            1_977_000_000_000
        );
        assert_eq!(quote("3000", "150").wei_per_atomic_xmr().unwrap(), 50_000);
        assert_eq!(
            quote("1907.29", "365.91").wei_per_atomic_xmr().unwrap(),
            191_849
        );
    }

    #[test]
    fn parses_only_positive_plain_prices() {
        assert_eq!(parse_decimal_price("123.45").unwrap(), 12_345_000_000);
        assert!(parse_decimal_price("0").is_err());
        assert!(parse_decimal_price("1e2").is_err());
        assert!(parse_decimal_price("1.123456789").is_err());
    }

    #[test]
    fn parses_canonical_asset_version_response() {
        let body = br#"{
          "error": [],
          "result": {
            "ETH/USD": {"a":["3001","1","1"],"b":["3000","1","1"]},
            "XMR/USD": {"a":["150","1","1"],"b":["149","1","1"]}
          }
        }"#;
        let parsed = parse_kraken_quote(body).unwrap();
        assert_eq!(parsed.eth_usd_bid, "3000");
        assert_eq!(parsed.xmr_usd_ask, "150");
    }
}
