//! Exact autonomous bid calculation from independently guarded public markets.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy::primitives::U256;
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};

use crate::config::PricingConfig;

const BINANCE_ETH_TICKER_URL: &str =
    "https://data-api.binance.vision/api/v3/ticker/24hr?symbol=ETHUSDT";
// The v1 quote includes the exchange timestamp and exact decimal bid/ask strings.
const BITFINEX_XMR_TICKER_URL: &str = "https://api.bitfinex.com/v1/pubticker/xmrust";
const KRAKEN_TICKER_URL: &str =
    "https://api.kraken.com/0/public/Ticker?pair=ETHUSD%2CXMRUSD&assetVersion=1";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const PRICE_SCALE: u128 = 100_000_000;
const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
const ATOMIC_PER_XMR: u128 = 1_000_000_000_000;
const MAX_PROVIDER_RATIO_DIVERGENCE_PERCENT: u128 = 2;
const TWAP_CANDLES: usize = 60;
const TWAP_CANDLE_SECONDS: u64 = 60;
const TWAP_WINDOW_SECONDS: u64 = TWAP_CANDLES as u64 * TWAP_CANDLE_SECONDS;
const MAX_TICKER_AGE_SECONDS: u64 = 60;
const MAX_TICKER_FUTURE_SKEW_SECONDS: u64 = 30;
pub const MAX_QUOTE_AGE_SECONDS: u64 = 60;

/// Economic undersize is an admission policy decision, not an oracle failure.
/// The runner suppresses it for the auction only when evaluated against the
/// candidate's revalidated discovery snapshot and a healthy market quote.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum UndersizedIntent {
    #[error("fiat-derived bid does not cover the configured fixed XMR subtraction")]
    FixedSubtraction,
    #[error("principal does not cover configured fixed costs and profit")]
    FixedCosts,
    #[error("bid does not satisfy configured ETH cost and minimum-profit policy")]
    MinimumProfit,
}

/// XMR per ETH from two independently validated ratios. Both USDT prices
/// are divided before averaging with Kraken's USD-based ratio.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FiatQuote {
    pub binance_eth_usdt_bid: String,
    pub bitfinex_xmr_usdt_ask: String,
    pub kraken_eth_usd_bid: String,
    pub kraken_xmr_usd_ask: String,
    pub binance_eth_usdt_twap: String,
    pub bitfinex_xmr_usdt_twap: String,
    pub kraken_eth_usd_twap: String,
    pub kraken_xmr_usd_twap: String,
    pub observed_at_unix_seconds: u64,
    binance_eth_bid_scaled: u128,
    bitfinex_xmr_ask_scaled: u128,
    kraken_eth_bid_scaled: u128,
    kraken_xmr_ask_scaled: u128,
}

#[derive(Clone)]
pub struct PriceOracle {
    client: Client,
    cache_seconds: u64,
    cache: Arc<Mutex<Option<FiatQuote>>>,
}

impl PriceOracle {
    pub fn new(config: &PricingConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_seconds))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building fiat price client")?;
        Ok(Self {
            client,
            cache_seconds: config.refresh_seconds,
            cache: Arc::new(Mutex::new(None)),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_test_quote(config: &PricingConfig, eth: &str, xmr: &str) -> Self {
        let mut quote = tests::quote(eth, xmr, eth, xmr);
        quote.observed_at_unix_seconds = unix_time().unwrap();
        Self {
            cache: Arc::new(Mutex::new(Some(quote))),
            ..Self::new(config).unwrap()
        }
    }

    /// Return a recent fully healthy snapshot. The lock intentionally covers
    /// refresh so concurrent intent workers share the same exchange requests.
    /// An unsuccessful refresh is never replaced with a stale cached quote.
    pub async fn quote(&self) -> Result<FiatQuote> {
        let mut cache = self.cache.lock().await;
        let now = unix_time()?;
        if let Some(quote) = cache.as_ref()
            && now >= quote.observed_at_unix_seconds
            && now - quote.observed_at_unix_seconds < self.cache_seconds
        {
            tracing::debug!(
                event = "price_quote_cache_hit",
                quote.observed_at = quote.observed_at_unix_seconds,
                quote.age_seconds = now - quote.observed_at_unix_seconds,
                cache_seconds = self.cache_seconds,
                "using recent fully validated fiat quote"
            );
            return Ok(quote.clone());
        }
        tracing::debug!(
            event = "price_quote_refresh_started",
            previous_quote_observed_at = cache.as_ref().map(|quote| quote.observed_at_unix_seconds),
            requested_at = now,
            "refreshing fiat market snapshot"
        );
        *cache = None;
        let quote = self.fetch_quote(now).await?;
        *cache = Some(quote.clone());
        Ok(quote)
    }

    /// Hold the latest healthy snapshot through local bid persistence. Never wait
    /// for an exchange request while holding the shared Ethereum signer.
    pub(crate) fn signing_quote(&self) -> Result<MappedMutexGuard<'_, FiatQuote>> {
        let cache = self
            .cache
            .try_lock()
            .context("market pricing is being refreshed")?;
        let quote = MutexGuard::try_map(cache, Option::as_mut)
            .map_err(|_| anyhow::anyhow!("no healthy combined market quote for bid signing"))?;
        quote.ensure_fresh()?;
        Ok(quote)
    }

    async fn fetch_quote(&self, requested_at: u64) -> Result<FiatQuote> {
        let started = Instant::now();
        let window_end = requested_at - requested_at % TWAP_CANDLE_SECONDS;
        let window_start = window_end
            .checked_sub(TWAP_WINDOW_SECONDS)
            .context("system clock predates the pricing TWAP window")?;
        tracing::debug!(
            event = "price_market_requests_started",
            requested_at,
            twap.window_start = window_start,
            twap.window_end = window_end,
            twap.candle_count = TWAP_CANDLES,
            request.count = 7,
            "requesting independent ticker and one-hour candle data"
        );
        let start_ms = window_start
            .checked_mul(1_000)
            .context("candle start overflows milliseconds")?;
        let end_ms = window_end
            .checked_mul(1_000)
            .context("candle end overflows milliseconds")?
            - 1;
        let binance_eth_candles = format!(
            "https://data-api.binance.vision/api/v3/klines?symbol=ETHUSDT&interval=1m&startTime={start_ms}&endTime={end_ms}&limit={TWAP_CANDLES}"
        );
        let bitfinex_xmr_candles = format!(
            "https://api-pub.bitfinex.com/v2/candles/trade:1m:tXMRUST/hist?start={start_ms}&end={end_ms}&limit={TWAP_CANDLES}&sort=1"
        );
        let kraken_eth_candles = format!(
            "https://api.kraken.com/0/public/OHLC?pair=ETHUSD&interval=1&since={window_start}&assetVersion=1"
        );
        let kraken_xmr_candles = format!(
            "https://api.kraken.com/0/public/OHLC?pair=XMRUSD&interval=1&since={window_start}&assetVersion=1"
        );

        let (
            binance_eth_ticker,
            bitfinex_xmr_ticker,
            binance_eth_ohlc,
            bitfinex_xmr_ohlc,
            kraken_ticker,
            kraken_eth_ohlc,
            kraken_xmr_ohlc,
        ) = tokio::try_join!(
            self.get(BINANCE_ETH_TICKER_URL, "Binance ETH/USDT ticker"),
            self.get(BITFINEX_XMR_TICKER_URL, "Bitfinex XMR/USDT ticker"),
            self.get(&binance_eth_candles, "Binance ETH/USDT candles"),
            self.get(&bitfinex_xmr_candles, "Bitfinex XMR/USDT candles"),
            self.get(KRAKEN_TICKER_URL, "Kraken ETH/XMR tickers"),
            self.get(&kraken_eth_candles, "Kraken ETH/USD candles"),
            self.get(&kraken_xmr_candles, "Kraken XMR/USD candles"),
        )?;

        let completed_at = unix_time()?;
        let binance_eth = parse_binance_ticker(&binance_eth_ticker, completed_at)?;
        let bitfinex_xmr = parse_bitfinex_ticker(&bitfinex_xmr_ticker, completed_at)?;
        let kraken = parse_kraken_ticker(&kraken_ticker)?;
        let binance_eth_twap = one_hour_twap(
            parse_binance_candles(&binance_eth_ohlc)?,
            window_start,
            "Binance ETH/USDT",
        )?;
        let bitfinex_xmr_twap = one_hour_twap(
            parse_bitfinex_candles(&bitfinex_xmr_ohlc)?,
            window_start,
            "Bitfinex XMR/USDT",
        )?;
        let kraken_eth_twap = one_hour_twap(
            parse_kraken_candles(&kraken_eth_ohlc, "ETH/USD", window_start, window_end)?,
            window_start,
            "Kraken ETH/USD",
        )?;
        let kraken_xmr_twap = one_hour_twap(
            parse_kraken_candles(&kraken_xmr_ohlc, "XMR/USD", window_start, window_end)?,
            window_start,
            "Kraken XMR/USD",
        )?;

        ensure_within_twap(
            "Binance ETH/USDT bid",
            binance_eth.bid_scaled,
            binance_eth_twap,
        )?;
        ensure_within_twap(
            "Bitfinex XMR/USDT ask",
            bitfinex_xmr.ask_scaled,
            bitfinex_xmr_twap,
        )?;
        ensure_within_twap("Kraken ETH/USD bid", kraken.eth_bid_scaled, kraken_eth_twap)?;
        ensure_within_twap("Kraken XMR/USD ask", kraken.xmr_ask_scaled, kraken_xmr_twap)?;
        ensure_ratio_within_twap(
            "Binance/Bitfinex executable ratio",
            binance_eth.bid_scaled,
            bitfinex_xmr.ask_scaled,
            binance_eth_twap,
            bitfinex_xmr_twap,
        )?;
        ensure_ratio_within_twap(
            "Kraken ETH/XMR executable ratio",
            kraken.eth_bid_scaled,
            kraken.xmr_ask_scaled,
            kraken_eth_twap,
            kraken_xmr_twap,
        )?;
        ensure_provider_ratios_agree(
            binance_eth.bid_scaled,
            bitfinex_xmr.ask_scaled,
            kraken.eth_bid_scaled,
            kraken.xmr_ask_scaled,
        )?;

        let quote = FiatQuote {
            binance_eth_usdt_bid: binance_eth.bid,
            bitfinex_xmr_usdt_ask: bitfinex_xmr.ask,
            kraken_eth_usd_bid: kraken.eth_bid,
            kraken_xmr_usd_ask: kraken.xmr_ask,
            binance_eth_usdt_twap: format_scaled_price(binance_eth_twap),
            bitfinex_xmr_usdt_twap: format_scaled_price(bitfinex_xmr_twap),
            kraken_eth_usd_twap: format_scaled_price(kraken_eth_twap),
            kraken_xmr_usd_twap: format_scaled_price(kraken_xmr_twap),
            observed_at_unix_seconds: completed_at,
            binance_eth_bid_scaled: binance_eth.bid_scaled,
            bitfinex_xmr_ask_scaled: bitfinex_xmr.ask_scaled,
            kraken_eth_bid_scaled: kraken.eth_bid_scaled,
            kraken_xmr_ask_scaled: kraken.xmr_ask_scaled,
        };
        tracing::info!(
            event = "price_quote_validated",
            quote.observed_at = quote.observed_at_unix_seconds,
            binance.eth_usdt_bid = quote.binance_eth_usdt_bid,
            bitfinex.xmr_usdt_ask = quote.bitfinex_xmr_usdt_ask,
            binance.eth_usdt_twap = quote.binance_eth_usdt_twap,
            bitfinex.xmr_usdt_twap = quote.bitfinex_xmr_usdt_twap,
            kraken.eth_usd_bid = quote.kraken_eth_usd_bid,
            kraken.xmr_usd_ask = quote.kraken_xmr_usd_ask,
            kraken.eth_usd_twap = quote.kraken_eth_usd_twap,
            kraken.xmr_usd_twap = quote.kraken_xmr_usd_twap,
            provider_ratio_maximum_divergence_percent = MAX_PROVIDER_RATIO_DIVERGENCE_PERCENT,
            elapsed_ms = started.elapsed().as_millis(),
            "validated complete independent fiat quote"
        );
        Ok(quote)
    }

    async fn get(&self, url: &str, description: &str) -> Result<Vec<u8>> {
        let started = Instant::now();
        tracing::debug!(
            event = "price_http_request_started",
            request.description = description,
            "requesting public market data"
        );
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("requesting {description}"))?;
        let status = response.status();
        let mut response = response;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("reading {description} response"))?
        {
            ensure!(
                body.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BYTES,
                "{description} response exceeds {MAX_RESPONSE_BYTES} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        tracing::debug!(
            event = "price_http_request_completed",
            request.description = description,
            response.http_status = status.as_u16(),
            response.bytes = body.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "received bounded public market response"
        );
        ensure!(status.is_success(), "{description} HTTP failure {status}");
        Ok(body)
    }
}

impl FiatQuote {
    /// Apply exactly: principal * mean XMR-per-ETH ratio * the
    /// configured multiplier - the configured fixed XMR subtraction. The
    /// result is floored once in atomic XMR.
    pub fn bid_xmr_atomic(&self, config: &PricingConfig, eth_principal_wei: U256) -> Result<u64> {
        ensure!(!eth_principal_wei.is_zero(), "ETH principal is zero");
        let (ratio_numerator, ratio_denominator) = self.weighted_ratio()?;
        let (multiplier_numerator, multiplier_denominator) = config.bid_price_multiplier_ratio()?;
        let fixed_subtraction = config.bid_fixed_subtraction_atomic()?;
        let numerator = eth_principal_wei
            .checked_mul(ratio_numerator)
            .and_then(|value| value.checked_mul(U256::from(ATOMIC_PER_XMR)))
            .and_then(|value| value.checked_mul(U256::from(multiplier_numerator)))
            .context("fiat bid numerator overflows uint256")?;
        let denominator = ratio_denominator
            .checked_mul(U256::from(WEI_PER_ETH))
            .and_then(|value| value.checked_mul(U256::from(multiplier_denominator)))
            .context("fiat bid denominator overflows uint256")?;
        let discounted = numerator / denominator;
        ensure!(
            discounted > U256::from(fixed_subtraction),
            UndersizedIntent::FixedSubtraction
        );
        let bid = u64::try_from(discounted - U256::from(fixed_subtraction))
            .context("fiat-derived bid exceeds the protocol uint64 amount domain")?;
        tracing::debug!(
            event = "fiat_bid_calculated",
            principal.wei = %eth_principal_wei,
            weighted_ratio.numerator = %ratio_numerator,
            weighted_ratio.denominator = %ratio_denominator,
            multiplier.numerator = %multiplier_numerator,
            multiplier.denominator = %multiplier_denominator,
            discounted.xmr_atomic = %discounted,
            fixed_subtraction.xmr_atomic = fixed_subtraction,
            bid.xmr_atomic = bid,
            "calculated exact autonomous bid with fixed XMR subtraction"
        );
        Ok(bid)
    }

    /// Conservative ETH cost of one atomic XMR, rounded up so economic policy
    /// never understates the XMR side of the swap.
    pub fn wei_per_atomic_xmr(&self) -> Result<u128> {
        let (ratio_numerator, ratio_denominator) = self.weighted_ratio()?;
        let numerator = ratio_denominator
            .checked_mul(U256::from(WEI_PER_ETH))
            .context("XMR/ETH conversion numerator overflows uint256")?;
        let denominator = ratio_numerator
            .checked_mul(U256::from(ATOMIC_PER_XMR))
            .context("XMR/ETH conversion denominator overflows uint256")?;
        let rounded = numerator
            .checked_add(denominator - U256::from(1))
            .context("XMR/ETH rounded conversion overflows uint256")?
            / denominator;
        let wei_per_atomic = u128::try_from(rounded).context("XMR/ETH conversion exceeds u128")?;
        tracing::debug!(
            event = "xmr_eth_conversion_calculated",
            wei_per_atomic_xmr = %wei_per_atomic,
            "calculated conservative rounded-up XMR valuation"
        );
        Ok(wei_per_atomic)
    }

    pub fn ensure_fresh(&self) -> Result<()> {
        let now = unix_time()?;
        ensure!(
            now >= self.observed_at_unix_seconds,
            "fiat quote timestamp is in the future"
        );
        ensure!(
            now - self.observed_at_unix_seconds <= MAX_QUOTE_AGE_SECONDS,
            "fiat quote is older than {MAX_QUOTE_AGE_SECONDS} seconds"
        );
        tracing::debug!(
            event = "price_quote_freshness_validated",
            quote.observed_at = self.observed_at_unix_seconds,
            quote.age_seconds = now - self.observed_at_unix_seconds,
            maximum_age_seconds = MAX_QUOTE_AGE_SECONDS,
            "validated fiat quote freshness"
        );
        Ok(())
    }

    fn weighted_ratio(&self) -> Result<(U256, U256)> {
        ensure_provider_ratios_agree(
            self.binance_eth_bid_scaled,
            self.bitfinex_xmr_ask_scaled,
            self.kraken_eth_bid_scaled,
            self.kraken_xmr_ask_scaled,
        )?;
        // (Binance bid / Bitfinex ask + Kraken bid / Kraken ask) / 2.
        let usdt = U256::from(self.binance_eth_bid_scaled)
            .checked_mul(U256::from(self.kraken_xmr_ask_scaled))
            .context("USDT ratio cross-product overflows uint256")?;
        let kraken = U256::from(self.kraken_eth_bid_scaled)
            .checked_mul(U256::from(self.bitfinex_xmr_ask_scaled))
            .context("Kraken ratio cross-product overflows uint256")?;
        let numerator = usdt
            .checked_add(kraken)
            .context("weighted price ratio overflows uint256")?;
        let denominator = U256::from(self.bitfinex_xmr_ask_scaled)
            .checked_mul(U256::from(self.kraken_xmr_ask_scaled))
            .and_then(|value| value.checked_mul(U256::from(2)))
            .context("weighted price denominator overflows uint256")?;
        Ok((numerator, denominator))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BinanceTicker {
    symbol: String,
    bid_price: String,
    ask_price: String,
    close_time: u64,
}

#[derive(Deserialize)]
struct BitfinexTicker {
    bid: String,
    ask: String,
    timestamp: String,
}

struct BookTicker {
    bid: String,
    ask: String,
    bid_scaled: u128,
    ask_scaled: u128,
}

#[derive(Deserialize)]
struct KrakenTickerResponse {
    error: Vec<String>,
    result: BTreeMap<String, KrakenTickerData>,
}

#[derive(Deserialize)]
struct KrakenTickerData {
    a: Vec<String>,
    b: Vec<String>,
}

struct KrakenTicker {
    eth_bid: String,
    xmr_ask: String,
    eth_bid_scaled: u128,
    xmr_ask_scaled: u128,
}

#[derive(Deserialize)]
struct KrakenOhlcResponse {
    error: Vec<String>,
    result: BTreeMap<String, Value>,
}

#[derive(Clone, Debug)]
struct Candle {
    timestamp: u64,
    open: u128,
    high: u128,
    low: u128,
    close: u128,
}

fn parse_binance_ticker(body: &[u8], now: u64) -> Result<BookTicker> {
    let ticker: BinanceTicker =
        serde_json::from_slice(body).context("decoding Binance ETH/USDT ticker")?;
    ensure!(
        ticker.symbol == "ETHUSDT",
        "unexpected Binance ticker symbol"
    );
    validated_ticker(
        "Binance ETH/USDT",
        ticker.bid_price,
        ticker.ask_price,
        ticker.close_time / 1_000,
        now,
    )
}

fn parse_bitfinex_ticker(body: &[u8], now: u64) -> Result<BookTicker> {
    let ticker: BitfinexTicker =
        serde_json::from_slice(body).context("decoding Bitfinex XMR/USDT ticker")?;
    let (seconds, fraction) = ticker
        .timestamp
        .split_once('.')
        .unwrap_or((&ticker.timestamp, "0"));
    ensure!(
        !seconds.is_empty()
            && seconds.bytes().all(|b| b.is_ascii_digit())
            && !fraction.is_empty()
            && fraction.bytes().all(|b| b.is_ascii_digit()),
        "invalid Bitfinex ticker timestamp"
    );
    let timestamp = seconds.parse().context("Bitfinex timestamp exceeds u64")?;
    validated_ticker("Bitfinex XMR/USDT", ticker.bid, ticker.ask, timestamp, now)
}

fn validated_ticker(
    market: &str,
    bid: String,
    ask: String,
    timestamp: u64,
    now: u64,
) -> Result<BookTicker> {
    ensure!(
        timestamp <= now.saturating_add(MAX_TICKER_FUTURE_SKEW_SECONDS),
        "{market} ticker timestamp is too far in the future"
    );
    ensure!(
        now.saturating_sub(timestamp) <= MAX_TICKER_AGE_SECONDS,
        "{market} ticker is stale"
    );
    let bid_scaled = parse_decimal_price(&bid)?;
    let ask_scaled = parse_decimal_price(&ask)?;
    ensure!(
        bid_scaled <= ask_scaled,
        "{market} ticker has a crossed market"
    );
    Ok(BookTicker {
        bid,
        ask,
        bid_scaled,
        ask_scaled,
    })
}

fn parse_kraken_ticker(body: &[u8]) -> Result<KrakenTicker> {
    let response: KrakenTickerResponse =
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
    ensure!(
        eth.a.len() == 3 && eth.b.len() == 3 && xmr.a.len() == 3 && xmr.b.len() == 3,
        "Kraken ticker has the wrong bid/ask tuple shape"
    );
    let eth_bid = eth.b[0].clone();
    let eth_ask_scaled = parse_decimal_price(&eth.a[0])?;
    let eth_bid_scaled = parse_decimal_price(&eth_bid)?;
    let xmr_ask = xmr.a[0].clone();
    let xmr_ask_scaled = parse_decimal_price(&xmr_ask)?;
    let xmr_bid_scaled = parse_decimal_price(&xmr.b[0])?;
    ensure!(
        eth_bid_scaled <= eth_ask_scaled && xmr_bid_scaled <= xmr_ask_scaled,
        "Kraken ticker has a crossed market"
    );
    Ok(KrakenTicker {
        eth_bid_scaled,
        xmr_ask_scaled,
        eth_bid,
        xmr_ask,
    })
}

fn parse_binance_candles(body: &[u8]) -> Result<Vec<Candle>> {
    let rows: Vec<[Value; 12]> =
        serde_json::from_slice(body).context("decoding Binance ETH/USDT candles")?;
    rows.into_iter()
        .map(|row| {
            let open_ms = row[0]
                .as_u64()
                .context("invalid Binance candle open time")?;
            let close_ms = row[6]
                .as_u64()
                .context("invalid Binance candle close time")?;
            ensure!(
                open_ms.checked_add(59_999) == Some(close_ms),
                "Binance candle is not one minute long"
            );
            Ok(Candle {
                timestamp: candle_minute(open_ms, "Binance ETH/USDT")?,
                open: parse_json_price(&row[1], "Binance ETH/USDT")?,
                high: parse_json_price(&row[2], "Binance ETH/USDT")?,
                low: parse_json_price(&row[3], "Binance ETH/USDT")?,
                close: parse_json_price(&row[4], "Binance ETH/USDT")?,
            })
        })
        .collect()
}

fn parse_bitfinex_candles(body: &[u8]) -> Result<Vec<Candle>> {
    // Bitfinex sends decimal prices as JSON numbers. Keep the exact decimal text.
    let rows: Vec<[&RawValue; 6]> =
        serde_json::from_slice(body).context("decoding Bitfinex XMR/USDT candles")?;
    rows.into_iter()
        .map(|[mts, open, close, high, low, _volume]| {
            let open_ms = mts
                .get()
                .parse::<u64>()
                .context("invalid Bitfinex candle open time")?;
            Ok(Candle {
                timestamp: candle_minute(open_ms, "Bitfinex XMR/USDT")?,
                open: parse_decimal_price(open.get())?,
                high: parse_decimal_price(high.get())?,
                low: parse_decimal_price(low.get())?,
                close: parse_decimal_price(close.get())?,
            })
        })
        .collect()
}

fn candle_minute(open_ms: u64, market: &str) -> Result<u64> {
    ensure!(
        open_ms.is_multiple_of(TWAP_CANDLE_SECONDS * 1_000),
        "{market} candle time is off the minute boundary"
    );
    Ok(open_ms / 1_000)
}

fn parse_kraken_candles(
    body: &[u8],
    market: &str,
    window_start: u64,
    window_end: u64,
) -> Result<Vec<Candle>> {
    let mut response: KrakenOhlcResponse = serde_json::from_slice(body)
        .with_context(|| format!("decoding Kraken {market} candles"))?;
    ensure!(
        response.error.is_empty(),
        "Kraken {market} OHLC error: {}",
        response.error.join(", ")
    );
    let last = response
        .result
        .remove("last")
        .and_then(|value| value.as_u64())
        .context("Kraken OHLC response omitted the last committed timestamp")?;
    ensure!(
        (window_end.saturating_sub(TWAP_CANDLE_SECONDS)..=window_end).contains(&last),
        "Kraken {market} OHLC data is stale or future-dated"
    );
    let entries = response
        .result
        .remove(market)
        .and_then(|value| value.as_array().cloned())
        .with_context(|| format!("Kraken OHLC response omitted {market}"))?;
    ensure!(
        response.result.is_empty(),
        "Kraken {market} OHLC response contains unexpected markets"
    );
    let mut candles = Vec::new();
    for entry in entries {
        let values = entry
            .as_array()
            .with_context(|| format!("Kraken {market} candle is not an array"))?;
        ensure!(
            values.len() == 8,
            "Kraken {market} candle has the wrong shape"
        );
        let timestamp = values[0]
            .as_u64()
            .with_context(|| format!("Kraken {market} candle timestamp is invalid"))?;
        let candle = Candle {
            timestamp,
            open: parse_json_price(&values[1], market)?,
            high: parse_json_price(&values[2], market)?,
            low: parse_json_price(&values[3], market)?,
            close: parse_json_price(&values[4], market)?,
        };
        if (window_start..window_end).contains(&timestamp) {
            candles.push(candle);
        }
    }
    Ok(candles)
}

fn one_hour_twap(mut candles: Vec<Candle>, window_start: u64, market: &str) -> Result<u128> {
    ensure!(
        candles.len() == TWAP_CANDLES,
        "{market} TWAP requires {TWAP_CANDLES} completed one-minute candles, received {}",
        candles.len()
    );
    candles.sort_by_key(|candle| candle.timestamp);
    let mut sum = U256::ZERO;
    for (index, candle) in candles.into_iter().enumerate() {
        let expected = window_start
            .checked_add(index as u64 * TWAP_CANDLE_SECONDS)
            .context("TWAP candle timestamp overflow")?;
        ensure!(
            candle.timestamp == expected,
            "{market} TWAP has a missing or duplicate minute at {expected}"
        );
        ensure!(
            candle.low <= candle.open
                && candle.low <= candle.close
                && candle.high >= candle.open
                && candle.high >= candle.close
                && candle.low <= candle.high,
            "{market} candle OHLC bounds are inconsistent"
        );
        for price in [candle.open, candle.high, candle.low, candle.close] {
            sum = sum
                .checked_add(U256::from(price))
                .context("TWAP price sum overflows uint256")?;
        }
    }
    let divisor = U256::from(TWAP_CANDLES as u64 * 4);
    u128::try_from(sum / divisor).context("TWAP price exceeds u128")
}

fn ensure_within_twap(description: &str, spot: u128, twap: u128) -> Result<()> {
    let difference = spot.abs_diff(twap);
    ensure!(
        U256::from(difference)
            .checked_mul(U256::from(10))
            .context("TWAP deviation calculation overflows uint256")?
            <= U256::from(twap),
        "{description} deviates from its one-hour TWAP by more than 10%"
    );
    Ok(())
}

/// Compare two positive rational prices without rounding. Checking the ratio
/// as well as its component markets prevents opposite in-bound leg moves from
/// combining into an out-of-bound ETH/XMR rate.
fn ensure_ratio_within_twap(
    description: &str,
    spot_numerator: u128,
    spot_denominator: u128,
    twap_numerator: u128,
    twap_denominator: u128,
) -> Result<()> {
    let spot_cross = U256::from(spot_numerator)
        .checked_mul(U256::from(twap_denominator))
        .context("spot ratio comparison overflows uint256")?;
    let twap_cross = U256::from(twap_numerator)
        .checked_mul(U256::from(spot_denominator))
        .context("TWAP ratio comparison overflows uint256")?;
    let difference = if spot_cross >= twap_cross {
        spot_cross - twap_cross
    } else {
        twap_cross - spot_cross
    };
    ensure!(
        difference
            .checked_mul(U256::from(10))
            .context("ratio TWAP deviation calculation overflows uint256")?
            <= twap_cross,
        "{description} deviates from its one-hour TWAP ratio by more than 10%"
    );
    Ok(())
}

/// Compare the two positive XMR-per-ETH ratios symmetrically and
/// without rounding. Exactly 2% above the lower ratio is accepted.
fn ensure_provider_ratios_agree(
    binance_eth_bid: u128,
    bitfinex_xmr_ask: u128,
    kraken_eth_bid: u128,
    kraken_xmr_ask: u128,
) -> Result<()> {
    ensure!(
        binance_eth_bid != 0 && bitfinex_xmr_ask != 0 && kraken_eth_bid != 0 && kraken_xmr_ask != 0,
        "provider ratio contains a zero price"
    );
    let usdt_cross = U256::from(binance_eth_bid)
        .checked_mul(U256::from(kraken_xmr_ask))
        .context("USDT ratio comparison overflows uint256")?;
    let kraken_cross = U256::from(kraken_eth_bid)
        .checked_mul(U256::from(bitfinex_xmr_ask))
        .context("Kraken provider-ratio comparison overflows uint256")?;
    let (lower, higher) = if usdt_cross <= kraken_cross {
        (usdt_cross, kraken_cross)
    } else {
        (kraken_cross, usdt_cross)
    };
    let scaled_difference = (higher - lower)
        .checked_mul(U256::from(100))
        .context("provider-ratio divergence calculation overflows uint256")?;
    let maximum_difference = lower
        .checked_mul(U256::from(MAX_PROVIDER_RATIO_DIVERGENCE_PERCENT))
        .context("provider-ratio divergence limit overflows uint256")?;
    ensure!(
        scaled_difference <= maximum_difference,
        "Binance/Bitfinex and Kraken executable ratios differ by more than 2%"
    );
    Ok(())
}

fn parse_json_price(value: &Value, market: &str) -> Result<u128> {
    parse_decimal_price(
        value
            .as_str()
            .with_context(|| format!("{market} candle price is not a string"))?,
    )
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
        .and_then(|result| result.checked_add(fractional))
        .context("fiat price overflow")?;
    ensure!(scaled != 0, "fiat price is zero");
    Ok(scaled)
}

fn format_scaled_price(value: u128) -> String {
    let whole = value / PRICE_SCALE;
    let fraction = value % PRICE_SCALE;
    if fraction == 0 {
        return whole.to_string();
    }
    let fraction = format!("{fraction:08}").trim_end_matches('0').to_owned();
    format!("{whole}.{fraction}")
}

fn unix_time() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock predates Unix epoch")?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use alloy::primitives::U256;

    use super::{
        Candle, FiatQuote, UndersizedIntent, ensure_provider_ratios_agree,
        ensure_ratio_within_twap, ensure_within_twap, one_hour_twap, parse_binance_candles,
        parse_binance_ticker, parse_bitfinex_candles, parse_bitfinex_ticker, parse_decimal_price,
        parse_kraken_candles, parse_kraken_ticker,
    };
    use crate::config::PricingConfig;

    fn pricing() -> PricingConfig {
        PricingConfig {
            poll_seconds: 2,
            refresh_seconds: 5,
            request_timeout_seconds: 10,
            bid_price_multiplier: "0.99".to_owned(),
            bid_fixed_subtraction_xmr: "0.003".to_owned(),
        }
    }

    #[tokio::test]
    async fn intent_polling_does_not_expire_a_healthy_price_snapshot() {
        let oracle = super::PriceOracle::with_test_quote(&pricing(), "3000", "150");
        let observed_at = super::unix_time().unwrap() - 3;
        oracle
            .cache
            .lock()
            .await
            .as_mut()
            .unwrap()
            .observed_at_unix_seconds = observed_at;
        let cached = tokio::time::timeout(std::time::Duration::from_millis(100), oracle.quote())
            .await
            .expect("a cached quote must not wait for exchange requests")
            .unwrap();
        assert_eq!(cached.observed_at_unix_seconds, observed_at);
    }

    #[tokio::test]
    async fn a_previous_quote_cannot_authorize_signing_during_or_after_a_failed_refresh() {
        let oracle = super::PriceOracle::with_test_quote(&pricing(), "3000", "150");
        let previous = oracle.quote().await.unwrap();
        let mut refresh = oracle.cache.lock().await;
        assert!(oracle.signing_quote().is_err());
        *refresh = None;
        drop(refresh);
        previous.ensure_fresh().unwrap();
        assert!(oracle.signing_quote().is_err());
        *oracle.cache.lock().await = Some(previous);
        assert!(oracle.signing_quote().is_ok());
    }

    pub(super) fn quote(
        binance_eth: &str,
        bitfinex_xmr: &str,
        kraken_eth: &str,
        kraken_xmr: &str,
    ) -> FiatQuote {
        FiatQuote {
            binance_eth_usdt_bid: binance_eth.to_owned(),
            bitfinex_xmr_usdt_ask: bitfinex_xmr.to_owned(),
            kraken_eth_usd_bid: kraken_eth.to_owned(),
            kraken_xmr_usd_ask: kraken_xmr.to_owned(),
            binance_eth_usdt_twap: binance_eth.to_owned(),
            bitfinex_xmr_usdt_twap: bitfinex_xmr.to_owned(),
            kraken_eth_usd_twap: kraken_eth.to_owned(),
            kraken_xmr_usd_twap: kraken_xmr.to_owned(),
            observed_at_unix_seconds: 1,
            binance_eth_bid_scaled: parse_decimal_price(binance_eth).unwrap(),
            bitfinex_xmr_ask_scaled: parse_decimal_price(bitfinex_xmr).unwrap(),
            kraken_eth_bid_scaled: parse_decimal_price(kraken_eth).unwrap(),
            kraken_xmr_ask_scaled: parse_decimal_price(kraken_xmr).unwrap(),
        }
    }

    #[test]
    fn bid_formula_is_exact_and_weights_the_usdt_and_kraken_ratios_equally() {
        let one_eth = U256::from(1_000_000_000_000_000_000_u128);
        assert_eq!(
            quote("3000", "150", "3000", "150")
                .bid_xmr_atomic(&pricing(), one_eth)
                .unwrap(),
            19_797_000_000_000
        );
        assert_eq!(
            quote("3000", "150", "3960", "200")
                .bid_xmr_atomic(&pricing(), one_eth)
                .unwrap(),
            19_698_000_000_000
        );
        assert_eq!(
            quote("3000", "150", "3960", "200")
                .wei_per_atomic_xmr()
                .unwrap(),
            50_252
        );
        assert_eq!(
            quote("3000", "150", "3000", "150")
                .wei_per_atomic_xmr()
                .unwrap(),
            50_000
        );

        let configured = PricingConfig {
            bid_price_multiplier: "0.5".to_owned(),
            bid_fixed_subtraction_xmr: "0.1".to_owned(),
            ..pricing()
        };
        assert_eq!(
            quote("3000", "150", "3000", "150")
                .bid_xmr_atomic(&configured, one_eth)
                .unwrap(),
            9_900_000_000_000
        );

        let zero_subtraction = PricingConfig {
            bid_fixed_subtraction_xmr: "0".to_owned(),
            ..pricing()
        };
        assert_eq!(
            quote("3000", "150", "3000", "150")
                .bid_xmr_atomic(&zero_subtraction, one_eth)
                .unwrap(),
            19_800_000_000_000
        );
    }

    #[test]
    fn undersize_is_typed_at_subtraction_and_atomic_rounding_boundaries() {
        let market = quote("1", "1", "1", "1");
        let mut config = PricingConfig {
            bid_price_multiplier: "1".to_owned(),
            bid_fixed_subtraction_xmr: "0.000000000001".to_owned(),
            ..pricing()
        };
        for wei in [1_u64, 999_999, 1_000_000, 1_999_999] {
            let error = market.bid_xmr_atomic(&config, U256::from(wei)).unwrap_err();
            assert_eq!(
                error.downcast_ref::<UndersizedIntent>(),
                Some(&UndersizedIntent::FixedSubtraction)
            );
        }
        assert_eq!(
            market
                .bid_xmr_atomic(&config, U256::from(2_000_000))
                .unwrap(),
            1
        );
        config.bid_fixed_subtraction_xmr = "0".to_owned();
        assert!(
            market
                .bid_xmr_atomic(&config, U256::from(999_999))
                .unwrap_err()
                .is::<UndersizedIntent>()
        );
        assert_eq!(
            market
                .bid_xmr_atomic(&config, U256::from(1_000_000))
                .unwrap(),
            1
        );
    }

    #[test]
    fn bad_market_data_and_oversize_are_not_undersize() {
        let config = pricing();
        let market = quote("1", "1", "1", "1");
        for principal in [U256::ZERO, U256::MAX, U256::from(1_u128 << 100)] {
            assert!(
                !market
                    .bid_xmr_atomic(&config, principal)
                    .unwrap_err()
                    .is::<UndersizedIntent>()
            );
        }
        assert!(
            !quote("1", "1", "2", "1")
                .bid_xmr_atomic(&config, U256::from(1))
                .unwrap_err()
                .is::<UndersizedIntent>()
        );
    }

    #[test]
    fn provider_ratios_must_agree_within_two_percent() {
        assert!(ensure_provider_ratios_agree(102, 100, 100, 100).is_ok());
        assert!(ensure_provider_ratios_agree(100, 100, 102, 100).is_ok());
        assert!(ensure_provider_ratios_agree(102_000_001, 100_000_000, 1, 1).is_err());
        assert!(
            quote("3000", "150", "1500", "150")
                .bid_xmr_atomic(&pricing(), U256::from(1_000_000_000_000_000_000_u128))
                .is_err()
        );
    }

    #[test]
    fn twap_requires_every_completed_minute_and_rejects_over_ten_percent() {
        let start = 1_000_000;
        let candles: Vec<_> = (0..60)
            .map(|index| Candle {
                timestamp: start + index * 60,
                open: 100,
                high: 100,
                low: 100,
                close: 100,
            })
            .collect();
        assert_eq!(one_hour_twap(candles.clone(), start, "test").unwrap(), 100);
        assert!(one_hour_twap(candles[..59].to_vec(), start, "test").is_err());
        let mut duplicate = candles;
        duplicate[59].timestamp = duplicate[58].timestamp;
        assert!(one_hour_twap(duplicate, start, "test").is_err());
        assert!(ensure_within_twap("test", 110, 100).is_ok());
        assert!(ensure_within_twap("test", 111, 100).is_err());
        assert!(ensure_within_twap("test", 89, 100).is_err());
        assert!(ensure_ratio_within_twap("test", 110, 100, 100, 100).is_ok());
        assert!(ensure_ratio_within_twap("test", 111, 100, 100, 100).is_err());
        assert!(ensure_ratio_within_twap("test", 100, 90, 100, 100).is_err());
    }

    #[test]
    fn parses_only_positive_plain_prices() {
        assert_eq!(parse_decimal_price("123.45").unwrap(), 12_345_000_000);
        assert!(parse_decimal_price("0").is_err());
        assert!(parse_decimal_price("1e2").is_err());
        assert!(parse_decimal_price("1.123456789").is_err());
    }

    #[test]
    fn parses_strict_exchange_tickers() {
        let binance =
            br#"{"symbol":"ETHUSDT","bidPrice":"3000","askPrice":"3001","closeTime":1000000}"#;
        assert_eq!(parse_binance_ticker(binance, 1_000).unwrap().bid, "3000");
        assert!(parse_binance_ticker(binance, 1_061).is_err());
        assert!(
            parse_binance_ticker(
                br#"{"symbol":"ETHUSD","bidPrice":"3000","askPrice":"3001","closeTime":1000000}"#,
                1000
            )
            .is_err()
        );

        let bitfinex = br#"{"bid":"149.01","ask":"150.25","timestamp":"1000.9876543"}"#;
        assert_eq!(
            parse_bitfinex_ticker(bitfinex, 1_000).unwrap().ask_scaled,
            15_025_000_000
        );
        assert!(parse_bitfinex_ticker(bitfinex, 1_061).is_err());
        assert!(parse_bitfinex_ticker(bitfinex, 969).is_err());
        assert!(
            parse_bitfinex_ticker(br#"{"bid":"151","ask":"150","timestamp":"1000"}"#, 1000)
                .is_err()
        );

        let kraken = br#"{
          "error": [],
          "result": {
            "ETH/USD": {"a":["3001","1","1"],"b":["3000","1","1"]},
            "XMR/USD": {"a":["150","1","1"],"b":["149","1","1"]}
          }
        }"#;
        let parsed = parse_kraken_ticker(kraken).unwrap();
        assert_eq!(parsed.eth_bid, "3000");
        assert_eq!(parsed.xmr_ask, "150");
    }

    #[test]
    fn parses_strict_exchange_candle_shapes_and_drops_kraken_current_minute() {
        let binance = br#"[[60000,"100","102","99","101","1",119999,"101",1,"1","101","0"]]"#;
        let candles = parse_binance_candles(binance).unwrap();
        assert_eq!(candles[0].timestamp, 60);
        assert_eq!(candles[0].close, 10_100_000_000);
        assert_eq!(candles[0].high, 10_200_000_000);
        assert!(
            parse_binance_candles(
                br#"[[60000,"100","102","99","101","1",120000,"101",1,"1","101","0"]]"#
            )
            .is_err()
        );

        let bitfinex = br#"[[60000,100,101.12345678,102,99,1]]"#;
        let candles = parse_bitfinex_candles(bitfinex).unwrap();
        assert_eq!(candles[0].timestamp, 60);
        assert_eq!(candles[0].close, 10_112_345_678);
        assert_eq!(candles[0].low, 9_900_000_000);
        assert!(parse_bitfinex_candles(br#"[[60001,100,101,102,99,1]]"#).is_err());

        let kraken = br#"{
          "error": [],
          "result": {
            "last": 60,
            "ETH/USD": [
              [60,"100","102","99","101","100","1",1],
              [120,"101","103","100","102","101","1",1]
            ]
          }
        }"#;
        let candles = parse_kraken_candles(kraken, "ETH/USD", 60, 120).unwrap();
        assert_eq!(candles.len(), 1);
        assert_eq!(candles[0].timestamp, 60);

        let future = br#"{
          "error": [],
          "result": {"last": 180, "ETH/USD": []}
        }"#;
        assert!(parse_kraken_candles(future, "ETH/USD", 60, 120).is_err());
    }
}
