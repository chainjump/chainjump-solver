//! Minimal protobuf view used to validate durable proof requests without
//! linking the SP1 SDK into the solver core.

use std::collections::HashSet;

use anyhow::{Context, Result, ensure};
use prost::Message as _;

use crate::{
    MAX_PROOF_NETWORK_URI_BYTES, MAX_SIGNED_PROOF_REQUEST_BYTES, PROOF_REQUEST_DOMAIN_BYTES,
};

const BINARY_MESSAGE_FORMAT: i32 = 1;
const NETWORK_SIGNATURE_BYTES: usize = 65;
const EVM_ADDRESS_BYTES: usize = 20;

#[derive(Clone, PartialEq, prost::Message)]
struct RequestProofRequest {
    #[prost(int32, tag = "1")]
    format: i32,
    #[prost(bytes = "vec", tag = "2")]
    signature: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    body: Option<RequestProofRequestBody>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RequestProofRequestBody {
    #[prost(uint64, tag = "1")]
    nonce: u64,
    #[prost(bytes = "vec", tag = "2")]
    vk_hash: Vec<u8>,
    #[prost(string, tag = "3")]
    version: String,
    #[prost(int32, tag = "4")]
    mode: i32,
    #[prost(int32, tag = "5")]
    strategy: i32,
    #[prost(string, tag = "6")]
    stdin_uri: String,
    #[prost(uint64, tag = "7")]
    deadline: u64,
    #[prost(uint64, tag = "8")]
    cycle_limit: u64,
    #[prost(uint64, tag = "9")]
    gas_limit: u64,
    #[prost(uint64, tag = "10")]
    min_auction_period: u64,
    #[prost(bytes = "vec", repeated, tag = "11")]
    whitelist: Vec<Vec<u8>>,
    #[prost(bytes = "vec", tag = "12")]
    domain: Vec<u8>,
    #[prost(bytes = "vec", tag = "13")]
    auctioneer: Vec<u8>,
    #[prost(bytes = "vec", tag = "14")]
    executor: Vec<u8>,
    #[prost(bytes = "vec", tag = "15")]
    verifier: Vec<u8>,
    #[prost(bytes = "vec", optional, tag = "16")]
    public_values_hash: Option<Vec<u8>>,
    #[prost(string, tag = "17")]
    base_fee: String,
    #[prost(string, tag = "18")]
    max_price_per_pgu: String,
    #[prost(int32, tag = "19")]
    variant: i32,
    #[prost(bytes = "vec", tag = "20")]
    treasury: Vec<u8>,
    #[prost(bool, tag = "21")]
    stdin_private: bool,
}

pub(crate) fn validate_durable_signed_request(
    encoded: &[u8],
    expected_stdin_uri: &str,
) -> Result<()> {
    ensure!(
        !encoded.is_empty() && encoded.len() <= MAX_SIGNED_PROOF_REQUEST_BYTES,
        "durable signed SP1 request exceeds its fixed size limit"
    );
    ensure!(
        !expected_stdin_uri.is_empty()
            && expected_stdin_uri.len() <= MAX_PROOF_NETWORK_URI_BYTES
            && expected_stdin_uri.is_ascii(),
        "SP1 stdin artifact URI exceeds its fixed size or character limit"
    );
    let request = RequestProofRequest::decode(encoded)
        .context("decoding durable signed SP1 proof request")?;
    let body = request
        .body
        .as_ref()
        .context("durable signed SP1 request omitted its body")?;
    ensure!(
        request.format == BINARY_MESSAGE_FORMAT
            && request.signature.len() == NETWORK_SIGNATURE_BYTES
            && body.stdin_uri == expected_stdin_uri
            && body.domain.len() == PROOF_REQUEST_DOMAIN_BYTES
            && body.auctioneer.len() == EVM_ADDRESS_BYTES
            && body.executor.len() == EVM_ADDRESS_BYTES
            && body.verifier.len() == EVM_ADDRESS_BYTES
            && body.treasury.len() == EVM_ADDRESS_BYTES
            && body
                .public_values_hash
                .as_deref()
                .is_some_and(|hash| hash.len() == 32)
            && prover_whitelist_has_valid_shape(&body.whitelist)
            && !body.stdin_private,
        "durable signed SP1 request has malformed fixed-width fields"
    );
    Ok(())
}

/// Empty remains accepted for crash recovery of proof requests persisted by
/// solver releases which predate the configured whitelist. Every new request
/// is required to contain a nonempty list by the SP1 integration crate.
fn prover_whitelist_has_valid_shape(whitelist: &[Vec<u8>]) -> bool {
    whitelist
        .iter()
        .all(|address| address.len() == EVM_ADDRESS_BYTES)
        && whitelist
            .iter()
            .map(Vec::as_slice)
            .collect::<HashSet<_>>()
            .len()
            == whitelist.len()
}

#[cfg(test)]
pub(crate) fn signed_test_request(
    stdin_uri: &str,
    domain_length: usize,
    signature_length: usize,
) -> String {
    let request = RequestProofRequest {
        format: BINARY_MESSAGE_FORMAT,
        signature: vec![0; signature_length],
        body: Some(RequestProofRequestBody {
            nonce: 7,
            vk_hash: vec![0; 32],
            version: "sp1-test".into(),
            mode: 4,
            strategy: 3,
            stdin_uri: stdin_uri.into(),
            deadline: 200,
            cycle_limit: 1,
            gas_limit: 1,
            min_auction_period: 1,
            whitelist: vec![vec![0x99; EVM_ADDRESS_BYTES]],
            domain: vec![0; domain_length],
            auctioneer: vec![0; EVM_ADDRESS_BYTES],
            executor: vec![0; EVM_ADDRESS_BYTES],
            verifier: vec![0; EVM_ADDRESS_BYTES],
            public_values_hash: Some(vec![0; 32]),
            base_fee: "0".into(),
            max_price_per_pgu: "1".into(),
            variant: 0,
            treasury: vec![0; EVM_ADDRESS_BYTES],
            stdin_private: false,
        }),
    };
    format!("0x{}", hex::encode(request.encode_to_vec()))
}
