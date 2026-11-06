//! Canonical Monero host parsing and Chainjump witness construction.

use std::{path::Path, time::Instant};

use anyhow::{Context, Result, bail, ensure};
use chainjump_protocol::{
    KeySelector, MAX_BLOCK_LINKS, OutProofV2, PublicValues, Statement, Witness, verify_with_hasher,
};
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity as _,
};
use num_bigint::BigUint;
use sha2::{Digest as _, Sha256};
use tiny_keccak::{Hasher as _, Keccak};
use zeroize::{Zeroize as _, Zeroizing};

use crate::{
    artifacts::write_private_atomic,
    rpc::{DaemonBlock, DaemonTransaction, MoneroDaemon},
};

const HASH_BYTES: usize = 32;
const MAINNET_STANDARD_PREFIX: u8 = 18;
const MAINNET_SUBADDRESS_PREFIX: u8 = 42;
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MAX_INPUTS: usize = 16_384;
const MAX_OUTPUTS: usize = 16_384;
const MAX_EXTRA: usize = 65_536;
const MAX_BLOCK_TRANSACTIONS: usize = 500_000;
const OUT_PROOF_HEADER: &str = "OutProofV2";
const OUT_PROOF_TUPLE_CHARS: usize = 44 + 88;

/// Supported mainnet address family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressKind {
    Standard,
    Subaddress,
}

/// A complete locally checked witness and the journal it must produce.
pub struct PreparedWitness {
    pub witness: Witness,
    pub encoded: Vec<u8>,
    pub public_values: PublicValues,
    pub payment_height: u64,
    pub work_height: u64,
    pub payment_block_hash: [u8; 32],
    pub work_block_hash: [u8; 32],
}

/// The linked block window is not complete yet and no currently available
/// block satisfies the intent's PoW threshold. This is normal scheduler
/// backpressure, not a recovery failure.
#[derive(Debug, thiserror::Error)]
#[error(
    "no qualifying Monero PoW block is available through height {current_tip}; waiting through height {maximum_height}"
)]
pub(crate) struct QualifyingWorkPending {
    current_tip: u64,
    maximum_height: u64,
}

impl PreparedWitness {
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.encoded).into()
    }

    /// Atomically write owner-only witness data.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        write_private_atomic(path, &self.encoded, "witness")
    }
}

/// Builds witnesses from one fully synced trusted daemon and a payment proof
/// which was persisted before the transaction was relayed.
pub struct WitnessBuilder<'a> {
    daemon: &'a MoneroDaemon,
}

impl<'a> WitnessBuilder<'a> {
    pub const fn new(daemon: &'a MoneroDaemon) -> Self {
        Self { daemon }
    }

    /// Build the earliest currently available qualifying linked history. This
    /// performs no network proof generation and no EVM write.
    pub async fn build(
        &self,
        statement: Statement,
        expected_txid: [u8; 32],
        proof_text: &str,
    ) -> Result<PreparedWitness> {
        let started = Instant::now();
        tracing::info!(
            event = "monero_witness_material_started",
            swap_id = %alloy::primitives::B256::from(statement.swap_id),
            payment.txid = %alloy::primitives::B256::from(expected_txid),
            payment.winning_xmr_atomic = statement.winning_xmr_amount,
            payment.minimum_height = statement.min_payment_height,
            randomx.required_difficulty = %statement.randomx_difficulty,
            "building trusted-daemon material for canonical witness"
        );
        validate_mainnet_address(std::str::from_utf8(&statement.recipient_address)?)?;
        let txid_hex = hex::encode(expected_txid);
        let payment_tx = self.payment_transaction(&txid_hex).await?;
        ensure!(
            !payment_tx.in_pool,
            "payment transaction is not included in a block yet"
        );
        ensure!(
            !payment_tx.double_spend_seen,
            "payment transaction is marked double-spent"
        );
        ensure!(
            payment_tx.block_height != 0,
            "payment transaction has no block height"
        );
        ensure!(
            payment_tx.block_height >= statement.min_payment_height,
            "payment block is below the intent's minimum height"
        );
        let payment_height = payment_tx.block_height;
        tracing::debug!(
            event = "monero_witness_payment_observed",
            payment.txid = %alloy::primitives::B256::from(expected_txid),
            payment.height = payment_height,
            payment.minimum_height = statement.min_payment_height,
            payment.pruned_bytes = payment_tx.pruned_as_hex.len() / 2,
            "trusted daemon returned included payment transaction"
        );

        let tip = self.daemon.info().await?.height - 1;
        ensure!(
            payment_height <= tip,
            "payment block is above the daemon tip"
        );
        let maximum_work_height = payment_height.saturating_add(MAX_BLOCK_LINKS as u64);
        let last_height = maximum_work_height.min(tip);
        tracing::debug!(
            event = "randomx_work_scan_started",
            payment.height = payment_height,
            daemon.tip = tip,
            scan.last_available_height = last_height,
            scan.maximum_link_height = maximum_work_height,
            scan.maximum_links = MAX_BLOCK_LINKS,
            randomx.required_difficulty = %statement.randomx_difficulty,
            "scanning earliest linked blocks for qualifying RandomX work"
        );

        let mut blocks: Vec<DaemonBlock> = Vec::new();
        let mut work_index = None;
        for height in payment_height..=last_height {
            let block = self.daemon.block(height, true).await?;
            validate_block_header(&block)?;
            if let Some(previous) = blocks.last() {
                ensure!(
                    block
                        .previous_hash
                        .eq_ignore_ascii_case(&previous.block_hash),
                    "Monero block sequence is not contiguous at height {height}"
                );
            }
            let pow_hash = decode_hash(
                block
                    .pow_hash
                    .as_deref()
                    .context("daemon omitted requested RandomX PoW hash")?,
                "RandomX PoW hash",
            )?;
            let qualifies = meets_difficulty(pow_hash, statement.randomx_difficulty);
            tracing::debug!(
                event = "randomx_work_block_checked",
                block.height = block.height,
                block.hash = block.block_hash,
                randomx.pow_hash = %alloy::primitives::B256::from(pow_hash),
                randomx.required_difficulty = %statement.randomx_difficulty,
                randomx.qualifies = qualifies,
                "checked trusted Monero block against intent difficulty"
            );
            blocks.push(block);
            if qualifies {
                work_index = Some(blocks.len() - 1);
                break;
            }
        }
        let work_index = match work_index {
            Some(work_index) => work_index,
            None if last_height < maximum_work_height => {
                tracing::debug!(
                    event = "randomx_work_pending",
                    daemon.tip = tip,
                    scan.maximum_link_height = maximum_work_height,
                    "no qualifying work is available yet; linked window remains incomplete"
                );
                return Err(QualifyingWorkPending {
                    current_tip: tip,
                    maximum_height: maximum_work_height,
                }
                .into());
            }
            None => bail!(
                "no Monero block within the complete MAX_BLOCK_LINKS window meets the intent difficulty"
            ),
        };
        blocks.truncate(work_index + 1);
        let work_height = blocks[work_index].height;
        tracing::info!(
            event = "randomx_work_selected",
            payment.height = payment_height,
            work.height = work_height,
            linked_block_count = blocks.len(),
            randomx.required_difficulty = %statement.randomx_difficulty,
            "selected earliest available qualifying RandomX work block"
        );

        let seed_height = randomx_seed_height(work_height);
        let seed_header = self.daemon.header(seed_height, false).await?;
        ensure!(!seed_header.orphan_status, "RandomX seed block is orphaned");
        let randomx_key = decode_hash(&seed_header.hash, "RandomX seed block hash")?;
        tracing::debug!(
            event = "randomx_seed_validated",
            work.height = work_height,
            seed.height = seed_height,
            seed.hash = %alloy::primitives::B256::from(randomx_key),
            "validated RandomX seed block"
        );

        let payment_block = &blocks[0];
        let payment_position = payment_block
            .tx_hashes
            .iter()
            .position(|candidate| candidate.eq_ignore_ascii_case(&txid_hex))
            .context("payment transaction is absent from its declared block")?;
        let payment_transaction_index = u64::try_from(payment_position + 1)
            .context("payment transaction index does not fit u64")?;

        let miner_tx = self
            .daemon
            .transactions(std::slice::from_ref(&payment_block.miner_tx_hash), false)
            .await?
            .into_iter()
            .next()
            .context("daemon omitted miner transaction")?;
        ensure!(
            miner_tx.tx_hash.is_empty()
                || miner_tx
                    .tx_hash
                    .eq_ignore_ascii_case(&payment_block.miner_tx_hash),
            "daemon returned the wrong miner transaction"
        );
        // Some monerod releases return a coinbase transaction in
        // `pruned_as_hex` even when `prune` and `split` are false. Coinbase
        // transactions have no prunable RingCT data, so that field still
        // contains the complete transaction required by the predicate.
        let miner_transaction_hex = if miner_tx.as_hex.is_empty() {
            tracing::debug!(
                event = "monero_miner_transaction_split_response",
                "using complete coinbase transaction returned in pruned_as_hex"
            );
            &miner_tx.pruned_as_hex
        } else {
            &miner_tx.as_hex
        };
        let miner_transaction = decode_hex_nonempty(miner_transaction_hex, "miner transaction")?;

        let mut leaves = Vec::with_capacity(payment_block.tx_hashes.len() + 1);
        leaves.push(decode_hash(&payment_block.miner_tx_hash, "miner txid")?);
        for txid in &payment_block.tx_hashes {
            leaves.push(decode_hash(txid, "block transaction ID")?);
        }
        let root = tree_hash(&leaves)?;
        let miner_path = tree_path(&leaves, 0)?;
        let payment_path = tree_path(&leaves, payment_position + 1)?;

        let mut linked_blocks = Vec::with_capacity(blocks.len());
        for (index, block) in blocks.iter().enumerate() {
            let blob = hashing_blob(block)?;
            let block_id = link_id(&blob);
            ensure!(
                block_id == decode_hash(&block.block_hash, "block hash")?,
                "reconstructed hashing blob has the wrong block ID at height {}",
                block.height
            );
            if index == 0 {
                let parsed_root = hashing_blob_root(&blob)?;
                ensure!(
                    parsed_root == root,
                    "payment block transaction root mismatch"
                );
            }
            linked_blocks.push(blob);
        }

        let (payment_prefix, rct_base, output_count, additional_count) =
            split_pruned_transaction(&payment_tx.pruned_as_hex)?;
        let prunable_hash = decode_hash(&payment_tx.prunable_hash, "prunable hash")?;
        let computed_txid = pruned_transaction_id(&payment_prefix, &rct_base, prunable_hash);
        ensure!(
            computed_txid == expected_txid,
            "pruned transaction ID mismatch"
        );
        ensure!(
            payment_tx.tx_hash.is_empty() || payment_tx.tx_hash.eq_ignore_ascii_case(&txid_hex),
            "daemon returned the wrong payment transaction"
        );

        let proof_tuples = decode_out_proof(proof_text, additional_count)?;
        tracing::debug!(
            event = "monero_payment_witness_components_validated",
            payment.txid = %alloy::primitives::B256::from(expected_txid),
            payment.transaction_output_count = output_count,
            payment.additional_key_count = additional_count,
            payment.proof_tuple_count = proof_tuples.len(),
            payment.merkle_leaf_count = leaves.len(),
            payment.miner_path_depth = miner_path.len(),
            payment.transaction_path_depth = payment_path.len(),
            payment.linked_block_count = linked_blocks.len(),
            "validated transaction, proof tuples, Merkle paths, and linked block blobs"
        );

        let payment_block_hash = decode_hash(&payment_block.block_hash, "payment block hash")?;
        let work_block_hash = decode_hash(&blocks[work_index].block_hash, "work block hash")?;
        let mut accepted = None;
        let mut accepted_binding = None;
        for output_index in 0..output_count {
            let mut candidates = vec![(KeySelector::Primary, proof_tuples[0].clone())];
            if additional_count != 0 {
                candidates.push((
                    KeySelector::Additional,
                    proof_tuples[output_index + 1].clone(),
                ));
            }
            for (key_selector, out_proof) in candidates {
                let witness = Witness {
                    statement: statement.clone(),
                    payment_prefix: payment_prefix.clone(),
                    rct_base: rct_base.clone(),
                    prunable_hash,
                    output_index: u64::try_from(output_index)
                        .expect("bounded output index fits u64"),
                    key_selector,
                    out_proof,
                    miner_transaction: miner_transaction.clone(),
                    payment_transaction_index,
                    miner_path: miner_path.clone(),
                    payment_path: payment_path.clone(),
                    linked_blocks: linked_blocks.clone(),
                    randomx_key,
                };
                let encoded = witness.encode().map_err(|error| {
                    anyhow::anyhow!("encoding candidate Chainjump witness: {error:?}")
                })?;
                if let Ok(public_values) = verify_with_hasher(&encoded, |_, _| [0; 32]) {
                    ensure!(
                        public_values.txid == expected_txid,
                        "guest-derived txid mismatch"
                    );
                    if accepted.is_some() {
                        bail!(
                            "more than one recipient output/proof association satisfies the predicate"
                        );
                    }
                    accepted_binding = Some((output_index, key_selector));
                    accepted = Some((witness, encoded, public_values));
                }
            }
        }
        let (witness, encoded, public_values) = accepted.context(
            "no transaction output and OutProofV2 tuple satisfies the awarded payment predicate",
        )?;
        let (output_index, key_selector) =
            accepted_binding.expect("accepted witness records its output binding");
        let prepared = PreparedWitness {
            witness,
            encoded,
            public_values,
            payment_height,
            work_height,
            payment_block_hash,
            work_block_hash,
        };
        tracing::info!(
            event = "monero_witness_material_completed",
            payment.txid = %alloy::primitives::B256::from(expected_txid),
            payment.height = prepared.payment_height,
            payment.block_hash = %alloy::primitives::B256::from(prepared.payment_block_hash),
            work.height = prepared.work_height,
            work.block_hash = %alloy::primitives::B256::from(prepared.work_block_hash),
            recipient.output_index = output_index,
            recipient.key_selector = ?key_selector,
            witness.encoded_bytes = prepared.encoded.len(),
            witness.sha256 = %alloy::primitives::B256::from(prepared.sha256()),
            elapsed_ms = started.elapsed().as_millis(),
            "locally verified complete canonical witness without logging private witness contents"
        );
        Ok(prepared)
    }

    async fn payment_transaction(&self, txid: &str) -> Result<DaemonTransaction> {
        self.daemon
            .transactions(&[txid.to_owned()], true)
            .await?
            .into_iter()
            .next()
            .context("daemon omitted payment transaction")
    }
}

/// Exercise the data forms needed by the witness builder, without a wallet,
/// payment, local RandomX computation, or paid proof. Call on a pinned endpoint.
pub(crate) async fn qualify_daemon(daemon: &MoneroDaemon) -> Result<u64> {
    let info = daemon.info().await?;
    let tip = info.height - 1;
    let mut block = daemon.block(tip, true).await?;
    validate_block_header(&block)?;
    ensure!(
        block.block_hash.eq_ignore_ascii_case(&info.top_block_hash),
        "Monero tip disagrees with get_info"
    );
    let pow = decode_hash(
        block
            .pow_hash
            .as_deref()
            .context("daemon omitted requested RandomX PoW hash")?,
        "RandomX PoW hash",
    )?;
    let difficulty = crate::preflight::parse_wide_difficulty(&block.wide_difficulty)?;
    ensure!(
        meets_difficulty(pow, difficulty),
        "reported PoW hash does not meet the block difficulty"
    );
    ensure!(
        link_id(&hashing_blob(&block)?) == decode_hash(&block.block_hash, "block hash")?,
        "block data does not match its hash"
    );
    decode_hex_nonempty(&block.blob_hex, "block blob")?;
    let header = daemon.header(tip, false).await?;
    ensure!(
        !header.orphan_status && header.hash.eq_ignore_ascii_case(&block.block_hash),
        "tip header disagrees with block data"
    );
    let seed = daemon.header(randomx_seed_height(tip), false).await?;
    ensure!(!seed.orphan_status, "RandomX seed header is orphaned");
    decode_hash(&seed.hash, "RandomX seed hash")?;

    // A block can legitimately contain only its coinbase. Bound the probe,
    // looking back for a normal transaction to exercise split/pruned reads.
    for offset in 0..=10 {
        if !block.tx_hashes.is_empty() {
            break;
        }
        ensure!(
            offset < 10 && block.height > 0,
            "no recent normal transaction available for RPC qualification"
        );
        block = daemon.block(block.height - 1, false).await?;
        validate_block_header(&block)?;
        ensure!(
            link_id(&hashing_blob(&block)?) == decode_hash(&block.block_hash, "block hash")?,
            "qualification block data does not match its hash"
        );
    }
    let miner = daemon
        .transactions(std::slice::from_ref(&block.miner_tx_hash), false)
        .await?
        .into_iter()
        .next()
        .context("daemon omitted miner transaction")?;
    ensure!(
        miner.tx_hash.is_empty() || miner.tx_hash.eq_ignore_ascii_case(&block.miner_tx_hash),
        "wrong miner transaction returned"
    );
    ensure!(
        !miner.in_pool && !miner.double_spend_seen && miner.block_height == block.height,
        "miner transaction inclusion is inconsistent"
    );
    let encoded = if miner.as_hex.is_empty() {
        &miner.pruned_as_hex
    } else {
        &miner.as_hex
    };
    let bytes = decode_hex_nonempty(encoded, "complete miner transaction")?;
    // v2 coinbase has a one-byte null RingCT base and no prunable component.
    ensure!(
        bytes.len() > 2 && bytes[0] == 2 && bytes.last() == Some(&0),
        "unsupported or truncated miner transaction"
    );
    let mut hashes = [0; 96];
    hashes[..32].copy_from_slice(&cn_fast_hash(&bytes[..bytes.len() - 1]));
    hashes[32..64].copy_from_slice(&cn_fast_hash(&[0]));
    ensure!(
        cn_fast_hash(&hashes) == decode_hash(&block.miner_tx_hash, "miner txid")?,
        "miner transaction bytes do not match their ID"
    );

    let txid = &block.tx_hashes[0];
    let tx = daemon
        .transactions(std::slice::from_ref(txid), true)
        .await?
        .into_iter()
        .next()
        .context("daemon omitted qualification transaction")?;
    ensure!(
        tx.tx_hash.is_empty() || tx.tx_hash.eq_ignore_ascii_case(txid),
        "wrong qualification transaction returned"
    );
    ensure!(
        !tx.in_pool && !tx.double_spend_seen && tx.block_height == block.height,
        "qualification transaction inclusion is inconsistent"
    );
    let (prefix, base, _, _) = split_pruned_transaction(&tx.pruned_as_hex)?;
    let prunable = decode_hash(&tx.prunable_hash, "prunable hash")?;
    ensure!(
        pruned_transaction_id(&prefix, &base, prunable) == decode_hash(txid, "transaction ID")?,
        "pruned transaction bytes do not match their ID"
    );
    Ok(tip)
}

/// Validate the exact address domain accepted by the fixed guest.
pub fn validate_mainnet_address(address: &str) -> Result<AddressKind> {
    Ok(decode_mainnet_address(address)?.kind)
}

struct DecodedAddress {
    kind: AddressKind,
    spend: EdwardsPoint,
    view: EdwardsPoint,
}

fn decode_mainnet_address(address: &str) -> Result<DecodedAddress> {
    ensure!(
        address.len() == 95 && address.is_ascii(),
        "address must be exactly 95 ASCII bytes"
    );
    let bytes = address.as_bytes();
    let mut decoded = [0u8; 69];
    for block in 0..8 {
        decode_base58_block(
            &bytes[block * 11..(block + 1) * 11],
            &mut decoded[block * 8..(block + 1) * 8],
        )?;
    }
    decode_base58_block(&bytes[88..95], &mut decoded[64..69])?;
    let checksum = cn_fast_hash(&decoded[..65]);
    ensure!(
        decoded[65..] == checksum[..4],
        "Monero address checksum mismatch"
    );
    let kind = match decoded[0] {
        MAINNET_STANDARD_PREFIX => AddressKind::Standard,
        MAINNET_SUBADDRESS_PREFIX => AddressKind::Subaddress,
        prefix => bail!("unsupported Monero network/address prefix {prefix}"),
    };
    let decode_point = |key: &[u8], description: &str| -> Result<EdwardsPoint> {
        let compressed: [u8; 32] = key.try_into().expect("fixed key slice");
        let point = CompressedEdwardsY(compressed)
            .decompress()
            .with_context(|| format!("address contains an invalid {description} point"))?;
        ensure!(
            point.compress().to_bytes() == compressed,
            "noncanonical address {description} point"
        );
        ensure!(
            point.is_torsion_free(),
            "address {description} point is not in the prime-order subgroup"
        );
        ensure!(
            !point.is_identity(),
            "address {description} point is the identity"
        );
        Ok(point)
    };
    Ok(DecodedAddress {
        kind,
        spend: decode_point(&decoded[1..33], "spend")?,
        view: decode_point(&decoded[33..65], "view")?,
    })
}

/// Exact message committed by Monero transaction proofs.
pub fn payment_proof_message(swap_id: [u8; 32]) -> String {
    format!("ETH-XMR-SWAP/1:{}", hex::encode(swap_id))
}

/// Construct the exact OutProofV2 while the wallet-returned transaction keys
/// are still available. The caller persists the result before allowing relay,
/// so later recovery never depends on the wallet's in-memory tx-key cache.
pub fn create_payment_out_proof(
    encoded_transaction: &str,
    transaction_keys: &str,
    address: &str,
    swap_id: [u8; 32],
    expected_txid: [u8; 32],
) -> Result<String> {
    tracing::debug!(
        event = "monero_payment_proof_construction_started",
        swap_id = %alloy::primitives::B256::from(swap_id),
        payment.txid = %alloy::primitives::B256::from(expected_txid),
        payment.raw_transaction_bytes = encoded_transaction.len() / 2,
        transaction_key_count = transaction_keys.len() / 64,
        "constructing OutProofV2 without logging recipient or transaction secrets"
    );
    let parts = split_transaction_parts(encoded_transaction, "full transaction")?;
    ensure!(
        !parts.prunable.is_empty(),
        "full transaction omitted RingCT prunable data"
    );
    ensure!(
        pruned_transaction_id(&parts.prefix, &parts.base, cn_fast_hash(&parts.prunable))
            == expected_txid,
        "payment transaction keys belong to raw bytes with a different txid"
    );

    let address = decode_mainnet_address(address)?;
    let mut key_bytes =
        Zeroizing::new(hex::decode(transaction_keys).context("decoding payment transaction keys")?);
    let expected_key_count = parts
        .additional_keys
        .len()
        .checked_add(1)
        .context("payment transaction key count overflow")?;
    let expected_key_bytes = expected_key_count
        .checked_mul(32)
        .context("payment transaction key size overflow")?;
    ensure!(
        key_bytes.len() == expected_key_bytes,
        "wallet transaction key count does not match the raw transaction"
    );

    let message = payment_proof_message(swap_id);
    let mut prefix_data = Vec::with_capacity(32 + message.len());
    prefix_data.extend_from_slice(&expected_txid);
    prefix_data.extend_from_slice(message.as_bytes());
    let message_hash = cn_fast_hash(&prefix_data);
    let separator = cn_fast_hash(b"TXPROOF_V2");
    let proof_base = match address.kind {
        AddressKind::Standard => ED25519_BASEPOINT_POINT,
        AddressKind::Subaddress => address.spend,
    };
    let mut proof_text = String::from(OUT_PROOF_HEADER);

    for encoded_key in key_bytes.chunks_exact_mut(32) {
        let mut key_array: [u8; 32] = encoded_key.try_into().expect("exact key chunk");
        let decoded_secret = Option::<Scalar>::from(Scalar::from_canonical_bytes(key_array));
        key_array.zeroize();
        encoded_key.zeroize();
        let secret = Zeroizing::new(
            decoded_secret.context("wallet returned a noncanonical payment transaction key")?,
        );
        ensure!(
            *secret != Scalar::ZERO,
            "wallet returned a zero payment transaction key"
        );

        let transaction_public_key = proof_base * *secret;
        let shared = address.view * *secret;
        let mut wide_nonce = [0u8; 64];
        getrandom::fill(&mut wide_nonce)
            .map_err(|error| anyhow::anyhow!("obtaining OutProofV2 nonce randomness: {error}"))?;
        let nonce = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide_nonce));
        wide_nonce.zeroize();
        ensure!(*nonce != Scalar::ZERO, "generated a zero OutProofV2 nonce");
        let x = proof_base * *nonce;
        let y = address.view * *nonce;
        let spend = match address.kind {
            AddressKind::Standard => [0u8; 32],
            AddressKind::Subaddress => address.spend.compress().to_bytes(),
        };
        let mut challenge = Vec::with_capacity(256);
        for field in [
            message_hash,
            shared.compress().to_bytes(),
            x.compress().to_bytes(),
            y.compress().to_bytes(),
            separator,
            transaction_public_key.compress().to_bytes(),
            address.view.compress().to_bytes(),
            spend,
        ] {
            challenge.extend_from_slice(&field);
        }
        let c = Scalar::from_bytes_mod_order(cn_fast_hash(&challenge));
        let r = *nonce - c * *secret;
        let mut signature = Vec::with_capacity(64);
        signature.extend_from_slice(&c.to_bytes());
        signature.extend_from_slice(&r.to_bytes());
        proof_text.push_str(&encode_monero_base58(&shared.compress().to_bytes()));
        proof_text.push_str(&encode_monero_base58(&signature));
    }
    let proof_tuples = decode_out_proof(&proof_text, parts.additional_keys.len())?;
    let public_keys =
        std::iter::once(parts.primary_key).chain(parts.additional_keys.iter().copied());
    ensure!(
        proof_tuples
            .iter()
            .zip(public_keys)
            .any(|(proof, public_key)| verify_out_proof_tuple(
                proof,
                &address,
                public_key,
                message_hash,
                separator,
            )),
        "wallet transaction keys do not produce a valid proof for any transaction public key"
    );
    tracing::info!(
        event = "monero_payment_proof_constructed",
        swap_id = %alloy::primitives::B256::from(swap_id),
        payment.txid = %alloy::primitives::B256::from(expected_txid),
        address.kind = ?address.kind,
        proof.tuple_count = proof_tuples.len(),
        proof.encoded_bytes = proof_text.len(),
        "constructed and locally verified OutProofV2; proof contents and secrets are omitted"
    );
    Ok(proof_text)
}

fn verify_out_proof_tuple(
    proof: &OutProofV2,
    address: &DecodedAddress,
    transaction_key: [u8; 32],
    message_hash: [u8; 32],
    separator: [u8; 32],
) -> bool {
    let decode_point = |encoded: [u8; 32]| {
        CompressedEdwardsY(encoded).decompress().filter(|point| {
            point.compress().to_bytes() == encoded
                && point.is_torsion_free()
                && !point.is_identity()
        })
    };
    let Some(transaction_key) = decode_point(transaction_key) else {
        return false;
    };
    let Some(shared) = decode_point(proof.shared_secret) else {
        return false;
    };
    let Some(c) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.c)) else {
        return false;
    };
    let Some(r) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.r)) else {
        return false;
    };
    let proof_base = match address.kind {
        AddressKind::Standard => ED25519_BASEPOINT_POINT,
        AddressKind::Subaddress => address.spend,
    };
    let x = transaction_key * c + proof_base * r;
    let y = shared * c + address.view * r;
    let spend = match address.kind {
        AddressKind::Standard => [0u8; 32],
        AddressKind::Subaddress => address.spend.compress().to_bytes(),
    };
    let mut challenge = Vec::with_capacity(256);
    for field in [
        message_hash,
        proof.shared_secret,
        x.compress().to_bytes(),
        y.compress().to_bytes(),
        separator,
        transaction_key.compress().to_bytes(),
        address.view.compress().to_bytes(),
        spend,
    ] {
        challenge.extend_from_slice(&field);
    }
    Scalar::from_bytes_mod_order(cn_fast_hash(&challenge)) == c
}

/// Decode the wallet's textual OutProofV2 envelope into guest tuple fields.
pub fn decode_out_proof(text: &str, additional_key_count: usize) -> Result<Vec<OutProofV2>> {
    let body = text
        .strip_prefix(OUT_PROOF_HEADER)
        .context("payment proof is not OutProofV2")?;
    ensure!(body.is_ascii(), "OutProofV2 body is not ASCII");
    let expected_tuples = additional_key_count
        .checked_add(1)
        .context("payment proof tuple count overflow")?;
    let expected_length = expected_tuples
        .checked_mul(OUT_PROOF_TUPLE_CHARS)
        .context("payment proof length overflow")?;
    ensure!(
        body.len() == expected_length,
        "OutProofV2 tuple count does not match transaction keys"
    );
    let mut tuples = Vec::with_capacity(expected_tuples);
    for index in 0..expected_tuples {
        let tuple = &body[index * OUT_PROOF_TUPLE_CHARS..(index + 1) * OUT_PROOF_TUPLE_CHARS];
        let shared = decode_monero_base58(&tuple[..44])?;
        let signature = decode_monero_base58(&tuple[44..])?;
        ensure!(
            shared.len() == 32 && signature.len() == 64,
            "invalid OutProofV2 tuple size"
        );
        tuples.push(OutProofV2 {
            shared_secret: shared.try_into().expect("checked shared-secret size"),
            c: signature[..32].try_into().expect("checked signature size"),
            r: signature[32..].try_into().expect("checked signature size"),
        });
    }
    Ok(tuples)
}

/// Split the daemon's canonical pruned transaction at the exact prefix/base
/// boundary used by the guest.
pub fn split_pruned_transaction(encoded_hex: &str) -> Result<(Vec<u8>, Vec<u8>, usize, usize)> {
    let TransactionParts {
        prefix,
        base,
        prunable,
        output_count,
        additional_keys,
        ..
    } = split_transaction_parts(encoded_hex, "pruned transaction")?;
    ensure!(
        prunable.is_empty(),
        "pruned transaction contains trailing data"
    );
    Ok((prefix, base, output_count, additional_keys.len()))
}

/// Derive the consensus transaction ID from exact full v2 transaction bytes.
/// This binds wallet-returned raw bytes to the precommitted txid before those
/// bytes may be propagated through a second daemon.
pub fn transaction_blob_id(encoded_hex: &str) -> Result<[u8; 32]> {
    let parts = split_transaction_parts(encoded_hex, "full transaction")?;
    ensure!(
        !parts.prunable.is_empty(),
        "full transaction omitted RingCT prunable data"
    );
    Ok(pruned_transaction_id(
        &parts.prefix,
        &parts.base,
        cn_fast_hash(&parts.prunable),
    ))
}

/// Return the fee committed by the full transaction's RingCT base.
pub fn transaction_blob_fee(encoded_hex: &str) -> Result<u64> {
    let parts = split_transaction_parts(encoded_hex, "full transaction")?;
    ensure!(
        !parts.prunable.is_empty(),
        "full transaction omitted RingCT prunable data"
    );
    Ok(parts.fee)
}

/// Return the exact real-input key images committed by a full transaction.
/// These are independently decoded from the wallet-returned transaction bytes
/// so wallet RPC reservation metadata is never trusted on its own.
pub fn transaction_blob_key_images(encoded_hex: &str) -> Result<Vec<String>> {
    let parts = split_transaction_parts(encoded_hex, "full transaction")?;
    ensure!(
        !parts.prunable.is_empty(),
        "full transaction omitted RingCT prunable data"
    );
    let mut unique = std::collections::HashSet::new();
    let key_images = parts
        .input_key_images
        .into_iter()
        .map(hex::encode)
        .collect::<Vec<_>>();
    ensure!(
        key_images.iter().all(|key_image| unique.insert(key_image)),
        "payment transaction repeats an input key image"
    );
    Ok(key_images)
}

/// Return the exact number of outputs committed by a full transaction.
/// Wallet maintenance uses this to ensure `sweep_single` honored the fixed
/// fanout before the signed bytes become relayable.
pub fn transaction_blob_output_count(encoded_hex: &str) -> Result<usize> {
    let parts = split_transaction_parts(encoded_hex, "full transaction")?;
    ensure!(
        !parts.prunable.is_empty(),
        "full transaction omitted RingCT prunable data"
    );
    Ok(parts.output_count)
}

struct TransactionParts {
    prefix: Vec<u8>,
    base: Vec<u8>,
    prunable: Vec<u8>,
    output_count: usize,
    fee: u64,
    primary_key: [u8; 32],
    additional_keys: Vec<[u8; 32]>,
    input_key_images: Vec<[u8; 32]>,
}

fn split_transaction_parts(encoded_hex: &str, description: &str) -> Result<TransactionParts> {
    let bytes = decode_hex_nonempty(encoded_hex, description)?;
    let mut reader = Cursor::new(&bytes);
    ensure!(
        reader.varint()? == 2,
        "payment transaction version is not 2"
    );
    ensure!(
        reader.varint()? == 0,
        "payment transaction unlock_time is not zero"
    );
    let input_count = reader.nonzero_count(MAX_INPUTS)?;
    let mut input_key_images = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        ensure!(reader.byte()? == 0x02, "unsupported transaction input type");
        reader.varint()?;
        ensure!(
            reader.varint()? == 16,
            "transaction input ring does not have 16 members"
        );
        for _ in 0..16 {
            reader.varint()?;
        }
        input_key_images.push(
            reader
                .take(32)?
                .try_into()
                .expect("exact transaction input key image"),
        );
    }
    let output_count = reader.nonzero_count(MAX_OUTPUTS)?;
    for _ in 0..output_count {
        reader.varint()?;
        ensure!(reader.byte()? == 0x03, "payment output is not a tagged key");
        reader.take(32)?;
        reader.byte()?;
    }
    let extra_length = reader.count(MAX_EXTRA)?;
    let extra = reader.take(extra_length)?;
    let prefix_end = reader.position;
    let extra_keys = parse_extra(extra, output_count)?;

    let base_start = reader.position;
    ensure!(
        reader.varint()? == 6,
        "RingCT type is not BulletproofPlus (6)"
    );
    let fee = reader.varint()?;
    reader.take(
        output_count
            .checked_mul(8)
            .context("ECDH field size overflow")?,
    )?;
    reader.take(
        output_count
            .checked_mul(32)
            .context("commitment size overflow")?,
    )?;
    let base_end = reader.position;
    Ok(TransactionParts {
        prefix: bytes[..prefix_end].to_vec(),
        base: bytes[base_start..base_end].to_vec(),
        prunable: bytes[base_end..].to_vec(),
        output_count,
        fee,
        primary_key: extra_keys.primary,
        additional_keys: extra_keys.additional,
        input_key_images,
    })
}

struct TransactionExtraKeys {
    primary: [u8; 32],
    additional: Vec<[u8; 32]>,
}

fn parse_extra(extra: &[u8], output_count: usize) -> Result<TransactionExtraKeys> {
    let mut reader = Cursor::new(extra);
    let mut primary = None;
    let mut additional = None;
    while !reader.finished() {
        match reader.byte()? {
            0x00 => {
                let remaining = reader.remaining();
                ensure!(remaining < 255, "transaction padding is too long");
                ensure!(
                    reader.take(remaining)?.iter().all(|byte| *byte == 0),
                    "malformed padding"
                );
            }
            0x01 => {
                ensure!(primary.is_none(), "duplicate primary transaction key");
                primary = Some(
                    reader
                        .take(32)?
                        .try_into()
                        .expect("exact primary transaction key"),
                );
            }
            0x02 => {
                let length = reader.count(255)?;
                reader.take(length)?;
            }
            0x03 => {
                let length = reader.nonzero_count(MAX_EXTRA)?;
                let field = reader.take(length)?;
                let mut nested = Cursor::new(field);
                nested.varint()?;
                nested.take(32)?;
                nested.finish()?;
            }
            0x04 => {
                ensure!(
                    additional.is_none(),
                    "duplicate additional transaction keys"
                );
                let count = reader.count(MAX_OUTPUTS)?;
                ensure!(
                    count == output_count,
                    "additional transaction key count mismatch"
                );
                let encoded = reader.take(
                    count
                        .checked_mul(32)
                        .context("additional key size overflow")?,
                )?;
                additional = Some(
                    encoded
                        .chunks_exact(32)
                        .map(|key| key.try_into().expect("exact additional transaction key"))
                        .collect(),
                );
            }
            0xde => {
                let length = reader.count(MAX_EXTRA)?;
                reader.take(length)?;
            }
            tag => bail!("unsupported transaction extra tag 0x{tag:02x}"),
        }
    }
    Ok(TransactionExtraKeys {
        primary: primary.context("primary transaction key is missing")?,
        additional: additional.unwrap_or_default(),
    })
}

pub fn randomx_seed_height(height: u64) -> u64 {
    const EPOCH_BLOCKS: u64 = 2048;
    const SEED_LAG: u64 = 64;
    if height <= EPOCH_BLOCKS + SEED_LAG {
        0
    } else {
        (height - SEED_LAG - 1) & !(EPOCH_BLOCKS - 1)
    }
}

pub fn meets_difficulty(hash: [u8; 32], difficulty: u128) -> bool {
    difficulty != 0 && (BigUint::from_bytes_le(&hash) * difficulty).bits() <= 256
}

pub fn tree_hash(leaves: &[[u8; HASH_BYTES]]) -> Result<[u8; HASH_BYTES]> {
    ensure!(!leaves.is_empty(), "transaction tree cannot be empty");
    match leaves.len() {
        1 => Ok(leaves[0]),
        2 => Ok(hash_pair(leaves[0], leaves[1])),
        count => {
            let mut lower = 1usize;
            while lower * 2 < count {
                lower *= 2;
            }
            let unpaired = 2 * lower - count;
            let mut level = Vec::with_capacity(lower);
            level.extend_from_slice(&leaves[..unpaired]);
            for pair in leaves[unpaired..].chunks_exact(2) {
                level.push(hash_pair(pair[0], pair[1]));
            }
            while level.len() > 1 {
                let mut next = Vec::with_capacity(level.len() / 2);
                for pair in level.chunks_exact(2) {
                    next.push(hash_pair(pair[0], pair[1]));
                }
                level = next;
            }
            Ok(level[0])
        }
    }
}

pub fn tree_path(leaves: &[[u8; HASH_BYTES]], target: usize) -> Result<Vec<[u8; HASH_BYTES]>> {
    ensure!(
        !leaves.is_empty() && target < leaves.len(),
        "invalid transaction tree target"
    );
    if leaves.len() == 1 {
        return Ok(Vec::new());
    }
    let count = leaves.len();
    let mut lower = 1usize;
    while lower * 2 < count {
        lower *= 2;
    }
    let unpaired = 2 * lower - count;
    let mut path = Vec::new();
    let mut level = Vec::with_capacity(lower);
    level.extend_from_slice(&leaves[..unpaired]);
    for (pair_index, pair) in leaves[unpaired..].chunks_exact(2).enumerate() {
        let first = unpaired + 2 * pair_index;
        if target == first {
            path.push(pair[1]);
        } else if target == first + 1 {
            path.push(pair[0]);
        }
        level.push(hash_pair(pair[0], pair[1]));
    }
    let mut position = if target < unpaired {
        target
    } else {
        unpaired + (target - unpaired) / 2
    };
    while level.len() > 1 {
        path.push(level[position ^ 1]);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_pair(pair[0], pair[1]));
        }
        position /= 2;
        level = next;
    }
    Ok(path)
}

pub fn hashing_blob(block: &DaemonBlock) -> Result<Vec<u8>> {
    let mut leaves = Vec::with_capacity(block.tx_hashes.len() + 1);
    leaves.push(decode_hash(&block.miner_tx_hash, "miner txid")?);
    for txid in &block.tx_hashes {
        leaves.push(decode_hash(txid, "transaction ID")?);
    }
    let mut output = Vec::with_capacity(128);
    write_varint(block.major_version, &mut output);
    write_varint(block.minor_version, &mut output);
    write_varint(block.timestamp, &mut output);
    output.extend_from_slice(&decode_hash(&block.previous_hash, "previous block hash")?);
    output.extend_from_slice(&block.nonce.to_le_bytes());
    output.extend_from_slice(&tree_hash(&leaves)?);
    write_varint(
        u64::try_from(leaves.len()).context("transaction count does not fit u64")?,
        &mut output,
    );
    ensure!(output.len() <= 128, "hashing blob exceeds guest bound");
    Ok(output)
}

pub fn link_id(blob: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(blob.len() + 10);
    write_varint(blob.len() as u64, &mut input);
    input.extend_from_slice(blob);
    cn_fast_hash(&input)
}

fn hashing_blob_root(blob: &[u8]) -> Result<[u8; 32]> {
    let mut reader = Cursor::new(blob);
    reader.varint()?;
    reader.varint()?;
    reader.varint()?;
    reader.take(32 + 4)?;
    let root = reader.take(32)?.try_into().expect("checked root length");
    reader.varint()?;
    reader.finish()?;
    Ok(root)
}

fn validate_block_header(block: &DaemonBlock) -> Result<()> {
    ensure!(
        block.major_version == 16,
        "unsupported Monero block major version"
    );
    ensure!(
        block.minor_version <= u64::from(u8::MAX),
        "block minor version is too large"
    );
    ensure!(!block.orphan, "daemon returned an orphan block");
    decode_hash(&block.block_hash, "block hash")?;
    decode_hash(&block.previous_hash, "previous block hash")?;
    decode_hash(&block.miner_tx_hash, "miner txid")?;
    ensure!(
        block.tx_hashes.len() <= MAX_BLOCK_TRANSACTIONS,
        "block transaction count exceeds the host safety bound"
    );
    Ok(())
}

fn pruned_transaction_id(prefix: &[u8], base: &[u8], prunable_hash: [u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 96];
    input[..32].copy_from_slice(&cn_fast_hash(prefix));
    input[32..64].copy_from_slice(&cn_fast_hash(base));
    input[64..].copy_from_slice(&prunable_hash);
    cn_fast_hash(&input)
}

fn hash_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(&left);
    input[32..].copy_from_slice(&right);
    cn_fast_hash(&input)
}

fn cn_fast_hash(input: &[u8]) -> [u8; 32] {
    let mut output = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(input);
    hasher.finalize(&mut output);
    output
}

fn decode_hash(value: &str, description: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).with_context(|| format!("decoding {description}"))?;
    ensure!(bytes.len() == 32, "{description} must be exactly 32 bytes");
    Ok(bytes.try_into().expect("checked hash length"))
}

fn decode_hex_nonempty(value: &str, description: &str) -> Result<Vec<u8>> {
    ensure!(!value.is_empty(), "{description} is empty");
    hex::decode(value).with_context(|| format!("decoding {description}"))
}

fn decode_base58_block(encoded: &[u8], output: &mut [u8]) -> Result<()> {
    let expected =
        encoded_block_size(output.len()).context("unsupported decoded Base58 block size")?;
    ensure!(encoded.len() == expected, "wrong Monero Base58 block size");
    let mut value = 0u64;
    for character in encoded {
        let digit = BASE58_ALPHABET
            .iter()
            .position(|candidate| candidate == character)
            .context("invalid Monero Base58 character")? as u64;
        value = value
            .checked_mul(58)
            .and_then(|current| current.checked_add(digit))
            .context("Monero Base58 block overflow")?;
    }
    if output.len() < 8 {
        let bits = output.len() * 8;
        ensure!(
            value < (1u64 << bits),
            "Monero Base58 block is out of range"
        );
    }
    for byte in output.iter_mut().rev() {
        *byte = value as u8;
        value >>= 8;
    }
    ensure!(value == 0, "Monero Base58 block overflow");
    Ok(())
}

fn decode_monero_base58(encoded: &str) -> Result<Vec<u8>> {
    ensure!(encoded.is_ascii(), "Monero Base58 text is not ASCII");
    let full_blocks = encoded.len() / 11;
    let tail_chars = encoded.len() % 11;
    let tail_bytes = if tail_chars == 0 {
        0
    } else {
        decoded_block_size(tail_chars).context("invalid Monero Base58 tail size")?
    };
    let mut output = vec![0u8; full_blocks * 8 + tail_bytes];
    for block in 0..full_blocks {
        decode_base58_block(
            &encoded.as_bytes()[block * 11..(block + 1) * 11],
            &mut output[block * 8..(block + 1) * 8],
        )?;
    }
    if tail_chars != 0 {
        decode_base58_block(
            &encoded.as_bytes()[full_blocks * 11..],
            &mut output[full_blocks * 8..],
        )?;
    }
    ensure!(
        encode_monero_base58(&output) == encoded,
        "noncanonical Monero Base58 encoding"
    );
    Ok(output)
}

fn encode_monero_base58(bytes: &[u8]) -> String {
    let mut output = String::new();
    for block in bytes.chunks(8) {
        let encoded_size = encoded_block_size(block.len()).expect("chunks have supported sizes");
        let mut value = 0u64;
        for byte in block {
            value = (value << 8) | u64::from(*byte);
        }
        let mut encoded = vec![b'1'; encoded_size];
        for character in encoded.iter_mut().rev() {
            *character = BASE58_ALPHABET[(value % 58) as usize];
            value /= 58;
        }
        output.push_str(std::str::from_utf8(&encoded).expect("Base58 alphabet is ASCII"));
    }
    output
}

const fn encoded_block_size(decoded: usize) -> Option<usize> {
    const SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    if decoded <= 8 {
        Some(SIZES[decoded])
    } else {
        None
    }
}

fn decoded_block_size(encoded: usize) -> Option<usize> {
    (1..=8).find(|decoded| encoded_block_size(*decoded) == Some(encoded))
}

fn write_varint(mut value: u64, output: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .context("input offset overflow")?;
        let result = self
            .bytes
            .get(self.position..end)
            .context("truncated canonical Monero encoding")?;
        self.position = end;
        Ok(result)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for index in 0..10 {
            let byte = self.byte()?;
            ensure!(index != 9 || byte <= 1, "Monero varint overflows u64");
            value |= u64::from(byte & 0x7f) << (index * 7);
            if byte & 0x80 == 0 {
                ensure!(index == 0 || byte != 0, "noncanonical Monero varint");
                return Ok(value);
            }
        }
        bail!("unterminated Monero varint")
    }

    fn count(&mut self, maximum: usize) -> Result<usize> {
        let value = usize::try_from(self.varint()?).context("count does not fit usize")?;
        ensure!(value <= maximum, "encoded collection exceeds host bound");
        Ok(value)
    }

    fn nonzero_count(&mut self, maximum: usize) -> Result<usize> {
        let value = self.count(maximum)?;
        ensure!(value != 0, "encoded collection must not be empty");
        Ok(value)
    }

    const fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn finish(self) -> Result<()> {
        ensure!(
            self.finished(),
            "trailing bytes in canonical Monero encoding"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    mod failover;
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        sync::Arc,
        thread,
        time::{Duration, Instant},
    };

    const STANDARD: &str = "4ADT1BtbxqEWeMKp9GgPr2NeyJXXtNxvoDawpyA4WpzFcGcoHUvXeijE66DNfohE9r1bQYaBiQjEtKE7CtkTdLwiDznFzra";
    const SUBADDRESS: &str = "8AW7SotwFrqfAKnibspuuhfowW4g3asvpQvdrTmPcpNr2GmXPtBBSxUPZQATAt8Vw2hiX9GDyxB4tMNgHjwt8qYsCeFDVvn";

    #[test]
    fn fixed_guest_address_domain_matches_vectors() {
        assert_eq!(
            validate_mainnet_address(STANDARD).unwrap(),
            AddressKind::Standard
        );
        assert_eq!(
            validate_mainnet_address(SUBADDRESS).unwrap(),
            AddressKind::Subaddress
        );
        let mut corrupted = STANDARD.as_bytes().to_vec();
        corrupted[94] = b'1';
        assert!(validate_mainnet_address(std::str::from_utf8(&corrupted).unwrap()).is_err());
    }

    #[test]
    fn payment_message_is_exact_lowercase_domain() {
        assert_eq!(
            payment_proof_message([0xab; 32]),
            format!("ETH-XMR-SWAP/1:{}", "ab".repeat(32))
        );
    }

    #[test]
    fn pinned_hashing_blob_and_link_id_match_monero() {
        let blob = hex::decode(concat!(
            "1010839e9fd306ddf0aaea2b6f4335030834756d5d4c40edd28a091d83ec03069a2d04",
            "6e77aa528a035600f81d4fc4a94dc933d3438d85087c30015792e4e159a6779080cc1",
            "25f559c92ef09"
        ))
        .unwrap();
        assert_eq!(
            hex::encode(link_id(&blob)),
            "0bf187703bf5caf6b0e5c136db30645c8ad5ee991b68515027eda2d7308a363b"
        );
    }

    #[test]
    fn randomx_seed_height_matches_monero_epoch_boundaries() {
        assert_eq!(randomx_seed_height(0), 0);
        assert_eq!(randomx_seed_height(2_048 + 64), 0);
        assert_eq!(randomx_seed_height(2_048 + 64 + 1), 2_048);
        assert_eq!(randomx_seed_height(2 * 2_048 + 64), 2_048);
        assert_eq!(randomx_seed_height(2 * 2_048 + 64 + 1), 2 * 2_048);
        assert_eq!(randomx_seed_height(3_727_300), 3_725_312);
    }

    #[test]
    fn pinned_pruned_transaction_split_and_txid_match_monero() {
        let (prefix_text, base_text) = pinned_pruned_parts();
        let joined = format!("{prefix_text}{base_text}");
        let (prefix, base, outputs, additional) = split_pruned_transaction(&joined).unwrap();
        assert_eq!(hex::encode(&prefix), prefix_text);
        assert_eq!(hex::encode(&base), base_text);
        assert_eq!(outputs, 3);
        assert_eq!(additional, 3);
        assert_eq!(
            hex::encode(pruned_transaction_id(&prefix, &base, [0xa5; 32])),
            "40f0160a5586076f0ccd307c4b60a54da508886a90a00ca891f205636af1776d"
        );
        assert!(split_pruned_transaction(&format!("{joined}00")).is_err());
        assert_eq!(
            transaction_blob_id(&format!("{joined}00")).unwrap(),
            pruned_transaction_id(&prefix, &base, cn_fast_hash(&[0]))
        );
        assert_eq!(
            transaction_blob_key_images(&format!("{joined}00")).unwrap(),
            vec!["5373b920e949c96b150788a24ccaf02e1a207d1354b218aaf41ec4d8fcaadbbe"]
        );
        assert_eq!(
            transaction_blob_output_count(&format!("{joined}00")).unwrap(),
            3
        );
    }

    fn pinned_pruned_parts() -> (&'static str, &'static str) {
        const PREFIX: &str = concat!(
            "0200010200100102030405060708090a0b0c0d0e0f105373b920e949c96b150788a24c",
            "caf02e1a207d1354b218aaf41ec4d8fcaadbbe03000352663c562d51bb25e2e5e4931",
            "689a372d090d4b0abb914c4fe5b54208ef358220000039dca9c06dd993da5bd9b83bb9",
            "0187e0980511ea4d0cce411469c1d1e4702b256c10003fd1fb9b7b6b16e7540c52472",
            "e4a0d060ca0ddcdfaa812d2ceccdf2a33fab659202830101801f40eaaee1ef8723279a2",
            "8b2cf4037b889dad222604678748b53ed0db0db9204039e286d335160c6ff6ea5d8c7c",
            "5d506ae35ccf8f4dde523f3e55a97b716d12866245f97b8446a5aa8e5ce5d536665ce",
            "cdb3d2e0523fc04a7c4296de2c47c9bf06eec0332b78793d66ab6993a41f7b270405",
            "e546fc239af64d9ab7579c550c24a3"
        );
        const BASE: &str = concat!(
            "060000000000000000009eae483c00f083b500000000000000007e9fc9714d532b1eae",
            "9faa2911ab062325b1dca325b0a73a2dba1e9e2385d850c8b58a27b24c4382e9accaa",
            "df42388495af7d93928d6ad80f22d5d4d7426efd51b3b55d4a7abc04ffa4f68b07f2",
            "5130564c217e5876f8d032c805e991846ebb6"
        );
        (PREFIX, BASE)
    }

    #[test]
    fn out_proof_v2_text_preserves_monero_tuple_order() {
        let shared: [u8; 32] =
            hex::decode("b5690610f7767b4dea8484e083e4f07a174a630799e7d2397d12715cab2064f5")
                .unwrap()
                .try_into()
                .unwrap();
        let c: [u8; 32] =
            hex::decode("865125705c9d425f4546fa6d02c430793041a115810d4df593706adf2ff4dd07")
                .unwrap()
                .try_into()
                .unwrap();
        let r: [u8; 32] =
            hex::decode("78704cdd6bf03734520a39f8a8dbfbe719448e543ad4e196bd5d98b140371508")
                .unwrap()
                .try_into()
                .unwrap();
        let mut signature = Vec::from(c);
        signature.extend_from_slice(&r);
        let text = format!(
            "{OUT_PROOF_HEADER}{}{}",
            encode_monero_base58(&shared),
            encode_monero_base58(&signature)
        );
        let decoded = decode_out_proof(&text, 0).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].shared_secret, shared);
        assert_eq!(decoded[0].c, c);
        assert_eq!(decoded[0].r, r);
        assert!(decode_out_proof(&format!("{text}1"), 0).is_err());
    }

    #[tokio::test]
    async fn witness_builder_matches_pinned_payment_and_mocked_blockchain() {
        let fixture = Arc::new(network_fixture());
        let (daemon_url, daemon_server) = serve_requests(5, {
            let fixture = Arc::clone(&fixture);
            move |request| primary_response(request, &fixture)
        });
        let daemon = MoneroDaemon::new(daemon_url).unwrap();
        let prepared = WitnessBuilder::new(&daemon)
            .build(
                fixture.statement.clone(),
                fixture.payment_txid,
                &fixture.proof_text,
            )
            .await
            .unwrap();

        assert_eq!(prepared.payment_height, fixture.payment_height);
        assert_eq!(prepared.work_height, fixture.payment_height);
        assert_eq!(prepared.payment_block_hash, fixture.block_hash);
        assert_eq!(prepared.work_block_hash, fixture.block_hash);
        assert_eq!(prepared.public_values.statement, fixture.statement);
        assert_eq!(prepared.public_values.txid, fixture.payment_txid);
        assert_eq!(prepared.witness.randomx_key, [0x77; 32]);
        let verified = verify_with_hasher(&prepared.encoded, |key, blob| {
            assert_eq!(key, &[0x77; 32]);
            assert_eq!(blob, fixture.hashing_blob.as_slice());
            [0; 32]
        })
        .unwrap();
        assert_eq!(verified, prepared.public_values);

        daemon_server.join().unwrap();
    }

    struct NetworkFixture {
        statement: Statement,
        payment_txid: [u8; 32],
        payment_txid_hex: String,
        payment_height: u64,
        seed_height: u64,
        pruned_transaction: String,
        proof_text: String,
        miner_transaction: Vec<u8>,
        miner_txid: [u8; 32],
        other_txid: [u8; 32],
        hashing_blob: Vec<u8>,
        block_hash: [u8; 32],
    }

    fn network_fixture() -> NetworkFixture {
        network_fixture_at_height(3_123_456)
    }

    fn network_fixture_at_height(payment_height: u64) -> NetworkFixture {
        const ADDRESS: &str = "4AdjxfpurQh3jkGXBaUCK19GEkqd6h4AfeYK9bfu4JT9eRNGSunPdhd43yGQYLWKxshBnnq8nRkFfPcUwfqpihwJM2iZnGr";
        let (prefix, base) = pinned_pruned_parts();
        let payment_txid: [u8; 32] =
            hex::decode("40f0160a5586076f0ccd307c4b60a54da508886a90a00ca891f205636af1776d")
                .unwrap()
                .try_into()
                .unwrap();
        let shared =
            hex::decode("b5690610f7767b4dea8484e083e4f07a174a630799e7d2397d12715cab2064f5")
                .unwrap();
        let mut signature =
            hex::decode("865125705c9d425f4546fa6d02c430793041a115810d4df593706adf2ff4dd07")
                .unwrap();
        signature.extend_from_slice(
            &hex::decode("78704cdd6bf03734520a39f8a8dbfbe719448e543ad4e196bd5d98b140371508")
                .unwrap(),
        );
        let tuple = format!(
            "{}{}",
            encode_monero_base58(&shared),
            encode_monero_base58(&signature)
        );
        let proof_text = format!("{OUT_PROOF_HEADER}{}", tuple.repeat(4));
        let miner_transaction = test_miner_transaction(payment_height);
        let miner_txid = test_miner_txid(&miner_transaction);
        let other_txid = [0x99; 32];
        let block = DaemonBlock {
            height: payment_height,
            blob_hex: String::new(),
            block_hash: String::new(),
            major_version: 16,
            minor_version: 16,
            timestamp: 1_700_000_001,
            previous_hash: hex::encode([0x44; 32]),
            nonce: 1,
            miner_tx_hash: hex::encode(miner_txid),
            tx_hashes: vec![hex::encode(payment_txid), hex::encode(other_txid)],
            pow_hash: Some(hex::encode([0; 32])),
            wide_difficulty: "0x1".into(),
            orphan: false,
        };
        let hashing_blob = hashing_blob(&block).unwrap();
        let block_hash = link_id(&hashing_blob);
        NetworkFixture {
            statement: Statement {
                swap_id: [0x11; 32],
                recipient_address: ADDRESS.as_bytes().try_into().unwrap(),
                winning_xmr_amount: 4_200_000_000,
                min_payment_height: payment_height,
                randomx_difficulty: 1,
            },
            payment_txid,
            payment_txid_hex: hex::encode(payment_txid),
            payment_height,
            seed_height: randomx_seed_height(payment_height),
            pruned_transaction: format!("{prefix}{base}"),
            proof_text,
            miner_transaction,
            miner_txid,
            other_txid,
            hashing_blob,
            block_hash,
        }
    }

    fn test_miner_transaction(height: u64) -> Vec<u8> {
        let mut transaction = Vec::new();
        for value in [2, height + 60, 1] {
            write_varint(value, &mut transaction);
        }
        transaction.push(0xff);
        write_varint(height, &mut transaction);
        write_varint(1, &mut transaction);
        write_varint(600_000_000_000, &mut transaction);
        transaction.push(0x03);
        transaction.extend_from_slice(&[0x33; 32]);
        transaction.push(0x42);
        write_varint(33, &mut transaction);
        transaction.push(0x01);
        transaction.extend_from_slice(&[0x55; 32]);
        transaction.push(0);
        transaction
    }

    fn test_miner_txid(transaction: &[u8]) -> [u8; 32] {
        let prefix_length = transaction.len() - 1;
        let mut input = [0; 96];
        input[..32].copy_from_slice(&cn_fast_hash(&transaction[..prefix_length]));
        input[32..64].copy_from_slice(&cn_fast_hash(&transaction[prefix_length..]));
        cn_fast_hash(&input)
    }

    fn primary_response(request: &str, fixture: &NetworkFixture) -> String {
        let (path, body) = request_parts(request);
        match path {
            "/get_info" => json!({
                "height": fixture.payment_height + 1,
                "top_block_hash": hex::encode(fixture.block_hash),
                "busy_syncing": false,
                "synchronized": true,
                "mainnet": true,
                "status": "OK",
                "untrusted": false
            })
            .to_string(),
            "/get_transactions" => {
                let requested = body["txs_hashes"][0].as_str().unwrap();
                let transaction = if requested.eq_ignore_ascii_case(&fixture.payment_txid_hex) {
                    assert_eq!(body["prune"], true);
                    assert_eq!(body["split"], true);
                    json!({
                        "pruned_as_hex": fixture.pruned_transaction,
                        "prunable_hash": hex::encode([0xa5; 32]),
                        "tx_hash": fixture.payment_txid_hex,
                        "block_height": fixture.payment_height,
                        "in_pool": false,
                        "double_spend_seen": false
                    })
                } else {
                    assert_eq!(requested, hex::encode(fixture.miner_txid));
                    assert_eq!(body["prune"], false);
                    assert_eq!(body["split"], false);
                    json!({
                        // Some monerod releases use the split response for a
                        // coinbase transaction even when both request flags
                        // are false. It is complete because coinbase has no
                        // prunable RingCT data.
                        "pruned_as_hex": hex::encode(&fixture.miner_transaction),
                        "tx_hash": hex::encode(fixture.miner_txid),
                        "block_height": fixture.payment_height,
                        "in_pool": false,
                        "double_spend_seen": false
                    })
                };
                json!({
                    "status": "OK",
                    "untrusted": false,
                    "missed_tx": [],
                    "txs": [transaction]
                })
                .to_string()
            }
            "/json_rpc" => {
                let result = match body["method"].as_str().unwrap() {
                    "get_block" => {
                        assert_eq!(body["params"]["height"], fixture.payment_height);
                        json!({
                            "blob": hex::encode(&fixture.hashing_blob),
                            "block_header": payment_header(fixture),
                            "miner_tx_hash": hex::encode(fixture.miner_txid),
                            "json": json!({
                                "major_version": 16,
                                "minor_version": 16,
                                "timestamp": 1_700_000_001u64,
                                "prev_id": hex::encode([0x44; 32]),
                                "nonce": 1,
                                "tx_hashes": [
                                    fixture.payment_txid_hex.clone(),
                                    hex::encode(fixture.other_txid)
                                ]
                            }).to_string(),
                            "status": "OK",
                            "untrusted": false
                        })
                    }
                    "get_block_header_by_height" => header_for_height(fixture, &body),
                    method => panic!("unexpected primary JSON-RPC method {method}"),
                };
                json_rpc_result(&body, result)
            }
            path => panic!("unexpected primary path {path}"),
        }
    }

    fn header_for_height(fixture: &NetworkFixture, body: &Value) -> Value {
        let height = body["params"]["height"].as_u64().unwrap();
        if height == fixture.payment_height {
            json!({
                "block_header": payment_header(fixture),
                "status": "OK",
                "untrusted": false
            })
        } else {
            assert_eq!(height, fixture.seed_height);
            json!({
                "block_header": {
                    "hash": hex::encode([0x77; 32]),
                    "height": fixture.seed_height,
                    "major_version": 16,
                    "minor_version": 16,
                    "timestamp": 1_699_000_000u64,
                    "prev_hash": hex::encode([0x66; 32]),
                    "nonce": 0,
                    "miner_tx_hash": hex::encode([0x55; 32]),
                    "num_txes": 0,
                    "orphan_status": false,
                    "pow_hash": "",
                    "wide_difficulty": "0x1"
                },
                "status": "OK",
                "untrusted": false
            })
        }
    }

    fn payment_header(fixture: &NetworkFixture) -> Value {
        json!({
            "hash": hex::encode(fixture.block_hash),
            "height": fixture.payment_height,
            "major_version": 16,
            "minor_version": 16,
            "timestamp": 1_700_000_001u64,
            "prev_hash": hex::encode([0x44; 32]),
            "nonce": 1,
            "miner_tx_hash": hex::encode(fixture.miner_txid),
            "num_txes": 2,
            "orphan_status": false,
            "pow_hash": hex::encode([0; 32]),
            "wide_difficulty": "0x1"
        })
    }

    fn json_rpc_result(request: &Value, result: Value) -> String {
        json!({"jsonrpc": "2.0", "id": request["id"], "result": result}).to_string()
    }

    fn request_parts(request: &str) -> (&str, Value) {
        let request_line = request.lines().next().unwrap();
        let path = request_line.split_whitespace().nth(1).unwrap();
        let body = request.split_once("\r\n\r\n").unwrap().1;
        (path, serde_json::from_str(body).unwrap())
    }

    fn serve_requests<F>(count: usize, handler: F) -> (url::Url, thread::JoinHandle<()>)
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let started = Instant::now();
            let mut served = 0;
            while served < count && started.elapsed() < Duration::from_secs(15) {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accepting mock RPC request: {error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let request = read_http_request(&mut stream);
                let body = handler(&request);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
                stream.flush().unwrap();
                served += 1;
            }
            assert_eq!(
                served, count,
                "mock RPC did not receive every expected request"
            );
        });
        (format!("http://{address}").parse().unwrap(), server)
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> String {
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0, "client closed before sending headers");
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let headers = std::str::from_utf8(&request[..header_end]).unwrap();
        let content_length: usize = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(str::trim)
                    .map(str::parse)
            })
            .unwrap()
            .unwrap();
        while request.len() < header_end + content_length {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0, "client closed before sending body");
            request.extend_from_slice(&buffer[..read]);
        }
        request.truncate(header_end + content_length);
        String::from_utf8(request).unwrap()
    }

    #[test]
    fn tree_paths_cover_every_boundary_shape() {
        for count in 1..=65 {
            let leaves: Vec<[u8; 32]> = (0..count)
                .map(|index| {
                    let mut leaf = [0; 32];
                    leaf[..8].copy_from_slice(&(index as u64).to_le_bytes());
                    leaf
                })
                .collect();
            let expected = tree_hash(&leaves).unwrap();
            for target in 0..count {
                let path = tree_path(&leaves, target).unwrap();
                assert_eq!(verify_path(leaves[target], target, count, &path), expected);
            }
        }
    }

    fn verify_path(
        mut current: [u8; 32],
        index: usize,
        count: usize,
        path: &[[u8; 32]],
    ) -> [u8; 32] {
        if count == 1 {
            assert!(path.is_empty());
            return current;
        }
        let mut lower = 1usize;
        while lower * 2 < count {
            lower *= 2;
        }
        let unpaired = 2 * lower - count;
        let mut cursor = 0;
        let mut position;
        if index >= unpaired {
            let sibling = path[cursor];
            cursor += 1;
            current = if (index - unpaired) & 1 == 0 {
                hash_pair(current, sibling)
            } else {
                hash_pair(sibling, current)
            };
            position = unpaired + (index - unpaired) / 2;
        } else {
            position = index;
        }
        let mut width = lower;
        while width > 1 {
            let sibling = path[cursor];
            cursor += 1;
            current = if position & 1 == 0 {
                hash_pair(current, sibling)
            } else {
                hash_pair(sibling, current)
            };
            position /= 2;
            width /= 2;
        }
        assert_eq!(cursor, path.len());
        current
    }

    #[test]
    fn difficulty_boundaries_are_nontruncating_little_endian() {
        assert!(meets_difficulty([0; 32], u128::MAX));
        assert!(meets_difficulty([0xff; 32], 1));
        assert!(!meets_difficulty([0xff; 32], 2));
        assert!(!meets_difficulty([0; 32], 0));
    }

    proptest! {
        #[test]
        fn monero_base58_round_trips(bytes in proptest::collection::vec(any::<u8>(), 1..=128)) {
            let encoded = encode_monero_base58(&bytes);
            prop_assert_eq!(decode_monero_base58(&encoded).unwrap(), bytes);
        }

        #[test]
        fn varints_round_trip(value in any::<u64>()) {
            let mut encoded = Vec::new();
            write_varint(value, &mut encoded);
            let mut cursor = Cursor::new(&encoded);
            prop_assert_eq!(cursor.varint().unwrap(), value);
            prop_assert!(cursor.finish().is_ok());
        }
    }

    #[test]
    fn rejects_noncanonical_and_overflowing_varints() {
        for bytes in [&[0x80, 0x00][..], &[0x81, 0x00], &[0xff; 10]] {
            assert!(Cursor::new(bytes).varint().is_err());
        }
    }
}
