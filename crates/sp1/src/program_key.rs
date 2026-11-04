//! Offline-generated program identity for the exact reviewed guest and SP1 release.

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sp1_sdk::{HashableKey as _, SP1_CIRCUIT_VERSION, SP1VerifyingKey, network::NetworkClient};

use crate::{CHAINJUMP_ELF_SHA256, CHAINJUMP_EVM_PROGRAM_VKEY, CHAINJUMP_NETWORK_VK_HASH};

pub const SP1_SDK_VERSION: &str = "6.10.0";
pub const PROGRAM_KEY_SHA256: &str =
    "b9760ba56f5e475271e590e41eeffc29c08b0dc0b088925fe738e51270886a87";
pub const PROGRAM_KEY_BYTES: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../artifacts/chainjump-program-key.json"
));
const MAX_PROGRAM_KEY_BYTES: usize = 65_536;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProgramKeyArtifact {
    schema_version: u32,
    sp1_sdk_version: String,
    sp1_circuit_version: String,
    elf_sha256: String,
    evm_program_vkey: String,
    network_vk_hash: String,
    verifying_key: SP1VerifyingKey,
}

fn validate_key(key: &SP1VerifyingKey) -> Result<()> {
    ensure!(
        key.bytes32() == CHAINJUMP_EVM_PROGRAM_VKEY,
        "program key differs from the reviewed EVM verification key"
    );
    ensure!(
        format!("{:#x}", NetworkClient::get_vk_hash(key)?) == CHAINJUMP_NETWORK_VK_HASH,
        "program key differs from the reviewed Succinct Network verification key"
    );
    Ok(())
}

/// Canonical, public release artifact. This does not contain wallet keys or a witness.
pub fn encode(elf: &[u8], key: SP1VerifyingKey) -> Result<Vec<u8>> {
    ensure!(
        hex::encode(Sha256::digest(elf)) == CHAINJUMP_ELF_SHA256,
        "program key generation requires the reviewed guest ELF"
    );
    validate_key(&key)?;
    let artifact = ProgramKeyArtifact {
        schema_version: 1,
        sp1_sdk_version: SP1_SDK_VERSION.into(),
        sp1_circuit_version: SP1_CIRCUIT_VERSION.into(),
        elf_sha256: CHAINJUMP_ELF_SHA256.into(),
        evm_program_vkey: CHAINJUMP_EVM_PROGRAM_VKEY.into(),
        network_vk_hash: CHAINJUMP_NETWORK_VK_HASH.into(),
        verifying_key: key,
    };
    let mut bytes = serde_json::to_vec_pretty(&artifact)?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() <= MAX_PROGRAM_KEY_BYTES,
        "program key artifact is too large"
    );
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<SP1VerifyingKey> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_PROGRAM_KEY_BYTES,
        "program key artifact is empty or oversized"
    );
    let artifact: ProgramKeyArtifact =
        serde_json::from_slice(bytes).context("decoding the release program key")?;
    ensure!(
        artifact.schema_version == 1,
        "unsupported program key artifact schema"
    );
    ensure!(
        artifact.sp1_sdk_version == SP1_SDK_VERSION
            && artifact.sp1_circuit_version == SP1_CIRCUIT_VERSION,
        "program key artifact belongs to another SP1 SDK or circuit"
    );
    ensure!(
        artifact.elf_sha256 == CHAINJUMP_ELF_SHA256
            && artifact.evm_program_vkey == CHAINJUMP_EVM_PROGRAM_VKEY
            && artifact.network_vk_hash == CHAINJUMP_NETWORK_VK_HASH,
        "program key artifact belongs to another guest release"
    );
    validate_key(&artifact.verifying_key)?;
    Ok(artifact.verifying_key)
}

fn load_checked(bytes: &[u8]) -> Result<SP1VerifyingKey> {
    // Pin every serialized field before parsing; the key identifiers alone are
    // not a substitute for the release artifact's complete byte identity.
    ensure!(
        hex::encode(Sha256::digest(bytes)) == PROGRAM_KEY_SHA256,
        "embedded program key SHA-256 differs from the reviewed release"
    );
    decode(bytes)
}

/// Load immutable release data without setup, filesystem writes, or network access.
pub fn load() -> Result<SP1VerifyingKey> {
    load_checked(PROGRAM_KEY_BYTES)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use sp1_sdk::{Elf, Prover as _, ProverClient, ProvingKey as _};

    use super::*;

    #[test]
    fn embedded_key_loads_with_both_reviewed_identities() {
        let started = std::time::Instant::now();
        let key = load().unwrap();
        println!(
            "embedded program key load: {} us",
            started.elapsed().as_micros()
        );
        assert_eq!(key.bytes32(), CHAINJUMP_EVM_PROGRAM_VKEY);
        assert_eq!(
            format!("{:#x}", NetworkClient::get_vk_hash(&key).unwrap()),
            CHAINJUMP_NETWORK_VK_HASH
        );
        let manifest = include_str!("../Cargo.toml");
        assert!(manifest.contains(&format!("sp1-sdk = {{ version = \"={SP1_SDK_VERSION}\"")));
        assert!(encode(b"not the reviewed ELF", key).is_err());
    }

    #[test]
    fn complete_artifact_checksum_is_required() {
        let mut bytes = PROGRAM_KEY_BYTES.to_vec();
        bytes.push(b' '); // Semantically identical JSON must still match the release bytes.
        assert!(decode(&bytes).is_ok());
        assert!(load_checked(&bytes).is_err());
        assert!(load_checked(b"").is_err());
        assert!(load_checked(&PROGRAM_KEY_BYTES[..PROGRAM_KEY_BYTES.len() - 1]).is_err());
    }

    #[test]
    fn malformed_or_mismatched_artifacts_fail_closed() {
        for bytes in [&b""[..], &b"{"[..], &vec![b' '; MAX_PROGRAM_KEY_BYTES + 1]] {
            assert!(decode(bytes).is_err());
        }
        let original: Value = serde_json::from_slice(PROGRAM_KEY_BYTES).unwrap();
        for (field, replacement) in [
            ("schema_version", json!(2)),
            ("sp1_sdk_version", json!("6.3.0")),
            ("sp1_circuit_version", json!("dev")),
            ("elf_sha256", json!("00".repeat(32))),
            ("evm_program_vkey", json!(format!("0x{}", "00".repeat(32)))),
            ("network_vk_hash", json!(format!("0x{}", "00".repeat(32)))),
            ("unexpected", json!(true)),
        ] {
            let mut artifact = original.clone();
            artifact[field] = replacement;
            assert!(
                decode(&serde_json::to_vec(&artifact).unwrap()).is_err(),
                "{field}"
            );
        }
        let duplicate = String::from_utf8(PROGRAM_KEY_BYTES.to_vec())
            .unwrap()
            .replacen('{', "{\"schema_version\":1,", 1);
        assert!(decode(duplicate.as_bytes()).is_err());

        let mut wrong_key = original;
        wrong_key["verifying_key"]["vk"]["pc_start"][0] = json!(56589);
        assert!(decode(&serde_json::to_vec(&wrong_key).unwrap()).is_err());
    }

    #[tokio::test]
    async fn embedded_key_reproduces_from_the_current_guest() {
        crate::prover::ensure_release_circuit_mode().unwrap();
        let elf = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../chainjump/artifacts/chainjump-program"
        ));
        let key = load().unwrap();
        let prover = ProverClient::builder().light().build().await;
        let derived = prover.setup(Elf::from(elf.to_vec())).await.unwrap();
        assert_eq!(derived.verifying_key().bytes32(), key.bytes32());
        assert_eq!(
            encode(elf, derived.verifying_key().clone()).unwrap(),
            PROGRAM_KEY_BYTES
        );
    }
}
