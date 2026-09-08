//! Release tooling only: derive or reproduce a public program key without a network or signer.

use std::{fs, io::Write as _, path::PathBuf};

use anyhow::{Context as _, Result, ensure};
use chainjump_solver_sp1::{program_key, prover::ensure_release_circuit_mode};
use clap::Parser;
use sha2::{Digest as _, Sha256};
use sp1_sdk::{Elf, Prover as _, ProverClient, ProvingKey as _};

#[derive(Parser)]
struct Args {
    /// Exact reviewed guest ELF.
    #[arg(long)]
    elf: PathBuf,
    /// New artifact to create, or existing artifact to compare with --check.
    #[arg(long)]
    output: PathBuf,
    /// Reproduce and compare bytes without modifying the artifact.
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    ensure_release_circuit_mode()?;
    let elf = fs::read(&args.elf).context("reading guest ELF")?;
    ensure!(
        hex::encode(Sha256::digest(&elf)) == chainjump_solver_sp1::CHAINJUMP_ELF_SHA256,
        "program key generation requires the reviewed guest ELF"
    );
    let prover = ProverClient::builder().light().build().await;
    let key = prover.setup(Elf::from(elf.clone())).await?;
    let bytes = program_key::encode(&elf, key.verifying_key().clone())?;
    if args.check {
        ensure!(
            fs::read(&args.output).context("reading release program key")? == bytes,
            "generated program key differs from the release artifact"
        );
    } else {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args.output)
            .context("creating new program key artifact (existing files are never overwritten)")?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    println!(
        "program key SHA-256: {}",
        hex::encode(Sha256::digest(&bytes))
    );
    println!("program key bytes: {}", bytes.len());
    println!(
        "{}",
        if args.check {
            "reproduction: passed"
        } else {
            "artifact: created"
        }
    );
    Ok(())
}
