use std::{path::PathBuf, str::FromStr as _};

use alloy::primitives::B256;
use anyhow::Result;
use clap::{Parser, Subcommand};

use chainjump_solver::{
    Config, MAX_PROOF_REQUEST_ATTEMPTS, ProcessClients, artifacts::ArtifactPaths, logging,
    state::StateStore, workflow::parse_bytes32,
};
use chainjump_solver_sp1::{
    Sp1ProofService,
    prover::{account, adopt_request, format_prove, format_prove_per_billion_pgu, resume, submit},
};

#[derive(Parser)]
#[command(
    name = "chainjump-prover",
    version,
    about = "Deployment-candidate solver for Chainjump bonded ETH-to-XMR intent swaps"
)]
struct Cli {
    #[arg(long, default_value = "config/solver.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Query requester balance and the configured fail-closed cost cap.
    Account,
    /// Start bounded Groth16 proof generation at managed per-swap paths.
    Submit { swap_id: String },
    /// Resume proof generation at managed per-swap paths; may use a remaining bounded attempt.
    Resume { swap_id: String },
    /// Diagnostic override for automatic interrupted-request discovery.
    AdoptRequest { swap_id: String, request_id: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    logging::init(&config, &cli.config)?;
    let command = cli.command.name();
    tracing::info!(
        event = "process_started",
        process = "chainjump-prover",
        version = env!("CARGO_PKG_VERSION"),
        process.id = std::process::id(),
        command,
        config.path = %cli.config.display(),
        logging.level = ?config.logging.level,
        logging.format = ?config.logging.format,
        logging.redact_urls = config.logging.redact_urls,
        logging.stderr = config.logging.stderr,
        logging.file = config.logging.file.as_ref().map_or("disabled".into(), |path| path.display().to_string()),
        "prover command started"
    );

    let result: Result<()> = async {
        match cli.command {
            Command::Account => {
                let service = Sp1ProofService::new()?;
                let _clients = ProcessClients::new(&config).await?;
                let quote = account(&config, &service).await?;
                println!("requester: {}", quote.requester);
                println!("balance (PROVE): {}", format_prove(quote.balance_wei));
                println!(
                    "market price (PROVE/billion PGU): {}",
                    format_prove_per_billion_pgu(quote.market_price_per_pgu_wei)
                );
                println!("market price timestamp: {}", quote.market_price_as_of);
                println!(
                    "Groth16 base fee (PROVE): {}",
                    format_prove(u128::from(quote.base_fee_wei))
                );
                println!(
                    "configured price cap (PROVE/billion PGU): {}",
                    format_prove_per_billion_pgu(u128::from(quote.configured_price_per_pgu_wei))
                );
                println!("PGU limit: {}", quote.pgu_limit);
                println!(
                    "maximum request cost (PROVE): {}",
                    format_prove(quote.maximum_cost_wei)
                );
                println!(
                    "per-attempt request cap (PROVE): {}",
                    format_prove(quote.maximum_total_cost_cap_wei)
                );
                println!("maximum attempts per swap: {MAX_PROOF_REQUEST_ATTEMPTS}");
                println!(
                    "admission cushion (PROVE): {}",
                    format_prove(quote.requester_balance_cushion_wei)
                );
            }
            Command::Submit { swap_id } => {
                let service = Sp1ProofService::new()?;
                let clients = ProcessClients::new(&config)
                    .await?
                    .for_in_progress_swap()
                    .await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let artifacts = ArtifactPaths::new(&config, swap_id);
                let request = submit(&config, &service, &clients, &state, swap_id).await?;
                println!("request ID: {request:#x}");
                println!("SDK proof path: {}", artifacts.sdk_proof.display());
                println!("EVM proof path: {}", artifacts.evm_proof.display());
                println!("local verification: passed");
            }
            Command::Resume { swap_id } => {
                let service = Sp1ProofService::new()?;
                let clients = ProcessClients::new(&config)
                    .await?
                    .for_in_progress_swap()
                    .await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let artifacts = ArtifactPaths::new(&config, swap_id);
                let request = resume(&config, &service, &clients, &state, swap_id).await?;
                println!("request ID: {request:#x}");
                println!("SDK proof path: {}", artifacts.sdk_proof.display());
                println!("EVM proof path: {}", artifacts.evm_proof.display());
                println!("local verification: passed");
            }
            Command::AdoptRequest {
                swap_id,
                request_id,
            } => {
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let request_id = B256::from_str(&request_id)?;
                adopt_request(&state, swap_id, request_id)?;
                println!("request ID adopted: {request_id:#x}");
                println!("new paid request submitted: no");
            }
        }
        Ok(())
    }
    .await;

    match &result {
        Ok(()) => tracing::info!(
            event = "process_completed",
            process = "chainjump-prover",
            command,
            "prover command completed"
        ),
        Err(error) => {
            let error_chain = logging::render_error(error);
            tracing::error!(
                event = "process_failed",
                process = "chainjump-prover",
                command,
                error = error_chain,
                "prover command failed"
            );
        }
    }
    result
}

impl Command {
    const fn name(&self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Submit { .. } => "submit",
            Self::Resume { .. } => "resume",
            Self::AdoptRequest { .. } => "adopt-request",
        }
    }
}

fn open_state(config: &Config) -> Result<StateStore> {
    StateStore::open(&config.storage.state_file, &config.state_domain()?)
}

#[cfg(test)]
mod tests {
    use super::{Cli, Command};
    use clap::Parser as _;

    #[test]
    fn proof_commands_use_only_managed_swap_paths() {
        let swap_id = format!("0x{}", "ab".repeat(32));
        for command in ["submit", "resume"] {
            let cli = Cli::try_parse_from(["chainjump-prover", command, &swap_id]).unwrap();
            assert!(matches!(
                cli.command,
                Command::Submit { swap_id: parsed } | Command::Resume { swap_id: parsed }
                    if parsed == swap_id
            ));
            assert!(
                Cli::try_parse_from([
                    "chainjump-prover",
                    command,
                    &swap_id,
                    "--sdk-proof",
                    "arbitrary.proof",
                    "--evm-proof",
                    "arbitrary.evm-proof.hex",
                ])
                .is_err()
            );
        }
    }
}
