use std::{path::PathBuf, sync::Arc};

use anyhow::Result;
use clap::{Parser, Subcommand};

use chainjump_solver::runner::run;
use chainjump_solver::{
    Config, ProcessClients,
    artifacts::ArtifactPaths,
    config::parse_xmr_amount,
    logging,
    state::StateStore,
    workflow::{
        build_witness, check_preflight, confirm_award, confirm_payment, parse_bytes32, place_bid,
        prepare_payment, relay_payment, resume_bidding, settle, status,
    },
};
use chainjump_solver_sp1::{Sp1ProofService, prover::ensure_release_circuit_mode};

#[derive(Parser)]
#[command(
    name = "chainjump-solver",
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
    /// Continuously discover, bid, pay, prove, and settle every viable swap.
    Run,
    /// Validate configuration without contacting any network.
    CheckConfig,
    /// Print non-secret durable state for one swap.
    Status { swap_id: String },
    /// Acknowledge one investigated bond loss; all losses must be acknowledged before new bids.
    ResumeBidding {
        #[arg(long, value_name = "SWAP_ID")]
        acknowledge_loss: String,
    },
    /// Run all mandatory checks without bidding.
    Preflight {
        swap_id: String,
        /// Bid amount in XMR, with at most 12 decimal places.
        bid_xmr: String,
    },
    /// Resume a bid already signed by `run`; fresh manual bids are prohibited.
    Bid {
        swap_id: String,
        /// Bid amount in XMR, with at most 12 decimal places.
        bid_xmr: String,
    },
    /// Wait for an auction result to reach configured EVM finality.
    ConfirmAward { swap_id: String },
    /// Revalidate and print the Monero transaction reserved before bidding.
    PreparePayment { swap_id: String },
    /// Relay the exact prepared Monero transaction.
    RelayPayment { swap_id: String },
    /// Require one-block payment inclusion and cross-check wallet/daemon data.
    ConfirmPayment { swap_id: String },
    /// Build the canonical guest witness at its managed per-swap path.
    BuildWitness { swap_id: String },
    /// Sign, durably record, broadcast, and confirm settlement.
    Settle { swap_id: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    if matches!(cli.command, Command::CheckConfig) {
        println!("configuration: valid");
        return Ok(());
    }

    logging::init(&config, &cli.config)?;
    let command = cli.command.name();
    tracing::info!(
        event = "process_started",
        process = "chainjump-solver",
        version = env!("CARGO_PKG_VERSION"),
        process.id = std::process::id(),
        command,
        config.path = %cli.config.display(),
        logging.level = ?config.logging.level,
        logging.format = ?config.logging.format,
        logging.redact_urls = config.logging.redact_urls,
        logging.stderr = config.logging.stderr,
        logging.file = config.logging.file.as_ref().map_or("disabled".into(), |path| path.display().to_string()),
        "solver command started"
    );

    let result: Result<()> = async {
        match cli.command {
            Command::Run => run(&config, Arc::new(Sp1ProofService::new()?)).await?,
            Command::CheckConfig => {
                unreachable!("check-config returned before logging initialization")
            }
            Command::Status { swap_id } => {
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status(&state, swap_id)?)?
                );
            }
            Command::ResumeBidding { acknowledge_loss } => {
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&acknowledge_loss, "bond-loss swap ID")?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resume_bidding(&state, swap_id)?)?
                );
            }
            Command::Preflight { swap_id, bid_xmr } => {
                let clients = connect_clients(&config).await?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let bid = parse_xmr_amount(&bid_xmr, "bid XMR")?;
                let report = check_preflight(&config, &clients, swap_id, bid).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            Command::Bid { swap_id, bid_xmr } => {
                let clients = connect_in_progress_clients(&config).await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let bid = parse_xmr_amount(&bid_xmr, "bid XMR")?;
                let receipt = place_bid(&config, &clients, &state, swap_id, bid).await?;
                println!("bid transaction: {:#x}", receipt.transaction_hash);
                println!("confirmed in block: {}", receipt.block_number);
            }
            Command::ConfirmAward { swap_id } => {
                let clients = connect_in_progress_clients(&config).await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "award confirmed through block {}",
                    confirm_award(&clients, &state, swap_id).await?
                );
            }
            Command::PreparePayment { swap_id } => {
                let clients = connect_in_progress_clients(&config).await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "prepared payment: {}",
                    prepare_payment(&config, &clients, &state, swap_id).await?
                );
                println!("payment broadcast by this command: no");
            }
            Command::RelayPayment { swap_id } => {
                let clients = connect_in_progress_clients(&config).await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "relayed payment: {}",
                    relay_payment(&config, &clients, &state, swap_id).await?
                );
            }
            Command::ConfirmPayment { swap_id } => {
                let clients = connect_in_progress_clients(&config).await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "payment height: {}",
                    confirm_payment(&config, &clients, &state, swap_id).await?
                );
            }
            Command::BuildWitness { swap_id } => {
                let clients = connect_in_progress_clients(&config).await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let output = ArtifactPaths::new(&config, swap_id).witness;
                println!(
                    "witness SHA-256: {}",
                    build_witness(&config, &clients, &state, swap_id).await?
                );
                println!("witness path: {}", output.display());
                println!("proof request submitted: no");
            }
            Command::Settle { swap_id } => {
                let clients = connect_in_progress_clients(&config).await?;
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let receipt = settle(&clients, &state, swap_id).await?;
                println!("settlement transaction: {:#x}", receipt.transaction_hash);
                println!("confirmed in block: {}", receipt.block_number);
            }
        }
        Ok(())
    }
    .await;

    match &result {
        Ok(()) => tracing::info!(
            event = "process_completed",
            process = "chainjump-solver",
            command,
            "solver command completed"
        ),
        Err(error) => {
            let error_chain = logging::render_error(error);
            tracing::error!(
                event = "process_failed",
                process = "chainjump-solver",
                command,
                error = error_chain,
                "solver command failed"
            );
        }
    }
    result
}

impl Command {
    const fn name(&self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::CheckConfig => "check-config",
            Self::Status { .. } => "status",
            Self::ResumeBidding { .. } => "resume-bidding",
            Self::Preflight { .. } => "preflight",
            Self::Bid { .. } => "bid",
            Self::ConfirmAward { .. } => "confirm-award",
            Self::PreparePayment { .. } => "prepare-payment",
            Self::RelayPayment { .. } => "relay-payment",
            Self::ConfirmPayment { .. } => "confirm-payment",
            Self::BuildWitness { .. } => "build-witness",
            Self::Settle { .. } => "settle",
        }
    }
}

fn open_state(config: &Config) -> Result<StateStore> {
    StateStore::open(&config.storage.state_file, &config.state_domain()?)
}

async fn connect_clients(config: &Config) -> Result<ProcessClients> {
    ensure_release_circuit_mode()?;
    ProcessClients::new(config).await
}

async fn connect_in_progress_clients(config: &Config) -> Result<ProcessClients> {
    connect_clients(config).await?.for_in_progress_swap().await
}

#[cfg(test)]
mod tests {
    use super::{Cli, Command};
    use clap::Parser as _;

    #[test]
    fn parses_exact_loss_acknowledgement_command() {
        let swap_id = format!("0x{}", "ab".repeat(32));
        let cli = Cli::try_parse_from([
            "chainjump-solver",
            "resume-bidding",
            "--acknowledge-loss",
            &swap_id,
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::ResumeBidding { acknowledge_loss } if acknowledge_loss == swap_id
        ));
    }

    #[test]
    fn witness_command_uses_only_the_managed_swap_path() {
        let swap_id = format!("0x{}", "ab".repeat(32));
        let cli = Cli::try_parse_from(["chainjump-solver", "build-witness", &swap_id]).unwrap();
        assert!(matches!(
            cli.command,
            Command::BuildWitness { swap_id: parsed } if parsed == swap_id
        ));
        assert!(
            Cli::try_parse_from([
                "chainjump-solver",
                "build-witness",
                &swap_id,
                "arbitrary.witness",
            ])
            .is_err()
        );
    }
}
