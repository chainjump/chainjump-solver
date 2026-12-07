use std::{path::PathBuf, sync::Arc};

use anyhow::Result;
use clap::{Parser, Subcommand};

use chainjump_solver::runner::{run, run_with_deployment_test_bid_hold};
use chainjump_solver::{
    Config, ProcessClients,
    artifacts::ArtifactPaths,
    config::parse_xmr_amount,
    logging,
    state::StateStore,
    workflow::{
        build_witness, check_preflight, confirm_award, confirm_payment, parse_bytes32, place_bid,
        prepare_payment, record_withdrawal, recover_terminal_payment, relay_payment,
        resume_bidding, settle, status,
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
    Run {
        /// TESTING ONLY: pause swaps after canonical bid confirmation.
        ///
        /// This deployment-harness control has no role in the Chainjump protocol.
        #[arg(long)]
        deployment_test_hold_after_bid: bool,
    },
    /// Validate configuration without contacting any network.
    CheckConfig,
    /// Initialize durable state for a new deployment, without network access.
    /// Refuses to overwrite any existing state; never use this to recover lost state.
    InitState,
    /// Print non-secret durable state for one swap.
    Status { swap_id: String },
    /// Record a confirmed manual ETH transfer to the configured treasury with the solver stopped.
    RecordWithdrawal { tx_hash: String },
    /// Acknowledge an investigated persistent bidding halt with the runner stopped.
    ResumeBidding {
        #[arg(
            long,
            value_name = "SWAP_ID",
            required_unless_present = "acknowledge_monero_rpc_failure",
            conflicts_with = "acknowledge_monero_rpc_failure"
        )]
        acknowledge_loss: Option<String>,
        /// Acknowledge a primary RPC failure; the next startup requalifies all endpoints.
        #[arg(long)]
        acknowledge_monero_rpc_failure: bool,
    },
    /// Inspect or explicitly abandon an expired, relay-ambiguous Monero payment.
    RecoverTerminalPayment {
        swap_id: String,
        /// Exact durable payment txid whose delayed-rebroadcast risk the operator accepts.
        #[arg(
            long,
            value_name = "PAYMENT_TXID",
            requires = "acknowledge_delayed_rebroadcast_risk"
        )]
        abandon: Option<String>,
        /// Accept that an absent signed transaction may later be rebroadcast by an unqueried peer.
        #[arg(long, requires = "abandon")]
        acknowledge_delayed_rebroadcast_risk: bool,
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
            Command::Run {
                deployment_test_hold_after_bid: true,
            } => {
                run_with_deployment_test_bid_hold(&config, Arc::new(Sp1ProofService::new()?))
                    .await?
            }
            Command::Run {
                deployment_test_hold_after_bid: false,
            } => run(&config, Arc::new(Sp1ProofService::new()?)).await?,
            Command::CheckConfig => {
                unreachable!("check-config returned before logging initialization")
            }
            Command::InitState => {
                StateStore::initialize(&config.storage.state_file, &config.state_domain()?)?;
                println!(
                    "solver state initialized: {}",
                    config.storage.state_file.display()
                );
                println!("solver started: no");
            }
            Command::Status { swap_id } => {
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status(&state, swap_id)?)?
                );
            }
            Command::RecordWithdrawal { tx_hash } => {
                let hash = parse_bytes32(&tx_hash, "withdrawal transaction hash")?;
                let withdrawal = record_withdrawal(&config, hash).await?;
                println!(
                    "Transaction {:#x} confirmed in block {}. Next solver nonce is {}.",
                    withdrawal.receipt.transaction_hash,
                    withdrawal.receipt.block_number,
                    withdrawal.next_nonce
                );
                anyhow::ensure!(
                    withdrawal.receipt.succeeded,
                    "withdrawal reverted on-chain. No ETH was transferred. Its nonce has been reconciled"
                );
                println!(
                    "Recorded withdrawal of {} wei to {:#x}.",
                    withdrawal.value, withdrawal.recipient
                );
            }
            Command::ResumeBidding {
                acknowledge_loss,
                acknowledge_monero_rpc_failure,
            } => {
                let state = open_state(&config)?;
                if acknowledge_monero_rpc_failure {
                    state.acknowledge_monero_rpc_failure()?;
                    let store = state.session()?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "moneroRpcFailure": store.state.monero_rpc_failure,
                            "newBiddingAllowed": store.state.ensure_new_bid_allowed().is_ok(),
                        }))?
                    );
                } else {
                    let swap_id = parse_bytes32(
                        acknowledge_loss
                            .as_deref()
                            .expect("clap requires acknowledgement"),
                        "bond-loss swap ID",
                    )?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resume_bidding(&state, swap_id)?)?
                    );
                }
            }
            Command::RecoverTerminalPayment {
                swap_id,
                abandon,
                acknowledge_delayed_rebroadcast_risk,
            } => {
                let state = open_state(&config)?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let abandon = abandon
                    .as_deref()
                    .map(|txid| parse_bytes32(txid, "abandoned terminal payment txid"))
                    .transpose()?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &recover_terminal_payment(
                            &config,
                            &state,
                            swap_id,
                            abandon,
                            acknowledge_delayed_rebroadcast_risk,
                        )
                        .await?
                    )?
                );
            }
            Command::Preflight { swap_id, bid_xmr } => {
                let state = open_state(&config)?;
                let clients = connect_monero_clients(&config, &state).await?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let bid = parse_xmr_amount(&bid_xmr, "bid XMR")?;
                let report = check_preflight(&config, &clients, swap_id, bid).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            Command::Bid { swap_id, bid_xmr } => {
                let state = open_state(&config)?;
                let clients = connect_clients(&config, &state).await?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                let bid = parse_xmr_amount(&bid_xmr, "bid XMR")?;
                let receipt = place_bid(&config, &clients, &state, swap_id, bid).await?;
                println!("bid transaction: {:#x}", receipt.transaction_hash);
                println!("confirmed in block: {}", receipt.block_number);
            }
            Command::ConfirmAward { swap_id } => {
                let state = open_state(&config)?;
                let clients = connect_clients(&config, &state).await?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "award confirmed through block {}",
                    confirm_award(&clients, &state, swap_id).await?
                );
            }
            Command::PreparePayment { swap_id } => {
                let state = open_state(&config)?;
                // This command inspects the payment already stored before the
                // bid and confirms the EVM award; it does not query Monero.
                let clients = connect_clients(&config, &state).await?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "prepared payment: {}",
                    prepare_payment(&config, &clients, &state, swap_id).await?
                );
                println!("payment broadcast by this command: no");
            }
            Command::RelayPayment { swap_id } => {
                let state = open_state(&config)?;
                let clients = connect_monero_clients(&config, &state).await?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "relayed payment: {}",
                    relay_payment(&config, &clients, &state, swap_id).await?
                );
            }
            Command::ConfirmPayment { swap_id } => {
                let state = open_state(&config)?;
                let clients = connect_monero_clients(&config, &state).await?;
                let swap_id = parse_bytes32(&swap_id, "swap ID")?;
                println!(
                    "payment height: {}",
                    confirm_payment(&config, &clients, &state, swap_id).await?
                );
            }
            Command::BuildWitness { swap_id } => {
                let state = open_state(&config)?;
                let clients = connect_monero_clients(&config, &state).await?;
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
                let state = open_state(&config)?;
                let clients = connect_clients(&config, &state).await?;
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
            Self::Run { .. } => "run",
            Self::CheckConfig => "check-config",
            Self::InitState => "init-state",
            Self::Status { .. } => "status",
            Self::RecordWithdrawal { .. } => "record-withdrawal",
            Self::ResumeBidding { .. } => "resume-bidding",
            Self::RecoverTerminalPayment { .. } => "recover-terminal-payment",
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

async fn connect_clients(config: &Config, state: &StateStore) -> Result<ProcessClients> {
    ensure_release_circuit_mode()?;
    ProcessClients::new(config, state).await
}

async fn connect_monero_clients(config: &Config, state: &StateStore) -> Result<ProcessClients> {
    let clients = connect_clients(config, state).await?;
    if let Err(error) = clients.initialize_monero_suitability().await {
        // A primary failure still permits a qualified relay to recover an
        // existing commitment. The normal state gates prohibit fresh bidding.
        tracing::warn!(
            event = "monero_startup_suitability_failed",
            error = chainjump_solver::logging::render_error(&error),
            "Monero startup checks failed; only qualified recovery providers remain usable"
        );
    }
    Ok(clients)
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
            Command::ResumeBidding { acknowledge_loss: Some(acknowledge_loss), acknowledge_monero_rpc_failure: false } if acknowledge_loss == swap_id
        ));
    }

    #[test]
    fn persistent_halt_acknowledgement_requires_one_explicit_reason() {
        let cli = Cli::try_parse_from([
            "chainjump-solver",
            "resume-bidding",
            "--acknowledge-monero-rpc-failure",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::ResumeBidding {
                acknowledge_loss: None,
                acknowledge_monero_rpc_failure: true,
            }
        ));
        assert!(Cli::try_parse_from(["chainjump-solver", "resume-bidding"]).is_err());
        assert!(
            Cli::try_parse_from([
                "chainjump-solver",
                "resume-bidding",
                "--acknowledge-monero-rpc-failure",
                "--acknowledge-loss",
                &format!("0x{}", "ab".repeat(32)),
            ])
            .is_err()
        );
    }

    #[test]
    fn terminal_payment_abandonment_requires_exact_two_part_acknowledgement() {
        let swap_id = format!("0x{}", "ab".repeat(32));
        let txid = format!("0x{}", "cd".repeat(32));
        let inspect =
            Cli::try_parse_from(["chainjump-solver", "recover-terminal-payment", &swap_id])
                .unwrap();
        assert!(matches!(
            inspect.command,
            Command::RecoverTerminalPayment {
                swap_id: parsed_swap,
                abandon: None,
                acknowledge_delayed_rebroadcast_risk: false,
            } if parsed_swap == swap_id
        ));
        let cli = Cli::try_parse_from([
            "chainjump-solver",
            "recover-terminal-payment",
            &swap_id,
            "--abandon",
            &txid,
            "--acknowledge-delayed-rebroadcast-risk",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::RecoverTerminalPayment {
                swap_id: parsed_swap,
                abandon: Some(parsed_txid),
                acknowledge_delayed_rebroadcast_risk: true,
            } if parsed_swap == swap_id && parsed_txid == txid
        ));
        assert!(
            Cli::try_parse_from([
                "chainjump-solver",
                "recover-terminal-payment",
                &swap_id,
                "--abandon",
                &txid,
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "chainjump-solver",
                "recover-terminal-payment",
                &swap_id,
                "--acknowledge-delayed-rebroadcast-risk",
            ])
            .is_err()
        );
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
