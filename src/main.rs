use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[cfg(feature = "network-prover")]
use chainjump_solver::runner::run;
use chainjump_solver::{
    Config,
    config::parse_xmr_amount,
    state::SolverInstanceGuard,
    workflow::{
        build_witness, check_preflight, confirm_award, confirm_payment, parse_bytes32, place_bid,
        prepare_payment, relay_payment, resume_bidding, settle, status,
    },
};

#[derive(Parser)]
#[command(name = "chainjump-solver", version, about)]
struct Cli {
    #[arg(long, default_value = "config/solver.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Continuously discover, bid, pay, prove, and settle every viable swap.
    #[cfg(feature = "network-prover")]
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
    /// Sign, durably record, broadcast, and confirm a bid.
    Bid {
        swap_id: String,
        /// Bid amount in XMR, with at most 12 decimal places.
        bid_xmr: String,
    },
    /// Wait for an auction result to reach configured EVM finality.
    ConfirmAward { swap_id: String },
    /// Create one signed but unrelayed Monero transaction.
    PreparePayment { swap_id: String },
    /// Relay the exact prepared Monero transaction.
    RelayPayment { swap_id: String },
    /// Require one-block payment inclusion and cross-check wallet/daemon data.
    ConfirmPayment { swap_id: String },
    /// Build the canonical guest witness without requesting a proof.
    BuildWitness { swap_id: String, output: PathBuf },
    /// Sign, durably record, broadcast, and confirm settlement.
    Settle { swap_id: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    // Diagnostic lifecycle commands share the autonomous runner's lifetime
    // lock. Read-only status/config/preflight remain available during normal
    // operation, while no second process can enter a state-mutating boundary.
    let _manual_lifecycle = matches!(
        &cli.command,
        Command::Bid { .. }
            | Command::ConfirmAward { .. }
            | Command::PreparePayment { .. }
            | Command::RelayPayment { .. }
            | Command::ConfirmPayment { .. }
            | Command::BuildWitness { .. }
            | Command::Settle { .. }
    )
    .then(|| SolverInstanceGuard::acquire(&config.storage.state_file))
    .transpose()?;
    match cli.command {
        #[cfg(feature = "network-prover")]
        Command::Run => run(&config).await?,
        Command::CheckConfig => println!("configuration: valid"),
        Command::Status { swap_id } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            println!(
                "{}",
                serde_json::to_string_pretty(&status(&config, swap_id)?)?
            );
        }
        Command::ResumeBidding { acknowledge_loss } => {
            let swap_id = parse_bytes32(&acknowledge_loss, "bond-loss swap ID")?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resume_bidding(&config, swap_id)?)?
            );
        }
        Command::Preflight { swap_id, bid_xmr } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            let bid = parse_xmr_amount(&bid_xmr, "bid XMR")?;
            let report = check_preflight(&config, swap_id, bid).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Bid { swap_id, bid_xmr } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            let bid = parse_xmr_amount(&bid_xmr, "bid XMR")?;
            let receipt = place_bid(&config, swap_id, bid).await?;
            println!("bid transaction: {:#x}", receipt.transaction_hash);
            println!("confirmed in block: {}", receipt.block_number);
        }
        Command::ConfirmAward { swap_id } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            println!(
                "award confirmed through block {}",
                confirm_award(&config, swap_id).await?
            );
        }
        Command::PreparePayment { swap_id } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            println!(
                "prepared payment: {}",
                prepare_payment(&config, swap_id).await?
            );
            println!("payment broadcast: no");
        }
        Command::RelayPayment { swap_id } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            println!(
                "relayed payment: {}",
                relay_payment(&config, swap_id).await?
            );
        }
        Command::ConfirmPayment { swap_id } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            println!(
                "payment height: {}",
                confirm_payment(&config, swap_id).await?
            );
        }
        Command::BuildWitness { swap_id, output } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            println!(
                "witness SHA-256: {}",
                build_witness(&config, swap_id, &output).await?
            );
            println!("proof request submitted: no");
        }
        Command::Settle { swap_id } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            let receipt = settle(&config, swap_id).await?;
            println!("settlement transaction: {:#x}", receipt.transaction_hash);
            println!("confirmed in block: {}", receipt.block_number);
        }
    }
    Ok(())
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
}
