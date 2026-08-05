use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[cfg(feature = "network-prover")]
use chainjump_solver::runner::run;
use chainjump_solver::{
    Config,
    workflow::{
        build_witness, check_preflight, confirm_award, confirm_payment, parse_bytes32, place_bid,
        prepare_payment, relay_payment, settle, status,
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
    /// Run one swap from bid through payment, proof, and settlement.
    #[cfg(feature = "network-prover")]
    Run {
        swap_id: String,
        bid_xmr_atomic: u64,
    },
    /// Validate configuration without contacting any network.
    CheckConfig,
    /// Print non-secret durable state for one swap.
    Status { swap_id: String },
    /// Run all mandatory checks without bidding.
    Preflight {
        swap_id: String,
        bid_xmr_atomic: u64,
    },
    /// Sign, durably record, broadcast, and confirm a bid.
    Bid {
        swap_id: String,
        bid_xmr_atomic: u64,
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
    match cli.command {
        #[cfg(feature = "network-prover")]
        Command::Run {
            swap_id,
            bid_xmr_atomic,
        } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            let result = run(&config, swap_id, bid_xmr_atomic).await?;
            if result.awarded {
                println!("solver completed: settled");
                if let Some(transaction) = result.status.settlement_transaction_hash {
                    println!("settlement transaction: {transaction}");
                }
            } else {
                println!("solver completed: auction not awarded");
            }
        }
        Command::CheckConfig => println!("configuration: valid"),
        Command::Status { swap_id } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            println!(
                "{}",
                serde_json::to_string_pretty(&status(&config, swap_id)?)?
            );
        }
        Command::Preflight {
            swap_id,
            bid_xmr_atomic,
        } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            let report = check_preflight(&config, swap_id, bid_xmr_atomic).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Bid {
            swap_id,
            bid_xmr_atomic,
        } => {
            let swap_id = parse_bytes32(&swap_id, "swap ID")?;
            let receipt = place_bid(&config, swap_id, bid_xmr_atomic).await?;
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
