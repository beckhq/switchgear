use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "switchgear",
    version,
    about = "Single-binary Rust LLM account router and HA pool (hub + edge)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print pool health and configuration diagnostics
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Print live pool status, quotas, and cluster role
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor { json } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "bootstrap",
                        "version": env!("CARGO_PKG_VERSION"),
                    })
                );
            } else {
                println!("switchgear {} (bootstrap)", env!("CARGO_PKG_VERSION"));
            }
        }
        Commands::Status { json } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "bootstrap",
                        "version": env!("CARGO_PKG_VERSION"),
                    })
                );
            } else {
                println!("switchgear {} (bootstrap)", env!("CARGO_PKG_VERSION"));
            }
        }
    }
}
