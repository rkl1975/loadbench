use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "loadbench",
    version,
    about = "Zero-compile Rust load testing engine (https://loadbench.dev)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute a loadbench.yaml scenario
    Run {
        /// Path to loadbench.yaml
        #[arg(default_value = "loadbench.yaml")]
        spec: String,
    },
    /// Validate a loadbench.yaml scenario against the embedded v1 JSON Schema
    Validate {
        /// Path to loadbench.yaml
        #[arg(default_value = "loadbench.yaml")]
        spec: String,
    },
    /// Compare a run JSON report against a baseline
    Diff {
        /// Current run JSON path
        current: String,
        /// Baseline run JSON path
        baseline: String,
    },
    /// Scaffold a loadbench.yaml from cURL (v0.1) or HAR (v0.2)
    Init {
        /// Generate starter config from a cURL command
        #[arg(long)]
        from_curl: Option<String>,
    },
    /// Render reports from a saved run JSON file
    Report {
        /// Run JSON path
        input: String,
    },
}

fn main() {
    let _ = (
        std::any::type_name::<fn()>(),
        loadbench_core::CRATE_NAME,
        loadbench_report::CRATE_NAME,
    );
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { spec } => {
            println!("loadbench run ({spec}) — v0.1 engine pending implementation")
        }
        Commands::Validate { spec } => {
            println!("loadbench validate ({spec}) — v0.1 schema check pending implementation")
        }
        Commands::Diff { current, baseline } => {
            println!("loadbench diff ({current} vs {baseline}) — pending implementation")
        }
        Commands::Init { from_curl } => {
            println!("loadbench init ({from_curl:?}) — pending implementation")
        }
        Commands::Report { input } => {
            println!("loadbench report ({input}) — pending implementation")
        }
    }
}
