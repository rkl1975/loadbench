use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use loadbench_cluster::certs::write_cluster_certs;

/// Arguments for `loadbench certs`.
#[derive(Debug, Clone, Args)]
pub struct CertsArgs {
    /// Output directory for generated CA, coordinator, and worker certificates
    #[arg(long, default_value = "certs")]
    pub out_dir: PathBuf,
    /// Comma-separated SANs (DNS names or IP addresses) for the coordinator certificate
    #[arg(
        long,
        value_delimiter = ',',
        default_values_t = ["localhost".to_string(), "127.0.0.1".to_string()]
    )]
    pub coordinator_san: Vec<String>,
    /// Comma-separated worker names to generate client mTLS certificates for
    #[arg(long, value_delimiter = ',', default_values_t = ["worker-1".to_string()])]
    pub workers: Vec<String>,
}

/// Execute `loadbench certs`.
pub fn execute_certs(args: &CertsArgs) -> ExitCode {
    match write_cluster_certs(&args.out_dir, &args.coordinator_san, &args.workers) {
        Ok(written) => {
            println!("wrote CA cert: {}", written.ca_cert.display());
            println!("wrote CA key: {}", written.ca_key.display());
            println!("ca_pin_sha256: {}", written.ca_fingerprint_sha256);
            println!(
                "wrote coordinator cert: {}",
                written.coordinator_cert.display()
            );
            println!(
                "wrote coordinator key: {}",
                written.coordinator_key.display()
            );
            for (name, cert, key) in written.worker_certs {
                println!(
                    "wrote worker '{name}' cert: {} (key: {})",
                    cert.display(),
                    key.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: failed to generate cluster certificates: {err}");
            ExitCode::from(3)
        }
    }
}
