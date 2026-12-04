use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use loadbench_cluster::certs::write_cluster_certs_with_operators;

/// Arguments for `loadbench certs`.
#[derive(Debug, Clone, Args)]
pub struct CertsArgs {
    /// Output directory for generated CA, coordinator, worker, and operator certificates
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
    /// (`OU=loadbench-worker`, `CN=<name>`; the name must equal the worker's `--worker-id`,
    /// or be `loadbench-worker-pool` for a shared Kubernetes pool cert)
    #[arg(long, value_delimiter = ',', default_values_t = ["worker-1".to_string()])]
    pub workers: Vec<String>,
    /// Comma-separated operator names to generate control-plane client certificates for
    /// (`OU=loadbench-operator`; required for ObserveCluster/ScaleRate/Pause/Resume/Stop)
    #[arg(long, value_delimiter = ',')]
    pub operators: Vec<String>,
}

/// Execute `loadbench certs`.
pub fn execute_certs(args: &CertsArgs) -> ExitCode {
    match write_cluster_certs_with_operators(
        &args.out_dir,
        &args.coordinator_san,
        &args.workers,
        &args.operators,
    ) {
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
            for (name, cert, key) in written.operator_certs {
                println!(
                    "wrote operator '{name}' cert: {} (key: {})",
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        certs: CertsArgs,
    }

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "loadbench-certs-cli-{tag}-{}-{nanos}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn certs_operators_flag_parses_and_defaults_empty() {
        let cli = TestCli::parse_from(["test"]);
        assert!(cli.certs.operators.is_empty());
        assert_eq!(cli.certs.workers, vec!["worker-1".to_string()]);

        let cli = TestCli::parse_from(["test", "--operators", "alice,ui-bot"]);
        assert_eq!(
            cli.certs.operators,
            vec!["alice".to_string(), "ui-bot".to_string()]
        );
    }

    #[test]
    fn certs_operators_flag_writes_operator_files() {
        let dir = temp_dir("ops");
        let cli = TestCli::parse_from([
            "test",
            "--out-dir",
            dir.to_str().unwrap(),
            "--workers",
            "w1,loadbench-worker-pool",
            "--operators",
            "alice,ui-bot",
        ]);
        assert_eq!(execute_certs(&cli.certs), ExitCode::SUCCESS);
        for stem in [
            "ca",
            "coordinator",
            "w1",
            "loadbench-worker-pool",
            "alice",
            "ui-bot",
        ] {
            assert!(dir.join(format!("{stem}.crt")).is_file(), "{stem}.crt");
            assert!(dir.join(format!("{stem}.key")).is_file(), "{stem}.key");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn certs_rejects_reserved_or_unsafe_names() {
        for bad in ["coordinator", "../escape", "ca"] {
            let dir = temp_dir("bad");
            let cli = TestCli::parse_from([
                "test",
                "--out-dir",
                dir.to_str().unwrap(),
                "--operators",
                bad,
            ]);
            assert_eq!(execute_certs(&cli.certs), ExitCode::from(3), "{bad}");
            assert!(!dir.exists(), "nothing written for {bad}");
        }
    }
}
