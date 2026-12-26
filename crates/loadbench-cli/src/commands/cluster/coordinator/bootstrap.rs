//! `loadbench coordinator` bootstrap, validation, and standalone (no-spec) mode.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::ParsedJoinToken;
use loadbench_cluster::coordinator::OnWorkerDrop;
use loadbench_cluster::grpc::{CoordinatorState, CoordinatorTlsConfig, spawn_coordinator_server};
use loadbench_cluster::operator_assets::OperatorAssetResolver;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec, parse_duration};
use loadbench_core::safety::OperatorPolicy;
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
use loadbench_core::safety::Redactor;
use tokio::sync::watch;

use super::args::{CoordinatorArgs, build_operator_asset_policy};
use super::spec_run::execute_coordinator_with_spec;
use super::wait_loop::{shutdown_coordinator_server, shutdown_coordinator_server_checked};
use crate::commands::cluster::console::{
    CoordinatorConsole, CoordinatorUiConfig, coordinator_oidc_verifier, prepare_coordinator_ui,
};
use crate::commands::common::{
    load_tls_ca_pem, print_config_error, print_unsupported_feature_error,
};
use crate::commands::run::validate_metrics_server_bind;

fn load_coordinator_tls(args: &CoordinatorArgs) -> Result<Option<CoordinatorTlsConfig>, ExitCode> {
    if args.allow_insecure_http {
        return Ok(None);
    }
    let (Some(ca_path), Some(cert_path), Some(key_path)) = (&args.ca, &args.cert, &args.key) else {
        eprintln!(
            "error: coordinator requires --ca, --cert, and --key for mandatory mTLS (or --allow-insecure-http)"
        );
        return Err(ExitCode::from(3));
    };
    let read = |label: &str, path: &std::path::Path| {
        std::fs::read(path).map_err(|err| {
            eprintln!("error: failed to read {label} '{}': {err}", path.display());
            ExitCode::from(3)
        })
    };
    Ok(Some(CoordinatorTlsConfig {
        ca_cert_pem: read("CA cert", ca_path)?,
        server_cert_pem: read("server cert", cert_path)?,
        server_key_pem: read("server key", key_path)?,
    }))
}

fn load_coordinator_spec(
    args: &CoordinatorArgs,
    strict_assets: bool,
) -> Result<Option<(Spec, Vec<String>)>, ExitCode> {
    let Some(spec_path) = &args.spec else {
        return Ok(None);
    };
    let validated = config::validate_file_with_env(
        spec_path,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .map_err(|err| {
        print_config_error(spec_path, &err);
        ExitCode::from(3)
    })?;
    let Some(spec) = validated.spec else {
        eprintln!("error: failed to materialize typed spec");
        return Err(ExitCode::from(3));
    };
    if spec.kind == config::SpecKind::Replay {
        eprintln!(
            "error: kind 'replay' is local-only in this release and cannot run on a coordinator; use `loadbench replay --spec {}` instead",
            spec_path.display()
        );
        return Err(ExitCode::from(3));
    }
    if let Err(ConfigError::UnsupportedFeature {
        feature,
        capability,
        path,
    }) = config::check_spec_features(&spec)
    {
        print_unsupported_feature_error(feature, capability, &path);
        return Err(ExitCode::from(3));
    }
    if let Err(msg) = validate_metrics_server_bind(&spec, args.allow_non_loopback_metrics) {
        eprintln!("error: {msg}");
        return Err(ExitCode::from(3));
    }
    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
    if !strict_assets {
        validate_hook_compilation(spec_path, &spec, &validated.resolved_secrets)?;
    }
    #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
    let _ = strict_assets;
    Ok(Some((spec, validated.resolved_secrets)))
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn validate_hook_compilation(
    spec_path: &std::path::Path,
    spec: &Spec,
    resolved_secrets: &[String],
) -> Result<(), ExitCode> {
    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());
    for secret in resolved_secrets {
        redactor.add_global_secret(secret);
    }
    let print_err = |err: loadbench_core::engine::RunnerError| {
        match err {
            loadbench_core::engine::RunnerError::Config(cfg_err) => {
                print_config_error(spec_path, &cfg_err);
            }
            other => {
                eprintln!("error: {}", redactor.scrub_str(&other.to_string()));
            }
        }
        ExitCode::from(3)
    };
    #[cfg(feature = "scripting")]
    if let Err(err) = loadbench_core::engine::validate_spec_rhai_hooks(spec, &redactor) {
        return Err(print_err(err));
    }
    #[cfg(feature = "wasm-hooks")]
    if let Err(err) = loadbench_core::engine::validate_spec_wasm_hooks(spec, &redactor) {
        return Err(print_err(err));
    }
    Ok(())
}

/// Execute `loadbench coordinator`.
pub fn execute_coordinator(args: &CoordinatorArgs) -> ExitCode {
    if args.connections == Some(0) {
        eprintln!("error: --connections must be at least 1");
        return ExitCode::from(3);
    }
    let strict_policy = match build_operator_asset_policy(args) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };
    // Policy used only to pin the IdP fetch allow-list (`allow_idp_hosts`).
    let idp_policy = match &args.policy {
        Some(path) => match OperatorPolicy::from_file(path) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        None => OperatorPolicy::default(),
    };
    let oidc_verifier = match coordinator_oidc_verifier(&args.ui, &idp_policy) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };
    let ui_config = match prepare_coordinator_ui(&args.ui, &idp_policy) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };
    let hb_interval = match parse_duration(&args.heartbeat_interval, "$.heartbeat_interval") {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: invalid --heartbeat-interval: {err}");
            return ExitCode::from(3);
        }
    };
    let tls = match load_coordinator_tls(args) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let token_arg = args.token.clone().or_else(|| {
        std::env::var("LOADBENCH_JOIN_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
    });
    let token_secret = match &token_arg {
        Some(raw) => match ParsedJoinToken::parse(raw) {
            Ok(parsed) => Some(parsed.secret),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        None => None,
    };
    let on_worker_drop: OnWorkerDrop = match args.on_worker_drop.parse() {
        Ok(policy) => policy,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };
    let custom_ca_pem = match &args.tls_ca {
        Some(ca_path) => match load_tls_ca_pem(ca_path) {
            Ok(pem) => Some(pem),
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(3);
            }
        },
        None => None,
    };
    let spec_and_secrets = match load_coordinator_spec(args, strict_policy.is_some()) {
        Ok(s) => s,
        Err(code) => return code,
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::from(4);
        }
    };

    if let Some((spec, resolved_secrets)) = spec_and_secrets {
        return rt.block_on(execute_coordinator_with_spec(
            args,
            spec,
            &resolved_secrets,
            hb_interval,
            tls,
            token_secret,
            on_worker_drop,
            custom_ca_pem,
            ui_config,
            oidc_verifier,
            strict_policy,
        ));
    }

    let strict_standalone = strict_policy.is_some();
    if let Some(policy) = strict_policy
        && let Err(err) = OperatorAssetResolver::open(policy)
    {
        eprintln!("error: {err}");
        return ExitCode::from(3);
    }

    // M8 #135: live `ScaleRate` is clamped to the operator policy even without a spec.
    let standalone_policy = match &args.policy {
        Some(path) => match OperatorPolicy::from_file(path) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        None => OperatorPolicy::default(),
    };

    rt.block_on(run_standalone_coordinator(
        args,
        hb_interval,
        tls,
        token_secret,
        on_worker_drop,
        ui_config,
        oidc_verifier,
        standalone_policy,
        strict_standalone,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn run_standalone_coordinator(
    args: &CoordinatorArgs,
    hb_interval: Duration,
    tls: Option<CoordinatorTlsConfig>,
    token_secret: Option<String>,
    on_worker_drop: OnWorkerDrop,
    ui_config: CoordinatorUiConfig,
    oidc_verifier: Option<Arc<loadbench_cluster::OidcVerifier>>,
    standalone_policy: OperatorPolicy,
    strict_operator_assets: bool,
) -> ExitCode {
    let run_id = args
        .run_id
        .clone()
        .unwrap_or_else(loadbench_cluster::new_id);
    let mut standalone_state =
        CoordinatorState::with_options(run_id, hb_interval, token_secret, on_worker_drop, None)
            .with_operator_policy(standalone_policy)
            .with_strict_operator_assets(strict_operator_assets);
    if let Some(v) = oidc_verifier {
        standalone_state = standalone_state.with_oidc_verifier(v);
    }
    let state = Arc::new(standalone_state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let (bound_addr, handle) =
        match spawn_coordinator_server(args.listen, Arc::clone(&state), tls, shutdown_rx.clone())
            .await
        {
            Ok(v) => v,
            Err(err) => {
                eprintln!("error: failed to start coordinator: {err}");
                return ExitCode::from(4);
            }
        };

    println!("coordinator listening on {bound_addr}");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let mut console = match CoordinatorConsole::start(
        &args.ui,
        ui_config,
        &state,
        &shutdown_rx,
        format!("coordinator {bound_addr}"),
    )
    .await
    {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            shutdown_coordinator_server(shutdown_tx, handle).await;
            return ExitCode::from(4);
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = console.tui_exited() => {}
    }
    console.finish().await;
    match shutdown_coordinator_server_checked(shutdown_tx, handle).await {
        None | Some(Ok(Ok(()))) => ExitCode::SUCCESS,
        Some(Ok(Err(err))) => {
            eprintln!("error: coordinator exited with error: {err}");
            ExitCode::from(4)
        }
        Some(Err(err)) => {
            eprintln!("error: coordinator task panicked: {err}");
            ExitCode::from(4)
        }
    }
}
