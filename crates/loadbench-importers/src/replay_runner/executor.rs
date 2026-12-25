//! Open-loop timestamp-paced replay execution loop.

use std::ops::ControlFlow;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Uri;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use super::accum::{
    Accum, SlotGuard, allocate_slot, format_scrubbed_error, observe_replay_task_result,
    record_duration_into_hist,
};
use super::prepare::prepare_request;
use super::types::{PrepareCounters, PrepareOutcome, ReplayError, ReplayOptions, ReplaySummary};
use crate::replay::{ReplayEvent, ReplayFormat, read_events_from_file, read_events_from_path};
use loadbench_core::engine::runner::latency_stats_from_hist;
use loadbench_core::metrics::histogram::new_u64_aggregate;
use loadbench_core::safety::{MaxRpsLimiter, Redactor, SsrfPolicy};
use loadbench_core::transport::{RequestBody, TransportError, TransportPool, TransportRequest};

async fn execute_replay_slot(
    pool: Arc<TransportPool>,
    slot: usize,
    _slot_guard: SlotGuard,
    host: String,
    req: TransportRequest,
    accum: Arc<Mutex<Accum>>,
    redactor: Redactor,
) -> Result<(), ReplayError> {
    let began = Instant::now();
    let result = pool.execute(slot as u64, slot, req, None).await;
    let elapsed = began.elapsed();
    let err_msg = match &result {
        Err(err) if !matches!(err, TransportError::Ssrf(_) | TransportError::Interrupted) => {
            Some(format_scrubbed_error(&err.to_string(), &redactor))
        }
        _ => None,
    };
    let mut a = accum
        .lock()
        .map_err(|_| ReplayError::Internal("replay accumulator mutex poisoned".to_string()))?;
    match result {
        Ok(resp) => {
            a.sent += 1;
            a.record_latency(elapsed);
            *a.status_counts.entry(resp.status.as_u16()).or_default() += 1;
            if resp.status.as_u16() < 400 {
                a.succeeded += 1;
            } else {
                a.failed += 1;
            }
        }
        Err(TransportError::Ssrf(_)) => {
            a.ssrf_blocked += 1;
            if a.ssrf_hosts.len() < 20 {
                a.ssrf_hosts.insert(host);
            }
        }
        Err(TransportError::Interrupted) => a.interrupted += 1,
        Err(_) => {
            a.sent += 1;
            a.failed += 1;
            a.record_latency(elapsed);
            if let Some(msg) = err_msg {
                a.record_error(msg);
            }
        }
    }
    Ok(())
}

/// Replay the trace at `source` against the network through `pool`.
///
/// `pool` should be built with `.with_ssrf_policy(ssrf.clone())` so resolved addresses are checked
/// too. Call `pool.shutdown().trigger_shutdown()` (for example on Ctrl-C) to stop early; the
/// summary then has `shutdown == true`.
pub async fn run_replay(
    source: &Path,
    format: ReplayFormat,
    options: &ReplayOptions,
    pool: Arc<TransportPool>,
    ssrf: &SsrfPolicy,
    limiter: &MaxRpsLimiter,
    redactor: &Redactor,
) -> Result<ReplaySummary, ReplayError> {
    run_replay_input(
        ReplayInput::Path(source.to_path_buf()),
        format,
        options,
        pool,
        ssrf,
        limiter,
        redactor,
    )
    .await
}

/// Like [`run_replay`], but reads from an already-open `file` (for example one opened
/// through a `cap-std` workspace jail), so the trace is never re-opened by path.
pub async fn run_replay_file(
    file: std::fs::File,
    format: ReplayFormat,
    options: &ReplayOptions,
    pool: Arc<TransportPool>,
    ssrf: &SsrfPolicy,
    limiter: &MaxRpsLimiter,
    redactor: &Redactor,
) -> Result<ReplaySummary, ReplayError> {
    run_replay_input(
        ReplayInput::File(file),
        format,
        options,
        pool,
        ssrf,
        limiter,
        redactor,
    )
    .await
}

enum ReplayInput {
    Path(std::path::PathBuf),
    File(std::fs::File),
}

async fn run_replay_input(
    input: ReplayInput,
    format: ReplayFormat,
    options: &ReplayOptions,
    pool: Arc<TransportPool>,
    ssrf: &SsrfPolicy,
    limiter: &MaxRpsLimiter,
    redactor: &Redactor,
) -> Result<ReplaySummary, ReplayError> {
    options.validate()?;

    let (tx, mut rx) = mpsc::channel::<ReplayEvent>(1024);
    let limits = options.limits;
    let source_label = match &input {
        ReplayInput::Path(path) => path.clone(),
        ReplayInput::File(_) => std::path::PathBuf::from("<jailed trace file>"),
    };
    let reader = tokio::task::spawn_blocking(move || {
        let mut sink = |event| match tx.blocking_send(event) {
            Ok(()) => ControlFlow::Continue(()),
            Err(_) => ControlFlow::Break(()),
        };
        match input {
            ReplayInput::Path(path) => read_events_from_path(&path, format, &limits, &mut sink),
            ReplayInput::File(file) => read_events_from_file(file, format, &limits, &mut sink),
        }
    });

    let slot_count = options.max_in_flight;
    let permits = Arc::new(Semaphore::new(slot_count));
    let free_slots = Arc::new(Mutex::new((0..slot_count).rev().collect::<Vec<usize>>()));
    let accum = Arc::new(Mutex::new(Accum::default()));
    let mut tasks: JoinSet<Result<(), ReplayError>> = JoinSet::new();
    let mut internal_error: Option<ReplayError> = None;

    let mut summary = ReplaySummary::default();
    let mut counters = PrepareCounters::default();
    let mut lag_hist = new_u64_aggregate().expect("fixed histogram bounds are valid");
    let start = Instant::now();

    'events: while let Some(event) = rx.recv().await {
        if pool.shutdown().is_shutting_down() {
            summary.shutdown = true;
            break;
        }
        summary.events_read += 1;
        summary.trace_duration = event.offset;

        let request = match prepare_request(&event, options, &mut counters) {
            Ok(r) => r,
            Err(PrepareOutcome::SkippedMutation) => {
                summary.skipped_mutations += 1;
                continue;
            }
            Err(PrepareOutcome::Invalid(_)) => {
                summary.skipped_invalid += 1;
                continue;
            }
        };
        if ssrf.validate_url_pre_dns(&request.url).is_err() {
            summary.ssrf_blocked += 1;
            if summary.ssrf_blocked_hosts.len() < 20
                && let Some(host) = request.url.host_str()
            {
                summary.ssrf_blocked_hosts.insert(host.to_string());
            }
            continue;
        }

        let Ok(uri) = Uri::from_str(request.url.as_str()) else {
            summary.skipped_invalid += 1;
            continue;
        };

        // Pace: event i fires at start + offset_i / speed.
        // Checked arithmetic: a hostile trace offset must not panic the pacer.
        let Some(due) = Duration::try_from_secs_f64(event.offset.as_secs_f64() / options.speed)
            .ok()
            .and_then(|scaled| start.checked_add(scaled))
        else {
            summary.skipped_invalid += 1;
            continue;
        };
        loop {
            let now = Instant::now();
            if now >= due {
                break;
            }
            if pool.shutdown().is_shutting_down() {
                summary.shutdown = true;
                break 'events;
            }
            tokio::time::sleep((due - now).min(Duration::from_millis(50))).await;
        }

        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            break;
        };
        if pool.shutdown().is_shutting_down() {
            drop(permit);
            summary.shutdown = true;
            break 'events;
        }
        if limiter.check().is_err() {
            drop(permit);
            summary.policy_throttled += 1;
            continue;
        }
        record_duration_into_hist(&mut lag_hist, Instant::now().saturating_duration_since(due));
        let slot = match allocate_slot(&free_slots) {
            Ok(slot) => slot,
            Err(err) => {
                drop(permit);
                internal_error.get_or_insert(err);
                break 'events;
            }
        };

        let guard = SlotGuard {
            slot,
            free_slots: Arc::clone(&free_slots),
            _permit: permit,
        };
        let host = request.url.host_str().unwrap_or_default().to_string();
        let req = TransportRequest {
            method: request.method,
            uri,
            headers: request.headers,
            body: request
                .body
                .map_or(RequestBody::Empty, |b| RequestBody::Bytes(Bytes::from(b))),
        };
        tasks.spawn(execute_replay_slot(
            Arc::clone(&pool),
            slot,
            guard,
            host,
            req,
            Arc::clone(&accum),
            redactor.clone(),
        ));
        let ie = &mut internal_error;
        while let Some(res) = tasks.try_join_next() {
            observe_replay_task_result(res, &accum, redactor, &mut summary, ie);
        }
        if internal_error.is_some() {
            break 'events;
        }
    }

    drop(rx);
    let ie = &mut internal_error;
    while let Some(res) = tasks.join_next().await {
        observe_replay_task_result(res, &accum, redactor, &mut summary, ie);
    }
    summary.elapsed = start.elapsed();

    match reader.await {
        Ok(Ok(stats)) => summary.reader = stats,
        Ok(Err(err)) => {
            if summary.events_read == 0 && summary.reader.records_read == 0 {
                return Err(ReplayError::Source {
                    path: source_label,
                    source: err,
                });
            }
            summary.read_error = Some(redactor.scrub_str(&err.to_string()));
        }
        Err(join) => {
            summary.read_error = Some(redactor.scrub_str(&format!("reader task failed: {join}")));
        }
    }

    if let Some(err) = internal_error {
        return Err(err);
    }

    let acc = accum
        .lock()
        .map_err(|_| ReplayError::Internal("replay accumulator mutex poisoned".to_string()))?;
    summary.requests_sent = acc.sent;
    summary.succeeded = acc.succeeded;
    summary.failed = acc.failed;
    summary.ssrf_blocked += acc.ssrf_blocked;
    summary.interrupted = acc.interrupted;
    summary.latency = latency_stats_from_hist(&acc.latency_hist);
    summary.status_counts.clone_from(&acc.status_counts);
    summary.error_counts.clone_from(&acc.error_counts);
    summary
        .ssrf_blocked_hosts
        .extend(acc.ssrf_hosts.iter().cloned());
    summary.stripped_headers = counters.stripped_headers;
    summary.stripped_query_params = counters.stripped_query_params;
    let lag_stats = latency_stats_from_hist(&lag_hist);
    summary.dispatch_lag_p99_ms = lag_stats.p99_ms;
    summary.dispatch_lag_max_ms = lag_stats.max_ms;
    Ok(summary)
}
