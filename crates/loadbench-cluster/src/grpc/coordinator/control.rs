//! Coordinator control command broadcasts (`ScaleRate`, `Pause`, `Resume`, `Stop`).

use std::sync::atomic::Ordering;

use tokio::sync::mpsc;
use tonic::Status;

use super::state::CoordinatorState;
use crate::coordinator::WorkerSlice;
use crate::pb::{
    ControlCommand, PauseRunCommand, ResumeRunCommand, ScaleRateCommand, StopCommand,
    control_command,
};

impl CoordinatorState {
    /// Broadcast a `PauseRunCommand` to all connected workers. Returns delivered count.
    pub async fn broadcast_pause(&self, run_id: &str, reason: &str) -> u32 {
        self.paused.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::PauseRun(PauseRunCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
        }))
        .await
    }

    /// Broadcast a `ResumeRunCommand` to all connected workers. Returns delivered count.
    pub async fn broadcast_resume(&self, run_id: &str) -> u32 {
        self.paused.store(false, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::ResumeRun(ResumeRunCommand {
            run_id: run_id.to_string(),
        }))
        .await
    }

    /// Recompute `N / W` + remainder rate slices for `new_rate_per_sec` and push
    /// per-worker `ScaleRateCommand`s over `ControlStream`.
    pub async fn broadcast_scale_rate(&self, run_id: &str, new_rate_per_sec: u64) -> u32 {
        let slices = {
            let mut planner = self.planner.lock().await;
            planner.scale_rate(new_rate_per_sec)
        };
        self.send_sharded_scale_rate(run_id, &slices).await
    }

    pub(super) async fn send_sharded_scale_rate(
        &self,
        run_id: &str,
        slices: &[WorkerSlice],
    ) -> u32 {
        let targets: Vec<(mpsc::Sender<Result<ControlCommand, Status>>, u64)> = {
            let guard = self.workers.read().await;
            slices
                .iter()
                .filter_map(|slice| {
                    guard
                        .get(&slice.worker_id)
                        .and_then(|w| w.control_tx.clone())
                        .map(|tx| (tx, slice.rate_per_sec))
                })
                .collect()
        };
        let mut delivered = 0u32;
        for (tx, worker_rate) in targets {
            let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
            let cmd = ControlCommand {
                command_seq: seq,
                payload: Some(control_command::Payload::ScaleRate(ScaleRateCommand {
                    run_id: run_id.to_string(),
                    new_rate_per_sec: worker_rate,
                })),
            };
            if tx.send(Ok(cmd)).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    /// Broadcast a `StopCommand` (`force: false`) to all connected workers over `ControlStream`.
    pub async fn broadcast_stop(&self, run_id: &str, reason: &str) -> u32 {
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.to_string());
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::Stop(StopCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
            force: false,
        }))
        .await
    }

    /// Broadcast a hard `StopCommand` (`force: true`) to all connected workers over `ControlStream`.
    pub async fn broadcast_force_stop(&self, run_id: &str, reason: &str) -> u32 {
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.to_string());
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.broadcast_control(control_command::Payload::Stop(StopCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
            force: true,
        }))
        .await
    }

    pub(super) async fn broadcast_control(&self, payload: control_command::Payload) -> u32 {
        let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
        let cmd = ControlCommand {
            command_seq: seq,
            payload: Some(payload),
        };
        let senders: Vec<mpsc::Sender<Result<ControlCommand, Status>>> = {
            let guard = self.workers.read().await;
            guard
                .values()
                .filter_map(|w| w.control_tx.clone())
                .collect()
        };
        let mut delivered = 0u32;
        for tx in senders {
            if tx.send(Ok(cmd.clone())).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }
}
