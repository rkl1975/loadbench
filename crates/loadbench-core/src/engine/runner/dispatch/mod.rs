//! Per-protocol step executors and shared step outcome accounting for
//! [`ScenarioRunner`](super::ScenarioRunner).

mod accounting;
mod before_hook;
#[cfg(feature = "protocols")]
mod grpc;
#[cfg(feature = "http3")]
mod h3;
mod http;
mod router;
#[cfg(feature = "protocols")]
mod sse_llm;
mod types;
#[cfg(feature = "protocols")]
mod ws;

use accounting::SmokeResponseOutcome;
pub(super) use accounting::{
    ExtraSeries, PrimaryLatencies, StepCheckResult, StepOutcome, StepSuccessOutcome,
};
#[cfg(test)]
pub(super) use accounting::{
    StepAccountingCtx, StepAccountingState, StepPostOutcome, account_step_outcome,
};
use before_hook::BeforeHookInput;
pub(super) use router::execute_step;
use types::{IterStepCtx, SmokeStepCtx};
pub(super) use types::{
    LoadStepMode, SmokeStepMode, StepDispatchFlow, StepExecCtx, StepExecutionMode,
};
