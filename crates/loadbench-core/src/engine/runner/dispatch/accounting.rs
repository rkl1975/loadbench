//! Shared step outcome accounting (metrics, latency histograms, after-response hooks,
//! checks, and extractions) for load iterations and `--smoke` runs.

mod load;
mod post_step;
mod smoke;
mod types;

pub(in crate::engine::runner) use load::account_step_outcome;
pub(super) use smoke::finish_smoke_response;
pub(super) use types::SmokeResponseOutcome;
pub(in crate::engine::runner) use types::{
    ExtraSeries, PrimaryLatencies, StepAccountingCtx, StepAccountingState, StepCheckResult,
    StepOutcome, StepPostOutcome, StepSuccessOutcome,
};
