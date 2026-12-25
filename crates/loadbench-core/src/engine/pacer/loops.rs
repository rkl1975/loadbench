//! Open-loop and closed-loop phase execution loops.

mod closed_loop;
mod driver;
mod open_loop;

pub use driver::{IterationContext, PhaseSummary, run_phase};
pub(crate) use driver::{run_phase_controlled, run_phase_two_stage};
