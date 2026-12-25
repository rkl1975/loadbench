//! `loadbench schedule` cron runner and SLO regression alert command.

mod args;
mod iteration;
mod loop_runner;

pub use args::ScheduleArgs;
pub use loop_runner::execute_schedule;

#[cfg(test)]
#[path = "schedule_tests.rs"]
mod tests;
