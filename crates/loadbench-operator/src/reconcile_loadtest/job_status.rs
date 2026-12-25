//! Coordinator and worker Job inspection, ownership checks, and bounded diagnostics.

use k8s_openapi::api::batch::v1::{Job, JobCondition};
use kube::ResourceExt;
use loadbench_core::safety::Redactor;

use crate::crd::LoadTest;
use crate::naming::LABEL_LOADTEST;

const MAX_JOB_DIAGNOSTIC_BYTES: usize = 512;

/// Extract the `--run-id` argument from an existing coordinator `Job`, if present and non-empty.
#[must_use]
pub fn coordinator_job_run_id(job: &Job) -> Option<String> {
    let containers = &job.spec.as_ref()?.template.spec.as_ref()?.containers;
    let container = containers
        .iter()
        .find(|c| c.name == "coordinator")
        .or_else(|| containers.first())?;
    let args = container.args.as_ref()?;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--run-id" {
            if let Some(val) = iter.next().map(|s| s.trim()).filter(|v| !v.is_empty()) {
                return Some(val.to_string());
            }
        } else if let Some(val) = arg.strip_prefix("--run-id=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub(super) fn job_belongs_to_other_or_terminating(lt: &LoadTest, job: &Job) -> bool {
    if job.metadata.deletion_timestamp.is_some() {
        return true;
    }
    let lt_uid = lt.metadata.uid.as_deref();
    if job
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|owner| owner.kind == "LoadTest" && Some(owner.uid.as_str()) != lt_uid)
    {
        return true;
    }
    let lt_name = lt.name_any();
    job.metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(LABEL_LOADTEST))
        .is_some_and(|label| label != &lt_name)
}

fn sanitize_job_diagnostic(raw: &str) -> String {
    let scrubbed = Redactor::default().scrub_truncated_str(raw);
    if scrubbed.len() <= MAX_JOB_DIAGNOSTIC_BYTES {
        scrubbed
    } else {
        let mut end = MAX_JOB_DIAGNOSTIC_BYTES;
        while end > 0 && !scrubbed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &scrubbed[..end])
    }
}

pub(super) fn job_condition_true<'a>(job: &'a Job, cond_type: &str) -> Option<&'a JobCondition> {
    job.status
        .as_ref()?
        .conditions
        .as_deref()?
        .iter()
        .find(|c| c.type_ == cond_type && c.status == "True")
}

pub(super) fn job_failure_message(role: &str, cond: &JobCondition) -> String {
    let reason = cond.reason.as_deref().unwrap_or("Failed").trim();
    let msg = cond.message.as_deref().unwrap_or("").trim();
    let raw = if msg.is_empty() {
        format!("{role} job failed ({reason})")
    } else {
        format!("{role} job failed ({reason}): {msg}")
    };
    sanitize_job_diagnostic(&raw)
}

pub(super) fn job_complete_message(cond: &JobCondition) -> String {
    let msg = cond.message.as_deref().unwrap_or("").trim();
    if msg.is_empty() {
        "coordinator job completed".to_string()
    } else {
        sanitize_job_diagnostic(msg)
    }
}
