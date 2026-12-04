//! Per-process scratch directories under the OS temp dir for fuzz targets that need files.
//!
//! Each fuzz process creates `<temp>/<prefix><pid>` once. libFuzzer exits via `_exit` (crash,
//! `-max_total_time`, `-runs`), so destructors never run; instead every new process sweeps
//! directories with its own `prefix` whose pid is no longer running. Only real directories
//! (never symlinks) named exactly `<prefix><digits>` are touched, and `remove_dir_all` does not
//! follow symlinks inside them.

use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Remove stale `<prefix><pid>` scratch dirs of dead processes, then create and return this
/// process's own `<temp>/<prefix><pid>`.
pub fn scratch_dir(prefix: &str) -> PathBuf {
    let temp = std::env::temp_dir();
    let own = std::process::id();
    if let Ok(entries) = std::fs::read_dir(&temp) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name
                .to_str()
                .and_then(|n| n.strip_prefix(prefix))
                .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|digits| digits.parse::<u32>().ok())
            else {
                continue;
            };
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if pid != own && is_dir && !process_alive(pid) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    let dir = temp.join(format!("{prefix}{own}"));
    std::fs::create_dir_all(&dir).expect("create fuzz scratch dir");
    dir
}

/// Conservative liveness check: `false` only when the pid is known not to exist.
fn process_alive(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        return std::path::Path::new("/proc").join(pid.to_string()).exists();
    }
    match Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => true,
        // Dead only on an explicit "No such process" (ESRCH); EPERM etc. mean "exists".
        Ok(out) => !String::from_utf8_lossy(&out.stderr)
            .to_ascii_lowercase()
            .contains("no such process"),
        Err(_) => true,
    }
}
