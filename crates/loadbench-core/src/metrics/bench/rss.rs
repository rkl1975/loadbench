//! Cross-platform process resident set size (RSS) reader and parsers.

use super::BenchError;

/// Parse resident pages from Linux `/proc/self/statm` contents and convert to bytes.
pub fn parse_proc_statm_rss_bytes(contents: &str, page_size: u64) -> Result<u64, BenchError> {
    let resident_pages_str = contents
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| BenchError::RssUnavailable("missing resident field in statm".into()))?;
    let resident_pages: u64 = resident_pages_str
        .parse()
        .map_err(|e| BenchError::RssUnavailable(format!("invalid statm resident pages: {e}")))?;
    Ok(resident_pages.saturating_mul(page_size))
}

/// Parse resident set size in KiB from `ps -o rss= -p <pid>` output and convert to bytes.
pub fn parse_ps_rss_kib(output: &str) -> Result<u64, BenchError> {
    let trimmed = output.trim();
    let kib: u64 = trimmed.parse().map_err(|e| {
        BenchError::RssUnavailable(format!("invalid ps rss output '{trimmed}': {e}"))
    })?;
    Ok(kib.saturating_mul(1024))
}

/// Read the current process's resident set size (RSS) in bytes.
///
/// Uses `/proc/self/statm` on Linux and `ps -o rss= -p <pid>` on macOS.
pub fn read_process_rss_bytes() -> Result<u64, BenchError> {
    #[cfg(target_os = "linux")]
    {
        const DEFAULT_PAGE_SIZE: u64 = 4096;
        let contents = std::fs::read_to_string("/proc/self/statm").map_err(|e| {
            BenchError::RssUnavailable(format!("failed to read /proc/self/statm: {e}"))
        })?;
        parse_proc_statm_rss_bytes(&contents, DEFAULT_PAGE_SIZE)
    }

    #[cfg(target_os = "macos")]
    {
        let pid = std::process::id().to_string();
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .map_err(|e| BenchError::RssUnavailable(format!("failed to execute ps: {e}")))?;
        if !out.status.success() {
            return Err(BenchError::RssUnavailable(format!(
                "ps exited with status {}",
                out.status
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_ps_rss_kib(&stdout)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(BenchError::RssUnavailable(
            "RSS reader is only supported on Linux and macOS".into(),
        ))
    }
}
