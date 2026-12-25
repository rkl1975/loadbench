use loadbench_core::safety::{REDACTED, Redactor, is_sensitive_header_name};

use crate::json::RunReport;

pub(super) fn scrub_report_extra(report: &mut RunReport, redactor: &Redactor) {
    for err in &mut report.errors {
        err.message = scrub_inline_headers(&redactor.scrub_str(&err.message));
    }
    for bucket in &mut report.series {
        bucket.error_snippet = bucket
            .error_snippet
            .as_deref()
            .map(|s| scrub_inline_headers(&redactor.scrub_str(s)));
    }
}

/// Defense-in-depth scrubbing for inline `Header: value` secrets in saved error snippets
/// when `results.json` is rendered in a fresh CLI process without runtime taint state.
fn scrub_inline_headers(input: &str) -> String {
    let mut lines = Vec::new();
    for line in input.lines() {
        if let Some((name, _value)) = line.split_once(':')
            && is_sensitive_header_name(name)
        {
            lines.push(format!("{}: {REDACTED}", name.trim()));
            continue;
        }
        lines.push(scrub_inline_query_params(&scrub_bearer_tokens(line)));
    }
    lines.join("\n")
}

fn scrub_inline_query_params(line: &str) -> String {
    let mut out = line.to_string();
    for param in [
        "api_key=",
        "token=",
        "access_token=",
        "auth_token=",
        "key=",
        "sig=",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].to_ascii_lowercase().find(param) {
            let eq_end = search_from + rel + param.len();
            let val_end = out[eq_end..]
                .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';'))
                .map_or(out.len(), |off| eq_end + off);
            if val_end > eq_end {
                out.replace_range(eq_end..val_end, REDACTED);
                search_from = eq_end + REDACTED.len();
            } else {
                search_from = eq_end;
            }
        }
    }
    out
}

fn scrub_bearer_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for prefix in ["bearer ", "basic "] {
        if let Some(idx) = lower.find(prefix) {
            let after_prefix = idx + prefix.len();
            let token_end = line[after_prefix..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',')
                .map_or(line.len(), |off| after_prefix + off);
            if token_end > after_prefix {
                let mut out = String::with_capacity(line.len());
                out.push_str(&line[..after_prefix]);
                out.push_str(REDACTED);
                out.push_str(&scrub_bearer_tokens(&line[token_end..]));
                return out;
            }
        }
    }
    line.to_string()
}

pub(super) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
