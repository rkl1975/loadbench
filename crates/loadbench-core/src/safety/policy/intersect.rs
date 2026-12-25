//! Set-intersection and host/port normalization helpers for policy narrowing.

use std::collections::HashSet;

pub(super) fn min_option(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

pub(super) fn normalize_host_list(hosts: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(hosts.len());
    for host in hosts {
        let norm = crate::safety::ssrf::normalize_host(host);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

pub(super) fn intersect_operator_and_spec_hosts(
    operator: Option<&[String]>,
    spec: &[String],
) -> (Vec<String>, bool) {
    match operator {
        Some(op_raw) => {
            let op_norm = normalize_host_list(op_raw);
            if op_norm.is_empty() {
                return (Vec::new(), true);
            }
            if spec.is_empty() {
                return (op_norm, false);
            }
            let spec_norm = normalize_host_list(spec);
            if spec_norm.is_empty() {
                return (Vec::new(), true);
            }
            let inter = intersect_host_lists(&op_norm, &spec_norm);
            if inter.is_empty() {
                (Vec::new(), true)
            } else {
                (inter, false)
            }
        }
        None => {
            if spec.is_empty() {
                return (Vec::new(), false);
            }
            let spec_norm = normalize_host_list(spec);
            if spec_norm.is_empty() {
                (Vec::new(), true)
            } else {
                (spec_norm, false)
            }
        }
    }
}

pub(super) fn intersect_host_lists(a: &[String], b: &[String]) -> Vec<String> {
    let a_norm = normalize_host_list(a);
    let b_norm = normalize_host_list(b);
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for cand in &b_norm {
        if a_norm.iter().any(|allowed| pattern_covers(allowed, cand)) && seen.insert(cand.clone()) {
            out.push(cand.clone());
        }
    }
    for cand in &a_norm {
        if b_norm.iter().any(|allowed| pattern_covers(allowed, cand)) && seen.insert(cand.clone()) {
            out.push(cand.clone());
        }
    }
    out
}

fn pattern_covers(general: &str, specific: &str) -> bool {
    if general == specific {
        return true;
    }
    crate::safety::ssrf::host_matches_pattern(specific, general)
}

fn dedup_u16(ports: &[u16]) -> Vec<u16> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(ports.len());
    for &p in ports {
        if seen.insert(p) {
            out.push(p);
        }
    }
    out
}

pub(super) fn intersect_u16_lists(a: &[u16], b: &[u16]) -> Option<Vec<u16>> {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Some(Vec::new()),
        (true, false) => Some(dedup_u16(b)),
        (false, true) => Some(dedup_u16(a)),
        (false, false) => {
            let set: HashSet<u16> = b.iter().copied().collect();
            let mut seen = HashSet::new();
            let inter: Vec<u16> = a
                .iter()
                .copied()
                .filter(|p| set.contains(p) && seen.insert(*p))
                .collect();
            if inter.is_empty() { None } else { Some(inter) }
        }
    }
}
