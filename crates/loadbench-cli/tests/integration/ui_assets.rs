//! Static checks for the embedded dashboard assets (no server needed).

const INDEX: &str = include_str!("../../src/ui/assets/index.html");
const BASELINE_BYTES: usize = 24_516;

#[test]
fn index_html_growth_is_bounded() {
    let delta = INDEX.len().saturating_sub(BASELINE_BYTES);
    assert!(delta < 256_000, "index.html grew by {delta} bytes");
}

#[test]
fn new_controls_have_aria_labels() {
    for id in [
        "btn-pause",
        "btn-resume",
        "btn-scale",
        "btn-stop",
        "scale-input",
    ] {
        let start = INDEX
            .find(&format!("id=\"{id}\""))
            .unwrap_or_else(|| panic!("missing control {id}"));
        let tag_end = INDEX[start..].find('>').unwrap() + start;
        assert!(
            INDEX[start..tag_end].contains("aria-label="),
            "control {id} lacks aria-label"
        );
    }
    assert!(INDEX.contains("aria-live=\"polite\""));
}

#[test]
fn csrf_header_and_no_dynamic_inner_html() {
    assert!(INDEX.contains("X-CSRF-Token"));
    assert!(INDEX.contains("/api/pause") && INDEX.contains("/api/resume"));
    assert!(!INDEX.contains("innerHTML"), "innerHTML must not be used");
    assert!(!INDEX.contains("outerHTML") && !INDEX.contains("insertAdjacentHTML"));
    assert!(!INDEX.contains("src=\"http") && !INDEX.contains("href=\"http"));
}
