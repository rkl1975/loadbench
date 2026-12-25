use super::*;

fn base_args() -> CompareArgs {
    CompareArgs {
        runs_dir: None,
        baseline_tag: None,
        last_n: 10,
        baseline: vec![PathBuf::from("b.json")],
        current: vec![PathBuf::from("c.json")],
        current_tag: None,
        current_last_n: 1,
        metrics: vec![],
        quantiles: vec![],
        test: "mann-whitney".to_string(),
        alpha: 0.05,
        min_effect: 5.0,
        min_samples: 3,
        mad_threshold: 3.5,
        format: "markdown".to_string(),
        output: None,
    }
}

#[test]
fn validate_accepts_defaults_and_rejects_bad_usage() {
    assert!(validate(&base_args()).is_ok());

    let mut a = base_args();
    a.baseline.clear();
    assert!(validate(&a).unwrap_err().contains("baseline is required"));

    let mut a = base_args();
    a.current.clear();
    assert!(validate(&a).unwrap_err().contains("current sample"));

    let mut a = base_args();
    a.baseline_tag = Some("main".into());
    assert!(validate(&a).unwrap_err().contains("--runs-dir"));

    let mut a = base_args();
    a.alpha = 1.5;
    assert!(validate(&a).is_err());

    let mut a = base_args();
    a.quantiles = vec!["p42".into()];
    assert!(validate(&a).unwrap_err().contains("--quantile"));

    let mut a = base_args();
    a.metrics = vec!["error_rate".into()];
    a.quantiles = vec!["value".into()];
    assert!(validate(&a).is_ok());

    let mut a = base_args();
    a.metrics = vec!["error_rate".into()];
    a.quantiles = vec!["VALUE".into()];
    assert!(validate(&a).is_ok());

    let mut a = base_args();
    a.metrics = vec!["http_req_duration".into()];
    a.quantiles = vec!["value".into()];
    assert!(validate(&a).unwrap_err().contains("--quantile"));

    let mut a = base_args();
    a.metrics = vec!["error_rate".into(), "http_req_duration".into()];
    a.quantiles = vec!["value".into()];
    assert!(validate(&a).unwrap_err().contains("--quantile"));

    let mut a = base_args();
    a.test = "anova".into();
    assert!(validate(&a).is_err());

    let mut a = base_args();
    a.format = "yaml".into();
    assert!(validate(&a).is_err());

    let mut a = base_args();
    a.min_samples = 1;
    assert!(validate(&a).is_err());
}
