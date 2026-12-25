use super::*;

#[test]
fn live_event_to_snapshot_maps_and_bounds_recent_errors() {
    let mut entries: Vec<pb::ErrorTailEntry> = (0..25)
        .map(|i| pb::ErrorTailEntry {
            timestamp_unix_ms: 1_000 + i,
            scenario: "checkout".to_string(),
            step: format!("step-{i}"),
            status: Some(502),
            error: format!("err-{i}"),
            worker_id: format!("w-{}", i % 2),
        })
        .collect();
    entries[24].error = "a".repeat(700);
    entries[23].status = Some(u32::MAX);

    let ev = pb::ClusterLiveEvent {
        recent_errors: entries,
        ..Default::default()
    };
    let snap = live_event_to_snapshot(&ev);
    assert_eq!(snap.recent_errors.len(), LIVE_ERROR_TAIL_CAP);
    assert_eq!(snap.recent_errors[0].step, "step-5");
    assert_eq!(snap.recent_errors[0].status, Some(502));
    assert_eq!(snap.recent_errors[18].status, None);
    assert_eq!(
        snap.recent_errors[19].error.chars().count(),
        LIVE_ERROR_MESSAGE_MAX_CHARS
    );

    let empty_snap = live_event_to_snapshot(&pb::ClusterLiveEvent::default());
    assert!(empty_snap.recent_errors.is_empty());
}
