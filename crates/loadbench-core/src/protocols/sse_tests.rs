use super::*;

#[test]
fn framer_handles_split_crlf_and_cr_boundaries_across_chunks() {
    let mut framer = SseFramer::new();
    let t0 = Instant::now();

    // Split `\r\n` across chunks on both data line and blank dispatch line.
    assert!(
        framer
            .push_chunk(Bytes::from_static(b"data: first\r"), t0)
            .is_empty()
    );
    assert!(
        framer
            .push_chunk(Bytes::from_static(b"\n\r"), t0)
            .is_empty()
    );
    let evs = framer.push_chunk(Bytes::from_static(b"\ndata: second\r"), t0);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].data, Bytes::from_static(b"first"));

    // Next chunk starts with `\r` (not `\n`), proving the previous `\r` was a standalone CR.
    let evs2 = framer.push_chunk(Bytes::from_static(b"\rdata: third\n\n"), t0);
    assert_eq!(evs2.len(), 2);
    assert_eq!(evs2[0].data, Bytes::from_static(b"second"));
    assert_eq!(evs2[1].data, Bytes::from_static(b"third"));
    assert!(framer.finish(t0).is_none());
}

/// Review round 2, finding 7: an oversized `data:` line, an event with many `data:` lines
/// and no terminator, and an unterminated partial line all trip the event size cap.
#[test]
fn framer_caps_oversized_and_unterminated_events() {
    let t0 = Instant::now();
    // Many small data lines, never dispatched.
    let mut f = SseFramer::with_max_event_bytes(64);
    let mut seen = Vec::new();
    for _ in 0..20 {
        seen.extend(f.push_chunk(Bytes::from_static(b"data: 0123456789\n"), t0));
    }
    assert!(seen.is_empty());
    assert!(f.overflowed());
    assert!(f.finish(t0).is_none());
    assert!(f.push_chunk(Bytes::from_static(b"\n"), t0).is_empty());

    // One long line split over chunks (boundary path).
    let mut f = SseFramer::with_max_event_bytes(64);
    f.push_chunk(Bytes::from_static(b"data: "), t0);
    for _ in 0..10 {
        f.push_chunk(Bytes::from_static(b"0123456789"), t0);
    }
    assert!(f.overflowed());

    // One oversized partial line in a single chunk (fast path).
    let mut f = SseFramer::with_max_event_bytes(64);
    f.push_chunk(Bytes::from(vec![b'x'; 65]), t0);
    assert!(f.overflowed());

    // A complete oversized event in one chunk.
    let mut f = SseFramer::with_max_event_bytes(64);
    let mut big = b"data: ".to_vec();
    big.extend(std::iter::repeat_n(b'y', 100));
    big.extend_from_slice(b"\n\n");
    assert!(f.push_chunk(Bytes::from(big), t0).is_empty());
    assert!(f.overflowed());

    // Events within the cap pass, and the counter resets per event.
    let mut f = SseFramer::with_max_event_bytes(64);
    let mut n = 0;
    for _ in 0..50 {
        n += f
            .push_chunk(Bytes::from_static(b"data: 0123456789\ndata: ab\n\n"), t0)
            .len();
    }
    assert_eq!(n, 50);
    assert!(!f.overflowed());
    assert_eq!(SseFramer::new().max_event_bytes(), MAX_SSE_EVENT_BYTES);
}

#[test]
fn framer_parses_18x1mib_frames_in_8kib_chunks_linearly() {
    let mut framer = SseFramer::new();
    let t0 = Instant::now();
    let payload = vec![b'x'; 1024 * 1024];
    let mut frame = Vec::with_capacity(payload.len() + 8);
    frame.extend_from_slice(b"data: ");
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(b"\n\n");

    let start = Instant::now();
    let mut events = Vec::new();
    for _ in 0..18 {
        for chunk in frame.chunks(8192) {
            events.extend(framer.push_chunk(Bytes::copy_from_slice(chunk), t0));
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(events.len(), 18);
    assert!(events.iter().all(|e| e.data.len() == 1024 * 1024));
    // Previously ~10-17s in debug mode due to O(N^2/chunk) rescanning; linear scan takes < 1s.
    assert!(
        elapsed < Duration::from_secs(2),
        "18x1MiB framing took too long: {elapsed:?}"
    );
}

#[test]
fn framer_boundary_path_handles_oversized_and_multi_event_chunks() {
    let t0 = Instant::now();

    // Unterminated oversized chunk on boundary path trips overflow without buffering the chunk.
    let mut f = SseFramer::with_max_event_bytes(64);
    assert!(f.push_chunk(Bytes::from_static(b"data: "), t0).is_empty());
    let evs = f.push_chunk(Bytes::from(vec![b'z'; 4096]), t0);
    assert!(evs.is_empty());
    assert!(f.overflowed());

    // Multi-event chunk larger than max_event_bytes starting on a boundary line parses all events.
    let mut f = SseFramer::with_max_event_bytes(64);
    assert!(f.push_chunk(Bytes::from_static(b"da"), t0).is_empty());
    let mut chunk = b"ta: 0\n\n".to_vec();
    for i in 1..=20 {
        chunk.extend_from_slice(format!("data: {i}\n\n").as_bytes());
    }
    assert!(chunk.len() > 64);
    let evs = f.push_chunk(Bytes::from(chunk), t0);
    assert!(!f.overflowed());
    assert_eq!(evs.len(), 21);
    assert_eq!(evs[0].data, Bytes::from_static(b"0"));
    assert_eq!(evs[20].data, Bytes::from_static(b"20"));
}
