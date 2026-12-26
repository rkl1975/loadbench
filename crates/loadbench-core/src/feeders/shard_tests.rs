use super::*;

/// Offsets of `rows` rows each `width` bytes long after a `header`-byte header.
fn offsets(rows: u64, header: u64, width: u64) -> (Vec<u64>, u64) {
    let offs: Vec<u64> = (0..rows).map(|i| header + i * width).collect();
    (offs, header + rows * width)
}

fn plan(mode: FeederMode, rows: u64, workers: u32) -> FeederShardPlan {
    let (o, len) = offsets(rows, 8, 10);
    FeederShardPlan::plan_offsets(&o, len, mode, workers, 0, &[], 7).unwrap()
}

#[test]
fn unique_partitions_rows_contiguously_and_evenly() {
    let p = plan(FeederMode::Unique, 9, 3);
    let ranges: Vec<_> = p.shards.iter().map(|s| (s.row_start, s.row_end)).collect();
    assert_eq!(ranges, vec![(0, 3), (3, 6), (6, 9)]);
    assert_eq!(p.total_rows, 9);
    assert_eq!(p.file_len, 98);
}

#[test]
fn unique_uneven_split_gives_first_shards_one_extra_row() {
    let p = plan(FeederMode::Unique, 11, 4);
    let counts: Vec<_> = p.shards.iter().map(FeederShard::row_count).collect();
    assert_eq!(counts, vec![3, 3, 3, 2]);
    let mut next = 0;
    for s in &p.shards {
        assert_eq!(s.row_start, next);
        next = s.row_end;
    }
    assert_eq!(next, 11);
}

#[test]
fn byte_ranges_align_to_rows_and_tile_the_data() {
    let (o, len) = offsets(10, 8, 10);
    let p = FeederShardPlan::plan_offsets(&o, len, FeederMode::Unique, 3, 0, &[], 1).unwrap();
    assert_eq!(p.shards[0].byte_start, 8);
    let mut prev_end = 8;
    for s in &p.shards {
        assert_eq!(s.byte_start, prev_end, "shards must be contiguous");
        assert!(o.contains(&s.byte_start));
        assert!(s.byte_end == len || o.contains(&s.byte_end));
        prev_end = s.byte_end;
        s.validate_against(&o, len).unwrap();
    }
    assert_eq!(prev_end, len);
}

#[test]
fn empty_shards_when_fewer_rows_than_workers() {
    let p = plan(FeederMode::Unique, 2, 5);
    let counts: Vec<_> = p.shards.iter().map(FeederShard::row_count).collect();
    assert_eq!(counts, vec![1, 1, 0, 0, 0]);
    for s in &p.shards[2..] {
        assert!(s.is_empty());
        assert_eq!(s.byte_start, s.byte_end);
        assert_eq!(s.byte_end, p.file_len);
    }
    let rt = ShardRuntime::new(p.shards[3]);
    for on in [OnExhausted::Stop, OnExhausted::Wrap] {
        assert!(matches!(
            rt.pick(0, on, 1.0, None).unwrap(),
            ShardPick::Outcome(FeederOutcome::ExhaustedStop)
        ));
    }
    assert!(matches!(
        rt.pick(0, OnExhausted::Error, 1.0, None).unwrap(),
        ShardPick::Outcome(FeederOutcome::ExhaustedError)
    ));
}

#[test]
fn zipf_shards_cover_full_range_with_distinct_deterministic_seeds() {
    let a = plan(FeederMode::Zipf, 50, 8);
    let b = plan(FeederMode::Zipf, 50, 8);
    assert_eq!(a, b, "plans must be deterministic");
    let mut seeds: Vec<u64> = a.shards.iter().map(|s| s.seed).collect();
    for s in &a.shards {
        assert_eq!((s.row_start, s.row_end), (0, 50));
        assert_eq!((s.byte_start, s.byte_end), (8, a.file_len));
    }
    seeds.sort_unstable();
    seeds.dedup();
    assert_eq!(seeds.len(), 8, "seeds must be distinct");
    let (o, len) = offsets(50, 8, 10);
    let c = FeederShardPlan::plan_offsets(&o, len, FeederMode::Zipf, 8, 0, &[], 8).unwrap();
    assert_ne!(a.shards[0].seed, c.shards[0].seed, "base seed must matter");

    // Same seed -> same sample sequence.
    let pick_seq = |shard: FeederShard| -> Vec<usize> {
        let rt = ShardRuntime::new(shard);
        (0..20)
            .map(
                |_| match rt.pick(0, OnExhausted::Wrap, 1.0, None).unwrap() {
                    ShardPick::Local(i) => i,
                    ShardPick::Outcome(_) => panic!("unexpected exhaustion"),
                },
            )
            .collect()
    };
    assert_eq!(pick_seq(a.shards[2]), pick_seq(b.shards[2]));
}

#[test]
fn per_vu_maps_vu_slices_to_rows() {
    let (o, len) = offsets(10, 8, 10);
    let split = [(0, 4), (4, 7), (7, 10)];
    let p = FeederShardPlan::plan_offsets(&o, len, FeederMode::PerVu, 3, 10, &split, 0).unwrap();
    let ranges: Vec<_> = p
        .shards
        .iter()
        .map(|s| (s.row_start, s.row_end, s.vu_start))
        .collect();
    assert_eq!(ranges, vec![(0, 4, 0), (4, 7, 4), (7, 10, 7)]);

    let rt = ShardRuntime::new(p.shards[1]);
    // Worker-local VU 2 is global VU 6 -> global row 6 -> local row 2.
    assert!(matches!(
        rt.pick(2, OnExhausted::Stop, 1.0, None).unwrap(),
        ShardPick::Local(2)
    ));
}

#[test]
fn per_vu_wrapping_slices_cover_needed_rows() {
    assert_eq!(per_vu_rows(4, 8, 10), (4, 8));
    // VUs 12..15 wrap onto rows 2..5.
    assert_eq!(per_vu_rows(12, 15, 10), (2, 5));
    // VUs 8..12 wrap across the end: rows {8, 9, 0, 1} -> full range.
    assert_eq!(per_vu_rows(8, 12, 10), (0, 10));
    // More VUs than rows -> full range.
    assert_eq!(per_vu_rows(0, 25, 10), (0, 10));
    // Empty slice.
    assert_eq!(per_vu_rows(3, 3, 10), (3, 3));

    let (o, len) = offsets(10, 8, 10);
    let split = [(0, 10), (10, 15)];
    let p = FeederShardPlan::plan_offsets(&o, len, FeederMode::PerVu, 2, 15, &split, 0).unwrap();
    let rt = ShardRuntime::new(p.shards[1]);
    // Global VU 13 wraps to row 3.
    assert!(matches!(
        rt.pick(3, OnExhausted::Wrap, 1.0, None).unwrap(),
        ShardPick::Local(3)
    ));
    assert!(matches!(
        rt.pick(3, OnExhausted::Stop, 1.0, None).unwrap(),
        ShardPick::Outcome(FeederOutcome::ExhaustedStop)
    ));
}

#[test]
fn unique_runtime_walks_rows_then_exhausts_or_wraps() {
    let p = plan(FeederMode::Unique, 5, 2);
    let rt = ShardRuntime::new(p.shards[0]);
    let picks: Vec<usize> = (0..3)
        .map(
            |_| match rt.pick(0, OnExhausted::Wrap, 1.0, None).unwrap() {
                ShardPick::Local(i) => i,
                ShardPick::Outcome(_) => panic!(),
            },
        )
        .collect();
    assert_eq!(picks, vec![0, 1, 2]);
    assert!(matches!(
        rt.pick(0, OnExhausted::Wrap, 1.0, None).unwrap(),
        ShardPick::Local(0)
    ));
    let rt = ShardRuntime::new(p.shards[1]);
    rt.pick(0, OnExhausted::Stop, 1.0, None).unwrap();
    rt.pick(0, OnExhausted::Stop, 1.0, None).unwrap();
    assert!(matches!(
        rt.pick(0, OnExhausted::Stop, 1.0, None).unwrap(),
        ShardPick::Outcome(FeederOutcome::ExhaustedStop)
    ));
}

#[test]
fn per_vu_zero_vu_shard_reports_exhaustion_not_error() {
    let (o, len) = offsets(10, 8, 10);
    // Worker 1 owns no VUs -> empty shard [4, 4).
    let split = [(0, 4), (4, 4), (4, 6)];
    let p = FeederShardPlan::plan_offsets(&o, len, FeederMode::PerVu, 3, 6, &split, 0).unwrap();
    assert_eq!(p.shards[1].row_count(), 0);
    let rt = ShardRuntime::new(p.shards[1]);
    for (oe, want) in [
        (OnExhausted::Stop, FeederOutcome::ExhaustedStop),
        (OnExhausted::Error, FeederOutcome::ExhaustedError),
        (OnExhausted::Wrap, FeederOutcome::ExhaustedStop),
    ] {
        match rt.pick(0, oe, 1.0, None).unwrap() {
            ShardPick::Outcome(got) => assert_eq!(got, want),
            ShardPick::Local(i) => panic!("empty shard returned row {i}"),
        }
        assert!(matches!(rt.peek(0, oe).unwrap(), ShardPick::Outcome(_)));
    }
}

#[test]
fn peek_does_not_consume_unique_rows_or_zipf_rng() {
    let p = plan(FeederMode::Unique, 6, 2);
    let rt = ShardRuntime::new(p.shards[1]);
    for _ in 0..3 {
        assert!(matches!(
            rt.peek(0, OnExhausted::Stop).unwrap(),
            ShardPick::Local(0)
        ));
    }
    assert!(matches!(
        rt.pick(0, OnExhausted::Stop, 1.0, None).unwrap(),
        ShardPick::Local(0)
    ));
    assert!(matches!(
        rt.peek(0, OnExhausted::Stop).unwrap(),
        ShardPick::Local(1)
    ));

    let p = plan(FeederMode::Zipf, 50, 2);
    let a = ShardRuntime::new(p.shards[0]);
    let b = ShardRuntime::new(p.shards[0]);
    assert!(matches!(
        a.peek(0, OnExhausted::Wrap).unwrap(),
        ShardPick::Local(0)
    ));
    let draw = |rt: &ShardRuntime| -> Vec<usize> {
        (0..20)
            .map(
                |_| match rt.pick(0, OnExhausted::Wrap, 1.0, None).unwrap() {
                    ShardPick::Local(i) => i,
                    ShardPick::Outcome(_) => panic!(),
                },
            )
            .collect()
    };
    assert_eq!(draw(&a), draw(&b), "peek must not advance the seeded RNG");
}

#[test]
fn plan_rejects_bad_inputs() {
    let (o, len) = offsets(4, 8, 10);
    let err = |r: Result<FeederShardPlan, FeederError>| r.unwrap_err().to_string();
    let p = |off: &[u64], l: u64, m: FeederMode, w: u32| {
        FeederShardPlan::plan_offsets(off, l, m, w, 0, &[], 0)
    };
    assert!(err(p(&o, len, FeederMode::Unique, 0)).contains("at least one worker"));
    assert!(err(p(&o, len, FeederMode::Unique, MAX_SHARD_WORKERS + 1)).contains("at most"));
    assert!(err(p(&o, len, FeederMode::Shared, 2)).contains("not sharded"));
    assert!(err(p(&o, len, FeederMode::Random, 2)).contains("not sharded"));
    assert!(err(p(&[8, 18, 18, 38], len, FeederMode::Unique, 2)).contains("strictly increasing"));
    assert!(err(p(&[8, 18, 28, 48], len, FeederMode::Unique, 2)).contains("beyond"));
    assert!(err(p(&o, 30, FeederMode::Unique, 2)).contains("beyond"));
    // per_vu needs one ordered, in-bounds VU range per worker.
    let pv = |split: &[(u64, u64)]| {
        FeederShardPlan::plan_offsets(&o, len, FeederMode::PerVu, 2, 4, split, 0)
    };
    assert!(err(pv(&[(0, 4)])).contains("one VU range per worker"));
    assert!(err(pv(&[(0, 3), (2, 4)])).contains("invalid"));
    assert!(err(pv(&[(0, 2), (2, 5)])).contains("invalid"));
    assert!(pv(&[(0, 2), (2, 4)]).is_ok());
    assert!(p(&o, len, FeederMode::Unique, MAX_SHARD_WORKERS).is_ok());

    // per_vu rejects all-zero VU/slot splits (total_vus == 0 or all-zero ranges).
    let zero_total =
        FeederShardPlan::plan_offsets(&o, len, FeederMode::PerVu, 2, 0, &[(0, 0), (0, 0)], 0);
    assert!(err(zero_total).contains("non-zero"));
    let all_empty_ranges =
        FeederShardPlan::plan_offsets(&o, len, FeederMode::PerVu, 2, 4, &[(0, 0), (0, 0)], 0);
    assert!(err(all_empty_ranges).contains("non-zero"));
}

#[test]
fn shard_validation_rejects_mismatched_index() {
    let (o, len) = offsets(6, 8, 10);
    let p = FeederShardPlan::plan_offsets(&o, len, FeederMode::Unique, 2, 0, &[], 0).unwrap();
    let s = p.shards[1];
    s.validate_against(&o, len).unwrap();
    assert!(s.validate_against(&o[..5], len).is_err());
    assert!(s.validate_against(&o, len + 1).is_err());
    let mut bad = s;
    bad.byte_start += 1;
    assert!(
        bad.validate_against(&o, len)
            .unwrap_err()
            .to_string()
            .contains("aligned")
    );
    let mut bad = s;
    bad.row_end = 7;
    assert!(bad.validate_against(&o, len).is_err());
    let mut bad = s;
    bad.worker_index = 2;
    assert!(bad.validate_against(&o, len).is_err());

    // SEC-016: validate_against rejects unsorted, duplicate, and out-of-bounds interior offsets.
    let plan4 =
        FeederShardPlan::plan_offsets(&[0, 20, 50, 80], 100, FeederMode::Unique, 1, 0, &[], 0)
            .unwrap();
    let shard4 = plan4.shards[0];
    assert!(shard4.validate_against(&[0, 20, 50, 80], 100).is_ok());
    for bad_offsets in [
        [0, 50, 20, 80],
        [0, 50, 80, 20],
        [0, 10, 10, 80],
        [0, 20, 50, 100],
    ] {
        assert!(
            shard4.validate_against(&bad_offsets, 100).is_err(),
            "accepted bad offsets {bad_offsets:?}"
        );
    }
}

#[test]
fn plan_round_trips_through_serde() {
    let p = plan(FeederMode::Unique, 7, 3);
    let json = serde_json::to_string(&p).unwrap();
    assert!(json.contains("\"mode\":\"unique\""));
    let back: FeederShardPlan = serde_json::from_str(&json).unwrap();
    assert_eq!(p, back);
}
