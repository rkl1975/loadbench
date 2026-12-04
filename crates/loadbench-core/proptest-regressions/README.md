# proptest regressions

Shrunk failure seeds written by `crates/loadbench-core/tests/proptest_invariants.rs`
(`FileFailurePersistence::Direct`, file `proptest_invariants.txt`). Commit any file proptest
writes here: every run replays persisted seeds before generating new cases, so a fixed bug
stays fixed. CI runs the suite with `PROPTEST_CASES=64` and a fixed RNG seed
(override locally with `PROPTEST_RNG_SEED=<u64>` or `PROPTEST_CASES=<n>`).
