# Contributing to `loadbench`

Thank you for your interest in contributing to `loadbench`.

## Reporting Security Vulnerabilities

Do not open public issues or pull requests for suspected security vulnerabilities.
Follow the private reporting process in [`SECURITY.md`](SECURITY.md).

## Development Setup & Verification

See [`docs/architecture-and-contributing.md`](docs/architecture-and-contributing.md) for the crate map, toolchain setup (`rust-toolchain.toml`, `just doctor`), and architecture details.

Common checks:

- Fast iteration: `just test-fast`
- Single crate: `just test-crate <crate>`
- Full verification gate: `KEEP_CACHE=1 just verify`
- Hygiene and site parity: `just hygiene`
- Benchmark smoke check: `./scripts/bench.sh --keep-cache --skip-size-check` (run full `./scripts/bench.sh --keep-cache` when changing `Cargo.toml`, `Cargo.lock`, features, or Dockerfiles)

## Pull Request Guidelines

1. Open an issue first for non-trivial changes, especially anything affecting `schemas/loadbench-spec.v1.json`, `RunReport` `schema_version: "1.0"`, CLI exit codes, wire contracts, or security boundaries.
2. Architectural, schema/wire, security-boundary, or release-policy changes require an ADR created from [`docs/adr/0000-adr-template.md`](docs/adr/0000-adr-template.md) and indexed in [`docs/adr/README.md`](docs/adr/README.md).
3. Keep public `1.x` contracts backward-compatible (additive-only; see [`docs/compatibility-v1.md`](docs/compatibility-v1.md)).
4. Keep unit tests in external sibling `*_tests.rs` / `tests.rs` modules (zero inline tests under `crates/*/src/`), keep production leaf files `<= 600` lines and thin index files `<= 150` lines, and update affected docs in the same PR.
5. Never commit real secrets, keys, or tokens. Use clearly synthetic test fixtures.
6. Keep dependencies pure Rust (`rustls` + `ring` only; enforced by `deny.toml` and `fuzz/deny.toml`). If dependencies change, regenerate `THIRD_PARTY_LICENSES.txt` with `python3 scripts/generate-third-party-licenses.py`.

## Licensing

By submitting a contribution to this repository, you agree that your contribution will be licensed under the Apache License, Version 2.0 (see [`LICENSE`](LICENSE), Section 5: Submission of Contributions), without any additional terms or conditions, unless explicitly stated otherwise.
