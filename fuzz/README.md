# loadbench fuzz targets

Isolated [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) workspace for
loadbench's untrusted-input parsers and protocol boundaries (ADR-0016, M10 #160 / #161 / #182).

`fuzz/` is **excluded** from the main workspace (`exclude = ["fuzz"]` in the root
`Cargo.toml`) and is its own single-crate workspace with its own `Cargo.lock`. `libfuzzer-sys`
and `arbitrary` therefore never enter the release dependency graph, the release binaries, or
`cargo deny check`.

## Targets

| Target | Surface |
|---|---|
| `fuzz_yaml_spec` | YAML 1.2 parse, v1 JSON Schema, `${ENV}` interpolation (fixed fake env): `config::validate_str_with_options` / `validate_str_with_env` |
| `fuzz_ssrf_ip` | `safety::ssrf::canonicalize_ip` + `SsrfPolicy` on IPv4 / IPv6 / IPv4-mapped / IPv4-compatible / 6to4 / NAT64 / Teredo forms and free-form URLs |
| `fuzz_feeder_idx_csv` | `.idx` sidecar `SidecarIndex::{decode,encode}`, `csv::ReaderBuilder`, `build_local_sidecar_index`, `Feeder::open_std_file_with_options` + `next_row` (CSV / JSONL, indexed + streaming modes) |
| `fuzz_cluster_proto` | `loadbench_cluster::pb` prost decode / round-trip, `ClusterMetricsMerger::merge_delta`, `shards_from_msgs`, `SecretSet::from_proto`, `merge::decode_histogram_v2_deflate` |
| `fuzz_wasm_hook` | `WasmHook::decode_inline` / `WasmHook::compile` (bounded `WasmHookConfig`) and both hook entry points under `wasmi` |
| `fuzz_mcp_sandbox` | `WorkspaceJail` path validation incl. symlink / `..` escapes, `McpSandbox::{validate_importer_path, jail_replay_source, validate_spec_yaml}`, `escape_untrusted_fence` / `frame_untrusted_response_body` |
| `fuzz_auth_jwt_sigv4` | `safety::jwt::{decode_unverified_header, verify_jws, parse_token_response, JwkSet}`, `transport::sigv4::{canonical_request, parse_imds_credentials_json, parse_assume_role_with_web_identity_xml, parse_rfc3339}` |
| `fuzz_llm_sse` | `protocols::sse::SseFramer` over arbitrary chunk boundaries -> `LlmDecoder` (all 5 profiles) -> `LlmAccumulator` tool-call assembly -> `ToolSchemaSet` validation |
| `fuzz_replay_and_http_auth` | `loadbench_importers::replay::{detect_format, read_events}` (HAR / NDJSON / OTLP) and `loadbench_mcp::http_auth::{HttpAuthConfig, HttpAuthLayer}` request admission |

Each target documents its input layout at the top of its source file; byte-framed layouts keep
the seed corpora in `corpus/<target>/` hand-craftable. Targets never touch the network, never
read the process environment, write only to a per-process scratch directory under the OS temp
dir, and bound their own allocations and iteration counts.

## Running locally

Requires a nightly toolchain and `cargo-fuzz` (AddressSanitizer is the default sanitizer). CI pins
the dated nightly in `FUZZ_TOOLCHAIN` (`.github/workflows/fuzz.yml`); any recent nightly works locally:

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked --version 0.13.2   # the version CI pins

# List / build / run (from the repository root)
cargo +nightly fuzz list
cargo +nightly fuzz build
cargo +nightly fuzz run fuzz_ssrf_ip -- -max_total_time=60 -rss_limit_mb=2048
```

`cargo fuzz run <target>` uses `fuzz/corpus/<target>/` as its corpus and **writes new inputs
there**. To keep the committed seeds untouched, pass a scratch copy as the first corpus
directory:

```sh
cp -r fuzz/corpus/fuzz_ssrf_ip /tmp/ssrf-corpus
cargo +nightly fuzz run fuzz_ssrf_ip /tmp/ssrf-corpus -- -max_total_time=60 -rss_limit_mb=2048
```

Crashes land in `fuzz/artifacts/<target>/` (git-ignored). Reproduce one with
`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<crash-file>`.

A stable toolchain is enough to type-check every target:

```sh
cargo check --manifest-path fuzz/Cargo.toml --bins --locked
```

## CI

* `.github/workflows/ci.yml` job `fuzz-check` runs the `cargo check` above on stable.
* `.github/workflows/fuzz.yml` runs all 9 targets as a parallel matrix on a pinned, dated nightly
  toolchain (`workflow_dispatch` only while the repository is private, ADR-0017; `max_total_time`
  input, default 300 s, at most 1200 s, `0` rejected; 900 s for the public nightly schedule; the
  libFuzzer step has its own step timeout so a hung target cannot run unbounded). The cached corpus is
  capped at 5 MiB per target (at most 50 MiB across all 9). Crash reports are redacted: only the
  target name, the crash file's sha256 and a truncated, sanitized stack trace are uploaded or put
  into issues. Raw crash inputs are never uploaded; to reproduce a crash, run the reported target
  locally (see above). Scheduled runs open at most one issue per target and
  crash site (panic location / top stack frames) and comment on it for repeats.

### Security-relevant crashes

Issues opened by scheduled fuzz runs (once the repository is public) are **public** and carry a
crash signature only (target, input sha256, sanitized stack trace); no crash input is attached. A
crash with security impact must be reported privately as described in
[`SECURITY.md`](../SECURITY.md#automated-fuzzing); the maintainers convert such an issue into a
private advisory, or lock and edit it.

## Findings

### `wasmi` debug assertion on trailing opcodes after a function's final `end`

`fuzz_wasm_hook` found an input class that makes `wasmi` (2.0.5) panic on an internal debug
assertion instead of returning an error: a function body that has more opcodes **after** the
`end` that closes the function, for example a body of `i32.const 0; end; nop`. Such a module is
invalid WebAssembly, but `Module::new` hits the assertion while compiling it instead of
returning a validation error. `cargo fuzz` builds with debug assertions on, so the fuzzer
sees a crash.

Mitigation in loadbench: `WasmHook::compile` first runs `wasmi::Module::validate` on the bytes and
only calls `Module::new` for a module that validated, so these inputs are rejected with
`WasmHookError::Compile` (a regression test in `crates/loadbench-scripting/src/wasm_hook_tests.rs`
covers the body above). No dependency was added.

This should also be reported upstream to [`wasmi`](https://github.com/wasmi-labs/wasmi) with a
minimal module, so `Module::new` returns a validation error for it without the pre-check.

## Dependencies

`fuzz/Cargo.lock` is committed. The fuzz workspace has its own `cargo-deny` policy,
`fuzz/deny.toml` (the root policy plus an NCSA license allowance scoped to `libfuzzer-sys`); CI
checks it with `cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories`, and
Dependabot watches both `/` and `/fuzz`.
