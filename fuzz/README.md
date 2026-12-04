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
| `fuzz_replay_and_http_auth` | `importers::replay::{detect_format, read_events}` (HAR / NDJSON / OTLP) and `loadbench_mcp::http_auth::{HttpAuthConfig, HttpAuthLayer}` request admission |

Each target documents its input layout at the top of its source file; byte-framed layouts keep
the seed corpora in `corpus/<target>/` hand-craftable. Targets never touch the network, never
read the process environment, write only to a per-process scratch directory under the OS temp
dir, and bound their own allocations and iteration counts.

## Running locally

Requires a nightly toolchain and `cargo-fuzz` (AddressSanitizer is the default sanitizer):

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked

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
* `.github/workflows/fuzz.yml` runs all 9 targets as a parallel nightly-toolchain matrix
  (`workflow_dispatch` only while the repository is private, ADR-0017; `max_total_time` input,
  default 300 s, 900 s for the public nightly schedule). Crash reports are redacted: only the
  target name, the crash file's sha256 and a truncated, sanitized stack trace are uploaded or put
  into issues; raw crash inputs are uploaded only on explicit opt-in for private triage.

## Dependencies

`fuzz/Cargo.lock` is committed. `fuzz/` is outside `cargo deny check`; when bumping its
dependencies check licenses / advisories manually (for example
`cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories`).
