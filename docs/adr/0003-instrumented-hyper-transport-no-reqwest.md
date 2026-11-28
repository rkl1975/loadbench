# ADR-0003: Build Explicit `hyper` 1.x Transport Pool (Reject `reqwest` and `hyper-util` Auto-Pool on Hot Path)

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #5 (F2)
- **Affected Subsystems:** `loadbench-core` (HTTP transport, DNS, TLS, connection pooling), `loadbench-cluster` (`object_store` `*-base` integration)

> **v0.3.0 Implementation Note:** In `v0.3.0`, remote object-store Range GETs are implemented in pure-Rust `HttpRangeStore` (`crates/loadbench-core/src/feeders/object_store.rs`, without `object_store` `*-base` crates); `TransportConfig` exposes `local_ips` (`crates/loadbench-core/src/transport/pool.rs`) and `DnsResolver` exposes `DnsMode` in `loadbench-core` (not CLI/YAML options); and no named `HttpTransport` trait is defined.

---

## 1. Context and Problem Statement

A load testing engine must measure accurate DNS, TCP connect, TLS handshake, TTFB, and transfer timings, enforce per-hop redirect SSRF IP pinning, support `per-vu` vs. `pooled` HTTP/1.1 and HTTP/2 connection semantics, and report `conn_reused` accurately.

High-level HTTP clients like `reqwest` hide connection reuse, do not expose granular DNS/TCP/TLS `Instant` deltas, ignore `per-vu` pool isolation, and cannot cleanly enforce per-hop DNS-to-IP SSRF pinning prior to TCP `connect()`. Similarly, `hyper-util`'s `Client` (`Connected::extra()`) can leak stale connection metadata across pooled connections.

## 2. Decision Drivers

- **Driver 1 (FinOps / Performance):** Zero-overhead hot-path HTTP/1.1 & HTTP/2 execution sharing a single `Arc<rustls::ClientConfig>` (initialized with `rustls::crypto::ring::default_provider().install_default()`) and avoiding redundant allocations or double-buffering.
- **Driver 2 (Security / SSRF Pinning):** Dial only the SSRF-validated pinned `SocketAddr` while explicitly passing the original DNS `ServerName` and ALPN `["h2", "http/1.1"]` to `tokio-rustls`.
- **Driver 3 (Reliability / Telemetry):** Record DNS/TCP/TLS `Instant` deltas strictly on cold handshakes, track `conn_reused`, and enforce mandatory `connect` (5s), `tls` (5s), and `request` (30s) timeouts.

## 3. Considered Options

1. **Option 1 (Chosen):** Explicit `hyper::client::conn::{http1, http2}` connection manager over `hyper` (`1.x`), `http`, `http-body-util`, `tokio-rustls` (`ring`), `webpki-roots`, `hickory-resolver`, and `cookie_store`.
2. **Option 2:** Use `reqwest` with custom middleware/DNS resolver.
3. **Option 3:** Use `hyper-util::client::legacy::Client` with default pooling.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Explicit `hyper` 1.x connection manager**, because it gives `loadbench-core` total control over cold-handshake timing, `per-vu` vs. `pooled` H2 sharding, pinned-IP TLS `ServerName` SNI, and per-hop redirect validation, while also serving as the underlying HTTP connector for `v0.2` `object_store` (`*-base`) range requests.

### Consequences

- **Positive:**
  - Exact cold-handshake DNS/TCP/TLS timing and accurate `conn_reused` counters without `hyper-util` `Connected::extra()` reuse leaks.
  - Clean separation between `per-vu` pools keyed by `(vu_id, authority)` and `pooled` H2 connections keyed by `(slot % h2_connections_per_host, authority)`.
  - Supports `dns_mode: cache | round-robin | per-vu` via `hickory-resolver` and `--local-ips` source binding for `TIME_WAIT` scaling.
  - Reused in `v0.2` by `object_store` (`*-base` crates) so cloud dataset fetches inherit the same SSRF-enforcing connector (eliminating `reqwest` from the dependency tree).
- **Negative / Trade-offs:**
  - More boilerplate than `reqwest` for HTTP/1.1 & HTTP/2 connection lifecycle, keepalive, and cookie jar management (`cookie_store`).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `per-vu` pools prevent cross-VU connection/TLS-session/cookie leakage; dialing pinned IPs defeats DNS rebinding TOCTOU attacks.
  - **Monthly Cloud / AI Cost Impact:** `$0`; reduces binary size and memory by eliminating `reqwest` from the dependency tree.

## 5. Pros and Cons of the Options

### Option 1: Explicit `hyper` 1.x + `tokio-rustls` + `hickory-resolver`
- **Good, because** every phase of the connection lifecycle is observable, IP-pinnable, and timeout-bounded.
- **Bad, because** connection pool eviction, H2 `GOAWAY` handling, and redirect loops must be maintained in `loadbench-core`.

### Option 2: `reqwest`
- **Good, because** redirects, cookies, and pooling work out of the box.
- **Bad, because** it obscures cold-handshake timings, cannot cleanly key `per-vu` pools, and pulls in unwanted abstractions.

### Option 3: `hyper-util::client::legacy::Client`
- **Good, because** it handles H1/H2 pooling automatically.
- **Bad, because** `Connected::extra()` reuse leaks distort telemetry and its pool keying is inflexible for `(vu_id, authority)` isolation.

## 6. Verification & Rollback Plan

- **Verification:** Integration tests against a local `tokio` TLS/HTTP1/HTTP2 mock server verifying cold vs. reused connection timings, `per-vu` isolation, `ServerName` SNI on pinned IPs, timeout clamping (`error=timeout`), and `EADDRNOTAVAIL` classification.
- **Rollback / Migration:** Transport sits behind an internal async `HttpTransport` trait in `loadbench-core`, allowing pool or H2 multiplexing adjustments without touching scenario execution or YAML specs.
