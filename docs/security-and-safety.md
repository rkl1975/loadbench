# Security & Safety Architecture

`loadbench` treats untrusted scenario YAML files, feeder datasets, remote HTTP redirects, and AI/MCP invocations as potentially adversarial inputs. Every safety control defaults to **deny** and can only be narrowed by a scenario.

---

## Security Request Pipeline

```mermaid
flowchart TD
    PolicyFile["Read-Only --policy YAML"] --> Intersect["OperatorPolicy ∩ CLI Flags ∩ spec.safety"]
    CLI["CLI Safety Flags"] --> Intersect
    Spec["Untrusted loadbench.yaml"] --> Intersect
    Intersect --> DNS["DNS Lookup (hickory-resolver)"]
    DNS --> Canon["Canonicalize IPv4-mapped IPv6\n(::ffff:127.0.0.1 -> 127.0.0.1)"]
    Canon --> CIDR{"SSRF CIDR Policy\nDefault: Block Loopback, RFC1918,\nCGNAT, ULA, 169.254/16 Metadata"}
    CIDR -- Blocked --> Reject["Block Dial Before Connect\nLog SsrfBlockReason"]
    CIDR -- Allowed --> Limiter["Non-Blocking governor MaxRpsLimiter\n(Wait-Free Burst Shed)"]
    Limiter --> Dial["Pin Validated SocketAddr on Every Dial & Redirect"]
    Dial --> Redact["Redactor + EphemeralTaintGuard\nScrub Logs, Error Ring & Reports"]
```

---

## 1. Immutable Operator Safety Policy (`--policy`)

Operators and CI runners pass a read-only `--policy` file ([`examples/operator-policy.yaml`](../examples/operator-policy.yaml)) alongside any scenario:

```yaml
allow_hosts:
  - "staging.example.com"
  - "*.staging.internal"
max_rps: 200
max_in_flight: 100
cidrs:
  allow_loopback: false
  allow_private_cidrs: false
  allow_metadata: false
  allow_proxy_env: false
```

### Intersection Rules ([`safety/policy.rs`](../crates/loadbench-core/src/safety/policy.rs))

- **Strict schema (`#[serde(deny_unknown_fields)]`):** Typos or unknown keys in `--policy` fail immediately with exit `3`.
- **Monotonic narrowing (`operator_policy ∩ cli ∩ spec.safety`):**
  - `max_rps` = `min(policy, cli, spec)` (`0` sheds all traffic).
  - `max_in_flight` = `min(policy, cli, spec)`.
  - `allow_hosts` = intersection (empty intersection denies all hosts unless unconstrained).
  - `cidrs.*` = logical `AND` (`allow_private_cidrs: true` **never** implies `allow_metadata: true`).
- **Non-blocking `MaxRpsLimiter`:** Uses `governor` wait-free `check()`, immediately shedding excess traffic and incrementing `policy_throttled_total` without distorting latency histograms. Assert `policy_throttled_total == 0` in CI thresholds to catch over-throttled runs.

---

## 2. Canonical SSRF IP Pinning ([`safety/ssrf.rs`](../crates/loadbench-core/src/safety/ssrf.rs))

- **Default Denied CIDRs:** Loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::`), multicast, and broadcast.
- **IPv4-Mapped IPv6 Canonicalization:** `::ffff:127.0.0.1` and `::ffff:169.254.169.254` are unwrapped to IPv4 before CIDR evaluation so dual-stack bypasses fail.
- **Port-scoped loopback (`allow_loopback_ports`):** Local tests can allow only specific ports (e.g. `8080`, `9090`) instead of all localhost services.
- **Proxy Isolation:** `HTTP_PROXY` / `HTTPS_PROXY` environment variables are **ignored by default** unless `allow_proxy_env: true`, preventing SSRF escapes through corporate proxies.
- **Redirect & Protocol Pinning:** HTTP redirect hops ([`transport/redirect.rs`](../crates/loadbench-core/src/transport/redirect.rs)), WebSocket upgrades, SSE streams, Dynamic gRPC channels, `quinn` HTTP/3 UDP dials, `object_store` Range GETs, and `loadbench schedule` webhook alerts all share the same SSRF validator and pin the exact resolved IP per connection.

---

## 3. Secret-Value Taint Scrubbing ([`safety/taint.rs`](../crates/loadbench-core/src/safety/taint.rs))

Secrets resolved from `${ENV_VAR}`, extracted via `auth` / `extract` (`secret: true`), read from `feeders.*.sensitive_columns`, or propagated in cluster `SecretSet` updates are tracked by `Redactor` and `EphemeralTaintGuard`:

- **Normalized multi-variant matching:** Scrubs raw secrets alongside URL-encoded, JSON-escaped, and base64-encoded variants whenever lengths meet `MIN_TAINT_LEN`.
- **Sensitive headers & query parameters:** Automatically redacts `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, and sensitive query params (`token`, `api_key`, `secret`, `password`, `sig`, `code`) to `[REDACTED]`.
- **Universal sink coverage:** Applies before storing in `ErrorRingBuffer` (strictly capped at `64` entries), printing `--smoke` traces, rendering HTML/JSON/NDJSON/JUnit/Markdown reports, sending MCP responses (which also frame external response bodies as untrusted data), and dispatching `schedule` alerts.

---

## 4. OS Pre-Flight & `EADDRNOTAVAIL` Diagnostics ([`safety/preflight.rs`](../crates/loadbench-core/src/safety/preflight.rs))

High-churn load tests can exhaust OS file descriptors (`ulimit -n`) or ephemeral TCP source ports (`TIME_WAIT` recycling takes ~60s):

- **File descriptor check (`RLIMIT_NOFILE`):** Warns by default (or exits `3` with `--strict-preflight`) if target concurrency risks exceeding open file limits.
- **`TIME_WAIT` capacity check:** Verifies `conn_churn_rate * 60s <= ephemeral_port_span * target_ips * local_ips.len()`, emitting actionable `--local-ips` / HTTP keep-alive guidance when exceeded.
- **`EADDRNOTAVAIL` classification:** Ephemeral port exhaustion on the load generator is classified distinctly from target HTTP/network failures so target SLO error budgets aren't misattributed.
