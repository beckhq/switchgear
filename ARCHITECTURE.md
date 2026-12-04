# Switchgear Architecture

This document describes the system design, crate boundaries, scheduling math, cryptographic storage, and Active/Standby HA replication invariants of **Switchgear**.

---

## 1. Crate Boundaries & Dependency Graph

Switchgear compiles into a single static-asset Rust binary (`switchgear`) organized into eight focused workspace crates plus an embedded zero-CDN frontend:

```text
                      ┌─────────────────────────┐
                      │     switchgear-cli      │  CLI, stdio MCP server, LaunchAgent / systemd --user
                      └───────────┬─────────────┘
                                  │
                      ┌───────────▼─────────────┐
                      │    switchgear-server    │  axum HTTP/2 SSE proxy, /api/v1/*, rust-embed web/dist/
                      └──┬────┬────┬────┬────┬──┘
                         │    │    │    │    │
        ┌────────────────┘    │    │    │    └────────────────┐
        ▼                     ▼    ▼    ▼                     ▼
┌───────────────┐ ┌───────────┴┐ ┌─┴──────────┐ ┌─────────────┴──┐ ┌────────────────┐
│  -scheduler   │ │  -store    │ │ -providers │ │   -cluster     │ │    -compat     │
│ pacing, guard,│ │ 0600/0700  │ │ native pass│ │ Primary/Standby│ │ opt-in read-   │
│ affinity,     │ │ ChaCha20 + │ │ through +  │ │ lease, fencing,│ │ only CLIProxy/ │
│ oracle,       │ │ HKDF-SHA256│ │ agy sensor │ │ edge forwarder │ │ T3 usage shim  │
│ telemetry     │ │ state.enc  │ │            │ │                │ │                │
└───────┬───────┘ └─────┬──────┘ └─────┬──────┘ └───────┬────────┘ └───────┬────────┘
        └───────────────┴──────────────┼────────────────┴──────────────────┘
                                       ▼
                           ┌───────────────────────┐
                           │    switchgear-core    │  Domain types, ProviderAdapter, SecretString, Config
                           └───────────────────────┘  (zero HTTP server or storage I/O)
```

### Hard Boundary Rules
- **`switchgear-core`**: Pure domain types, `ProviderAdapter` trait, `SecretString`, telemetry/forecast contracts, and TOML config schema. Never imports HTTP servers or performs disk I/O.
- **`switchgear-scheduler`**: Pure, deterministic routing, overage guard, 1-hour session affinity, prompt-cache telemetry, empirical capacity calibration, fuel-gauge forecasting, wake-time reserve floors, per-key circuit breakers, and role-matrix capacity oracle. All time-dependent logic accepts an explicit `DateTime<Utc>` clock for deterministic multi-day simulation tests.
- **`switchgear-store`**: Atomic on-disk persistence and `ChaCha20-Poly1305` + `HKDF-SHA256` encrypted vault (`state.enc`) with monotonic `(generation, seq)` fencing.
- **`switchgear-providers`**: Native pass-through adapters (`anthropic`, `openai`, `gemini`, `xai`, `openrouter`, `vercel`, `typesafe`, `openai-compat`) and the read-only `agy -p "/usage"` CLI sensor. No cross-provider wire protocol translation.
- **`switchgear-cluster`**: Primary/Standby lease & heartbeat loop, encrypted state snapshot replication, generation reconciliation, and the stateless `edge` forwarder with pre-stream failover.
- **`switchgear-compat`**: Opt-in, read-only compatibility layer (`/v0/management/auth-files`, `/v0/management/api-call`) isolated strictly outside `switchgear-core`.
- **`switchgear-server`**: `axum` HTTP/2 SSE proxy, constant-time auth middleware, `/api/v1/*` management API, `/api/v1/stream` live SSE feed, and `rust-embed` static asset serving (`web/dist/`).
- **`switchgear-cli`**: Single `switchgear` binary combining daemon entrypoints (`hub`, `edge`), day-2 ops, stdio JSON-RPC 2.0 `mcp` server, and per-user OS service management.

---

## 2. Request Lifecycle & Pre-Stream Failover

Every client machine (hubs and laptops alike) points its coding agents at `http://127.0.0.1:8317`.

1. **Edge Forwarder (`switchgear edge`):**
   - Binds strictly to loopback (`127.0.0.1:8317`), holds only a single per-machine client key (never upstream provider credentials), strips hop-by-hop headers, and forwards requests to the active Primary hub.
   - If the Primary is unreachable or returns a gateway error before response headers commit, the edge fails over pre-stream to the Standby hub without breaking SSE streaming once connected.
2. **Hub Auth, Scope & Circuit-Breaker Gate:**
   - Validates bearer/API keys in constant time (`subtle::ConstantTimeEq`).
   - Enforces per-key **Pause** (`429 client_key_paused`) and rolling hourly request/token caps (`max_requests_per_hour`, `max_tokens_per_hour`).
   - Resolves the key's fail-closed `ClientKeyScope` (`allowed_accounts`, `allowed_tags`, `background`).
3. **Deterministic Candidate Evaluation (`switchgear-scheduler`):**
   - Evaluates scope **before** pin overrides and session affinity so a scoped key can never leak across work/personal boundaries.
   - Filters out disabled accounts, wrong providers, cooldowns, exhausted windows, **Overage Guard** trips (`allow_overage = false` at `>= overage_guard_threshold`, default `0.98`), and **Wake-Time Reserve** protections (for `background = true` keys when an account will not reset before `active_start_hour`).
   - Honors active 1-hour sticky **Session Affinity** when the pinned account remains healthy and in-scope; logs an explicit `cache_bust` event whenever an active session must move mid-TTL.
   - Ranks remaining candidates according to the active policy (`drain-expiring`, `paced-balance`, `fill-first`).
   - Returns `503` fail-closed when zero in-scope accounts are eligible.
4. **Native Pass-Through & Streaming Usage Tap:**
   - Strips client proxy auth headers (`authorization`, `x-api-key`) and injects the selected account's upstream credential.
   - Streams SSE chunks directly to the caller without whole-response buffering while tapping TTFT, token/cache usage (`input`, `output`, `cache_creation`, `cache_read`), and upstream rate-limit headers (`5h`/`7d`/`x-codex`/overage).
   - Broadcasts `RequestFlow` (with `streaming: true` + `request_id`) and an RAII `RequestEnd` event on `/api/v1/stream` so the embedded console animates live in-flight buses.
   - Passes client payload errors (`400`, `404`, `422`) directly back to the caller without pointless retries; fails over pre-stream on retryable upstream errors (`429`, `529`, `502`, `503`, `504`, `401`) up to `max_failover_attempts`.
5. **Transparent Pass-Through Mode (`switchgear hub --passthrough`):**
   - Restricted to loopback (`127.0.0.1` / `::1`). Forwards unmodified local CLI authorization headers directly upstream without storing credentials in the vault, while still tapping Cache Hit %, `$ saved`, TTFT, and live SSE flow telemetry.

---

## 3. Quota Pacing, Empirical Calibration & Capacity Oracle

- **Pacing Surplus:** For each account with a 7-day rolling window, Switchgear compares remaining quota against linear time remaining (`hours_left / 168h`). Under `drain-expiring`, accounts ahead of linear pace with nearer reset deadlines score highest so expiring quota is used productively before reset instead of wasted.
- **Overage Guard (`allow_overage = false` default):** Some subscription plans return `overage_status = allowed` even after hitting 100% subscription utilization. Switchgear treats any guarded account at or above `overage_guard_threshold` (`98%` default) as exhausted and fails over cleanly rather than incurring silent paid overage.
- **Empirical Capacity Calibration:** Records observed weighted tokens per `1%` weekly utilization delta (`Δ7d`) per account and exposes `observed_weight` (`obs X.Y×`) alongside confidence ticks so heterogeneous plan tiers self-calibrate from live traffic.
- **Pool Fuel Gauge Forecaster:** Computes capacity-weighted remaining percentage across enabled accounts, rolling hourly burn rate, projected runway vs. next refill (`Healthy` / `Tight` / `WillRunDry`), and expiry-waste alerts.
- **Strict Role-Matrix Capacity Oracle (`switchgear recommend` / `switchgear mcp`):** Evaluates only the `(provider, model)` candidates explicitly declared for a role (`author`, `reviewer` with `distinct_provider_from`, `fast`), scoring both pooled accounts and read-only external CLI sensors (such as `agy -p "/usage"`) on a unified pacing-surplus scale without ever inventing or silently downgrading to an unlisted model.

---

## 4. Cryptographic Vault & Active/Standby HA Fencing

- **Key Derivation (`switchgear-store/src/crypto.rs`):** A 32-byte OS-CSPRNG cluster PSK is expanded via `HKDF-SHA256` with domain-separated `info` labels:
  - `switchgear/v1/vault-encryption-key` → 256-bit `ChaCha20-Poly1305` key (wrapped in `Zeroizing<[u8; 32]>`).
  - `switchgear/v1/cluster-auth-token` → peer authentication bearer token (`X-Switchgear-Cluster-Auth`). Compromising the auth header cannot derive the vault key.
- **Authenticated Encryption:** Every encrypted envelope uses a fresh random 96-bit nonce and binds non-empty AAD (`ENVELOPE_VERSION` + metadata such as `generation`, `seq`, and `hub_id`) so tampered or replayed payloads are rejected.
- **Atomic On-Disk State:** All sensitive files (`state.enc`, master/PSK/edge keys, config) are written via `write temp → fsync file → rename → fsync dir` with mode `0600` inside `0700` directories, protected by an exclusive advisory directory lock (`flock`).
- **Single-Writer Monotonic Fencing:**
  - Every state mutation increments `seq`; every Primary leadership transfer increments `generation` and resets `seq = 1`.
  - Only the active Primary (or Standalone hub) may mutate credentials or refresh rotating OAuth tokens.
  - Standby hubs hold an encrypted replica, lock mutating UI/API endpoints read-only, forward traffic to Primary while healthy, and auto-promote (`generation + 1`) on heartbeat timeout.
  - When a previously isolated Primary rejoins, `reconcile` guarantees the strictly higher `(generation, seq)` snapshot wins so rotated refresh tokens are never clobbered by stale state.

---

## 5. Embedded Zero-CDN Console & Compatibility Shim

- **`web/dist/` (`rust-embed`):** Vanilla HTML/CSS/ES-modules plus self-hosted SIL OFL 1.1 `.woff2` fonts (`Figtree`, `Commit Mono`, `Big Shoulders Display 800`) served with `Cache-Control: public, max-age=31536000, immutable`. Compiles with `cargo build` alone — zero Node.js build step and zero external CDN requests.
- **`switchgear-compat`:** When `[compat] cliproxy = true` is explicitly enabled, exposes read-only `/v0/management/auth-files` and `/v0/management/api-call` backed purely by non-secret quota snapshots (never exposing tokens or file paths).

---

## 6. Deliberate Non-Goals

- **No cross-provider protocol translation:** Native endpoints stay native (`/v1/messages`, `/v1/responses`, `/v1/chat/completions`, `/v1beta/*`).
- **No consumer token scraping or undocumented internal APIs:** Switchgear uses official API keys, documented response headers, and vendor-supported CLI commands (`agy -p "/usage"`).
- **No public multi-tenant account pooling or resale:** Designed strictly for private developer and team capacity management over loopback or private networks (Tailscale Serve / LAN).
