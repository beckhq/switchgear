# AGENTS.md — Switchgear Engineering Rules

`switchgear` is a single-binary Rust LLM account router and HA pool (`hub` + `edge`) built to be open-sourced under the MIT license.

## Non-Negotiable Rules

1. **Git Identity & Clean OSS History**
   - Commit strictly as the repo owner's configured git author (`Roger Neel <940367+rogerneel@users.noreply.github.com>`).
   - **Never** add `Co-Authored-By`, `Generated-by`, or any AI attribution trailer to commit messages, comments, or docs.
   - **Never** commit personal hostnames, Tailscale tailnet domains, real account emails, tokens, keys, or internal planning/scratch notes. Keep private operational notes outside this repository.
   - Keep `main` always green (`cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` must pass).

2. **Secret Hygiene**
   - Wrap all OAuth tokens, refresh tokens, API keys, client access keys, and cluster PSKs in `switchgear_core::SecretString`.
   - Never log, `Debug`-print, or return secrets in CLI output, status JSON, error messages, or HTTP responses.
   - All private on-disk files MUST be written atomically (`write` → `fsync` → `rename`) with mode `0600` inside `0700` directories.
   - Use constant-time comparison (`subtle::ConstantTimeEq`) for bearer/client/management keys.

3. **Architecture Boundaries**
   - `crates/switchgear-core`: Domain types, `ProviderAdapter` trait, `SecretString`, config schema. No HTTP server or storage I/O.
   - `crates/switchgear-scheduler`: Pure, deterministic quota-pacing scheduler, overage guard, session affinity, `explain()`, and multi-day simulator tests.
   - `crates/switchgear-store`: Atomic `0600`/`0700` local persistence and `ChaCha20-Poly1305` + HKDF-SHA256 encrypted credential vault with monotonic `(generation, seq)` versioning.
   - `crates/switchgear-providers`: Native pass-through provider adapters (`anthropic` in v0.1; `openai`, `gemini`, `xai` traits/stubs for v0.2). No cross-protocol translation layer.
   - `crates/switchgear-cluster`: Primary/Standby lease & heartbeat, encrypted state sync, fenced generation reconciliation, and `edge` forwarder with pre-stream failover.
   - `crates/switchgear-compat`: Opt-in read-only CLIProxy / T3 Code compatibility adapter (`/v0/management/auth-files`). Never leak CLIProxy schemas into `switchgear-core`.
   - `crates/switchgear-server`: `axum` HTTP/2 SSE server, auth middleware, `/api/v1/*`, embedded web console (`rust-embed`).
   - `crates/switchgear-cli`: Single `switchgear` binary (`hub`, `edge`, `login`, `status`, `doctor`, `route`, `peer`, `service`, `skill`).
   - `web/`: Lightweight embedded management console built to `web/dist/`.

4. **Testing & Verification**
   - Every crate must have thorough unit and integration tests runnable offline (`cargo test --workspace`) without contacting live provider APIs.
   - Use deterministic clocks (`DateTime<Utc>` injected or clock trait) in scheduler and cluster tests — no flaky sleeps.
