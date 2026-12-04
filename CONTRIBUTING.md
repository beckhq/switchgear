# Contributing to Switchgear

Thank you for your interest in contributing to **Switchgear**!

## Development Requirements

- **OS:** macOS or Linux (WSL2 also supported for `edge` and local `hub` workflows)
- **Toolchain:** Stable Rust (edition 2024) with `rustfmt` and `clippy` components installed
- **Optional:** Node.js (only needed to run `node --check web/dist/app.js` when editing the embedded console; `cargo build` never requires Node.js)

## Verification Before Opening a PR

All pull requests must pass the full offline verification suite with zero warnings:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node --check web/dist/app.js   # whenever web/dist/ changes
```

Every test in `cargo test --workspace` must run completely offline against deterministic clocks and localhost mock servers — no flaky sleeps and no calls to live provider APIs.

## Engineering Principles

1. **Conventional Commits:** Prefix commits and PR titles with `feat(scope):`, `fix(scope):`, `docs:`, `test:`, `refactor:`, `perf:`, `ci:`, or `chore:`. Keep commit history clean and descriptive.
2. **Respect Crate Boundaries:** See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the crate layout:
   - Keep `switchgear-core` free of HTTP servers and disk I/O.
   - Keep `switchgear-scheduler` pure and deterministic with injected `DateTime<Utc>` clocks.
   - Never leak `switchgear-compat` (CLIProxy/T3) schemas into `switchgear-core`.
   - Keep `switchgear-providers` native pass-through — do not introduce cross-provider protocol translation or consumer token scraping.
3. **Non-Negotiable Security Invariants:** Review [`docs/review-checklist.md`](./docs/review-checklist.md) before modifying auth, vault cryptography (`switchgear-store`), cluster fencing (`switchgear-cluster`), provider headers (`switchgear-providers`), or OS service installation (`switchgear-cli`):
   - Wrap all secrets in `switchgear_core::SecretString`.
   - Write private state atomically (`0600` files in `0700` dirs).
   - Compare auth tokens in constant time (`subtle::ConstantTimeEq`).
   - Preserve `allow_overage = false` guard defaults.
4. **Zero-CDN Embedded Console:** `web/dist/` is embedded directly via `rust-embed`. Do not add external CDN scripts, stylesheets, or font URLs, and escape all dynamic values safely.
5. **Repository Hygiene:** Never commit personal hostnames, local user home paths, real emails, API keys, or OAuth tokens.
