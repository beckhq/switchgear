# Quarterback rules: switchgear

How the `quarterback` and `quarterback-review` skills apply to `switchgear`. Core contract holds unless a dated decision below says otherwise.

## The project
- Kind: Single-binary Rust LLM account router, HA cluster daemon (`hub` + `edge`), and embedded web console.
- Lifecycle stage: `pre-launch` (hardening v0.1 for personal multi-machine fleet dogfooding and eventual public MIT open-source release).
- Risk surface: `system-tool` + `user-data-service` (holds OAuth refresh tokens & API keys, exposes tailnet HTTP endpoints, installs user OS services, manages paid-overage guards).
- Transition triggers:
  1. First live traffic routed on a 2-node Primary + Standby hub pair (upgrade monitoring & failback checks).
  2. Adding v0.2 providers (`openai`/Codex, `gemini`, `xai`/Grok) or `[advisor]` cross-provider recommendations.
  3. Flipping the repository from Private to Public / tagging `v0.1.0` OSS release (upgrade stage to `production`).
- Per-PR step-up rule: Any change touching cryptographic vault (`switchgear-store`), peer replication/fencing (`switchgear-cluster`), OAuth token refresh or header scrubbing (`switchgear-providers`), auth middleware (`switchgear-compat`, `switchgear-server`), or OS service installation requires full independent cross-model review.
- Default branch: `main` (always compiling and test-green).
- Branch & push policy: Push verified work to `origin` (`rogerneel/switchgear`, private until launch); never commit `.internal/` or personal fleet hostnames/emails/secrets.
- Read first: `AGENTS.md`, `CLAUDE.md`, `docs/review-checklist.md`, `skills/switchgear/SKILL.md`.

## Gate
What must pass on a final head before sign-off and merge:
- `cargo test --workspace` (local checkout / CI, ~10–20s)
- `cargo clippy --workspace --all-targets -- -D warnings` (local checkout / CI, ~10s)
- `cargo fmt --all -- --check`
- `node --check web/dist/app.js` (when `web/` changes)

What may differ between the tested candidate and the merged head: docs only.

## Shared resources
| Resource | Rule | Granted by |
|---|---|---|
| Primary checkout `/Users/roger/workspace/switchgear` | Parallel delegates edit strictly disjoint crate directories, pass `--locked --target-dir /tmp/switchgear-target-<lane>`, and do not run `git commit`; coordinator reviews, runs workspace gate, and commits atomically. | coordinator |
| Private notes `.internal/` | Separate private repo `rogerneel/switchgear-internal` (gitignored here); never copy hostnames/secrets into tracked files. | user |

## Review
- Reviewer: Independent model/provider different from the author's — specifically **Codex (`gpt-6.1-sol`, `reasoningEffort: "high"`)** reviewing **Claude (`claude-opus-5-5`)**-authored code, via `delegate_task(role: "review")`.
- Budget changes the user decided: none (standard `quarterback-review` budget: 1 full review + 1 fix verification; S1 always blocks until verified).

## Toolkit rules
- Apply: Secret hygiene (`SecretString`, `0600`/`0700`, constant-time auth), deterministic clocks in tests, real localhost integration tests for failover & streaming, cross-model independent review before `v0.1.0` tag.
- Don't apply: Database migrations (file/vault persistence only), separate CI build slot locking.

## Standing decisions (the user's, dated)
- 2026-11-30 (this thread): Keep the repo private until v0.1 launch; MIT license; commit strictly as the repo owner with zero `Co-Authored-By` or AI attribution trailers.
- 2026-11-30 (this thread): Use `switchgear` as project/binary name; Rust single binary (`hub` + `edge`); preserve read-only CLIProxy/T3 compatibility; ship `skills/switchgear/SKILL.md`.
- 2026-11-30 (this thread): Outward steps (making repo public, publishing releases/Homebrew tap, replacing a live proxy service) require explicit user approval.

## Gotchas for every lane
- **Overage billing trap:** Subscription accounts can report `Anthropic-Ratelimit-Unified-Overage-Status: allowed`. Always honor `allow_overage = false` by default (`>= 0.98` or `status != allowed` = exhausted) so paid overage is never triggered accidentally.
- **Rotating OAuth refresh tokens:** Only the active Primary (or Standalone) hub may refresh OAuth tokens; Standby peers must reconcile higher `(generation, seq)` snapshots before ever refreshing.
- **Zero-Node builds:** `web/dist/` is embedded via `rust-embed` and must compile cleanly with `cargo build` without requiring Node.js or external CDNs.
