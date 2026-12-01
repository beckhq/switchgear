# switchgear

A single-binary Rust LLM account router and HA pool (`hub` + `edge`) with dynamic quota-pacing, prompt-cache session affinity, overage protection, and safe multi-node OAuth credential failover.

## Why switchgear?

If you run coding agents across multiple subscription accounts (for example, heterogeneous 6.5× and 20× Claude plans with staggered weekly resets) and multiple machines:

- **Dynamic quota pacing instead of static weights:** Automatically drains expiring quota before its reset deadline (respecting 5-hour session windows), spills overflow into higher-capacity accounts, and parks accounts that are behind weekly pace.
- **Built-in overage guard:** Stops routing to an account at its subscription ceiling (`allow_overage = false` by default) so accounts with overage billing enabled never silently incur unexpected charges while other accounts have quota left.
- **Prompt-cache session affinity:** Pins active conversations for your prompt cache TTL (default `1h`) and only breaks affinity on rate limits, errors, or overage guards.
- **Multi-node HA without HAProxy:** One binary runs in `hub` or `edge` mode. Every machine — hubs and laptops alike — points its agents at `http://127.0.0.1:8317`. Primary/Standby hubs replicate AEAD-encrypted credentials with monotonic generation fencing so rotating OAuth refresh tokens never race.
- **Native pass-through first:** Speaks native provider APIs (`/v1/messages`, `/v1/responses`, `/v1/chat/completions`) without fragile cross-provider protocol translation.
- **Drop-in compatibility:** Optional read-only CLIProxy / T3 Code compatibility endpoint (`compat.cliproxy = true`) so existing usage dashboards work out of the box.
- **Agent-ready:** Ships with [`skills/switchgear/SKILL.md`](skills/switchgear/SKILL.md) and `--json` diagnostics (`doctor`, `status`, `route explain`, `peer status`).

## Quickstart

```bash
# Build
cargo build --release

# Start a local hub on 127.0.0.1:8317
switchgear hub

# Inspect pool health, quotas, and live routing scores
switchgear doctor --json
switchgear status --json
switchgear route explain --model claude-opus-5-5
```

## Architecture

- `crates/switchgear-core` — Core types, `ProviderAdapter` trait, `SecretString`, config
- `crates/switchgear-scheduler` — Dynamic pacing engine, overage guard, session affinity, simulator
- `crates/switchgear-store` — Atomic `0600`/`0700` storage + `ChaCha20-Poly1305` credential vault
- `crates/switchgear-providers` — Native pass-through provider adapters (Anthropic v0.1; OpenAI/Codex, Gemini, xAI/Grok v0.2)
- `crates/switchgear-cluster` — Primary/Standby lease, encrypted peer sync, `edge` forwarder
- `crates/switchgear-compat` — Opt-in read-only CLIProxy / T3 Code management shim
- `crates/switchgear-server` — `axum` HTTP/2 SSE proxy, `/api/v1/*`, embedded web console
- `crates/switchgear-cli` — Single `switchgear` binary

## License

MIT — see [LICENSE](LICENSE).
