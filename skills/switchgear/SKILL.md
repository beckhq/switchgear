---
name: switchgear
description: Set up, operate, and troubleshoot `switchgear` — a single-binary Rust LLM account router and HA pool (`hub` + `edge`) with dynamic quota pacing, overage protection, prompt-cache session affinity, and multi-node failover over Tailscale or LAN. Use when pooling multiple Claude/Codex/Gemini/Grok accounts on one machine or across a multi-machine fleet, installing OS services, configuring Tailscale Serve, diagnosing routing/quota decisions, or testing failover.
---

# Switchgear (LLM Account Pool & HA Router)

## When to Use

- Setting up `switchgear` on a single machine or across a multi-machine fleet (macOS, Linux, WSL2, typically linked via Tailscale or LAN).
- Adding or inspecting pooled accounts (`claude`, `codex`, `gemini`, `grok`), tuning capacity multipliers, or switching routing policies (`drain-expiring`, `paced-balance`, `fill-first`).
- Diagnosing why requests routed to a specific account, whether an account hit its 5h/7d limit or overage guard, or verifying Primary/Standby failover health.
- Installing background services (`LaunchAgent` / user `systemd`) or exposing a hub privately on a Tailscale tailnet.

## Strict Secret-Safety Rules

- **Never print, dump, or copy OAuth tokens, refresh tokens, API keys, client access keys, or the cluster PSK** into chat, logs, or shell command arguments.
- **Interactive OAuth logins:** Always pause and let the human complete the browser OAuth flow (`switchgear login claude --no-browser`). Never scrape credentials from other apps or browser profiles.
- **Cluster pairing:** Transfer the cluster pairing token via stdin or a mode-`0600` file (or SSH stdin), never in shell history or chat text.
- **Private exposure only:** When using Tailscale, always use `tailscale serve` (tailnet-private HTTPS). **Never** enable `tailscale funnel` (public internet exposure).

## Step 1: Preflight & Topology Discovery

Always run JSON diagnostics first to inspect what is already installed and reachable:

```bash
command -v switchgear && switchgear doctor --json
```

If `tailscale` is installed, check peers before designing a multi-machine layout:

```bash
tailscale status --json | jq '{self: .Self.DNSName, peers: [.Peer[] | {name: .HostName, dns: .DNSName, online: .Online, os: .OS}]}'
```

Pick the simplest topology that fits the user's machines:

| Tier | Machines | Layout | Client URL (everywhere) |
|---|---|---|---|
| **Tier 1 — Solo** | 1 machine, 2+ accounts | `switchgear hub` locally | `http://127.0.0.1:8317` |
| **Tier 2 — Hub + Leaves** | 1 always-on host + laptops | `switchgear hub` + `tailscale serve` on host; `switchgear edge` on laptops | `http://127.0.0.1:8317` |
| **Tier 3 — HA Fleet** | 2+ always-on hosts + laptops | Primary `hub` + Standby `hub` (encrypted token sync) + `tailscale serve`; `switchgear edge` on leaves | `http://127.0.0.1:8317` |

**Key invariant:** A `hub` is a superset of an `edge`. Both hubs and laptops configure their local agents against `http://127.0.0.1:8317` — agents never need to know which hub is currently Primary.

## Step 2: Bootstrap a Primary Hub

1. **Initialize hub config** (creates `~/.config/switchgear/config.toml` and `~/.local/share/switchgear/` with `0700`/`0600` permissions):
   ```bash
   switchgear init --role hub
   ```
2. **Sign in accounts interactively** (let the user complete the browser URL/code step):
   ```bash
   switchgear login claude --no-browser --label acct-a --capacity 6.5
   switchgear login claude --no-browser --label acct-b --capacity 20.0
   ```
   - Set `--capacity` to reflect relative plan size (e.g., `6.5` vs `20.0`). Accounts without a 5-hour session cap are auto-detected from upstream rate-limit headers.
   - Leave `allow_overage = false` (default) so accounts with paid overage enabled fail over cleanly at 98% instead of incurring extra charges.
3. **Install and start the background service** (zero `sudo` on macOS LaunchAgent and Linux user systemd with linger):
   ```bash
   switchgear service install --role hub
   switchgear status --json
   ```
4. **Expose privately on Tailscale** (Tier 2 & Tier 3 only):
   ```bash
   tailscale serve --bg --https=8317 http://127.0.0.1:8317
   ```
   Verify from another tailnet machine that `https://<hub>.<tailnet>.ts.net:8317/healthz` returns `200 OK`.

## Step 3: Add a Standby Hub (Tier 3 HA Only)

Only the active Primary refreshes rotating OAuth tokens and pushes AEAD-encrypted, generation-fenced snapshots to Standby peers.

1. On the **Primary**, initialize cluster mode with the Standby peer registered, reload the hub service, and pipe the cluster PSK to the Standby over SSH stdin — never print the PSK to the terminal:
   ```bash
   switchgear peer init \
     --primary-url "https://<primary-host>.<tailnet>.ts.net:8317" \
     --peer "<standby-host>=https://<standby-host>.<tailnet>.ts.net:8317"
   switchgear service install --role hub
   switchgear peer export-psk | ssh <standby-host> \
     'switchgear init --role standby --node-id <standby-host> \
       --primary-id <primary-host> \
       --primary-url "https://<primary-host>.<tailnet>.ts.net:8317" \
       --advertise-url "https://<standby-host>.<tailnet>.ts.net:8317" \
       --psk-stdin'
   ```
2. On the **Standby**, install the hub service and expose via Tailscale Serve:
   ```bash
   switchgear service install --role hub
   tailscale serve --bg --https=8317 http://127.0.0.1:8317
   ```
3. Verify bidirectional encrypted sync and matching generation counters:
   ```bash
   switchgear peer status --json
   ```
   Confirm `role: "primary"` on the primary, `role: "standby"` on the standby, `sync_lag_ms` is small, and `generation` matches.

## Step 4: Connect Leaf Machines (`edge`)

On each laptop or workstation that does not hold credentials:

```bash
switchgear init --role edge \
  --hub "https://<primary-host>.<tailnet>.ts.net:8317" \
  --hub "https://<standby-host>.<tailnet>.ts.net:8317"
```

Mint a dedicated per-machine client key on the Primary (piped securely, never printed) and install the local `edge` service:

```bash
ssh <primary-host> 'switchgear keys mint <machine-name>' | switchgear edge set-key --stdin
switchgear service install --role edge
switchgear doctor --json
```

### Scoped keys (work vs. personal isolation)

To keep a machine on a subset of accounts (e.g. a work laptop that must never use personal accounts), tag the accounts and mint the machine's key with a scope:

```bash
switchgear accounts tag work-a work        # replaces the account's tags; --clear removes them
switchgear accounts tag work-b work
ssh <primary-host> 'switchgear keys mint work-laptop --allow-tags work' | switchgear edge set-key --stdin
switchgear route explain --model claude-opus-5-5 --client work-laptop --json
```

`--allow-accounts a,b` limits a key to specific account ids instead (both flags together allow either match). The hub enforces it: out-of-scope accounts are excluded as `not_in_key_scope` before Pin overrides and session affinity, and when every in-scope account is exhausted the request fails with `503` rather than falling back. `switchgear keys list` shows each key's scope (`[all]` when unrestricted). Re-minting a key changes its scope and rotates its value.

## Step 5: Wire Clients

### Claude Code
Point Claude Code at the local loopback endpoint (same on hubs and leaves):
- `ANTHROPIC_BASE_URL=http://127.0.0.1:8317`
- `ANTHROPIC_AUTH_TOKEN=<machine-client-key>`
- `ANTHROPIC_API_KEY=` (empty, so Claude Code uses bearer auth)
- `CLAUDE_CODE_PROMPT_CACHE_TTL=1h` (matches switchgear's default 1h session affinity)

### T3 Code Drop-In Compatibility
Enable the read-only CLIProxy usage shim in `config.toml`:

```toml
[compat]
cliproxy = true
```

T3 Code's `Claude Pool` provider and `cliproxy` usage-limit dashboard work unmodified against `http://127.0.0.1:8317` (or the hub's Tailscale URL) using the management key for read-only `/v0/management/auth-files`.

## Day-2 Operations & Diagnostics

Always prefer `--json` when inspecting state programmatically:

```bash
# Pool health, quota windows, active Primary/Standby role
switchgear status --json

# Explain exact routing scores for a model right now (optionally as a scoped client key)
switchgear route explain --model claude-opus-5-5 --json
switchgear route explain --model claude-opus-5-5 --client work-laptop --json

# Switch routing policy live without restarting (drain-expiring | paced-balance | fill-first)
switchgear route policy drain-expiring

# Temporarily pin or pause an account (auto-expires)
switchgear route pin acct-a --for 6h
switchgear route pause acct-b --for 12h

# Inspect cluster peers & trigger clean planned failback to preferred primary
switchgear peer status --json
switchgear peer failback

# Full preflight check (ports, services, Tailscale, auth freshness, overage guard)
switchgear doctor --json
```

## Safe Rollback

- Because `switchgear` does not overwrite your default provider login directory, rolling back any single agent/thread simply means unsetting `ANTHROPIC_BASE_URL` (or switching back to direct **Claude** in T3 Code).
- To stop the local daemon without deleting credentials: `switchgear service stop`.
