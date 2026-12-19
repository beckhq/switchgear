---
name: switchgear
description: Set up, operate, and troubleshoot `switchgear` — a single-binary Rust LLM traffic router, quota-pacing scheduler, prompt-cache protector, and Active/Standby HA pool (`hub` + `edge`). Use when configuring official API keys or multi-provider pools (Anthropic, OpenAI/Codex, Gemini, xAI, OpenRouter, Vercel AI Gateway, TypeSafe Jev, custom OpenAI-compatible), running loopback transparent pass-through telemetry, installing zero-sudo OS services, configuring scoped keys, wake-time reserves, per-key circuit breakers, read-only `agy` CLI sensors, `switchgear mcp` / `recommend` capacity oracle, or testing Primary/Standby failover.
---

# Switchgear (LLM Traffic Router, Quota Pacer & HA Fleet Control Plane)

## When to Use

- Running local zero-credential telemetry (`switchgear hub --passthrough`) or bootstrapping a multi-provider `hub` / `standby` / `edge` fleet across macOS, Linux, or WSL2 (over Tailscale or LAN).
- Adding or tagging accounts (`anthropic`, `openai`, `gemini`, `xai`, `openrouter`, `vercel`, `typesafe`, `openai-compat`), tuning capacity weights, or switching routing policies (`drain-expiring`, `paced-balance`, `fill-first`).
- Managing scoped client keys (`--allow-tags`, `--allow-accounts`), wake-time reserve floors (`[routing.reserve]`), and per-key runaway circuit breakers (`keys pause`, `keys limits`).
- Querying live quota runway (`forecast`), prompt-cache efficiency (`telemetry`), read-only CLI sensors (`sensors`), deterministic routing scores (`route explain`), or cross-provider role recommendations (`recommend` / `switchgear mcp`).
- Installing user background services (`LaunchAgent` / `systemd --user`) or executing planned leadership transfers (`peer promote`, `peer failback`, `peer drill`).

## Strict Secret-Safety & ToS Rules

- **Never print, dump, or copy API keys, OAuth tokens, refresh tokens, client keys, management keys, or cluster PSKs** into chat, logs, or shell command arguments. Always pipe secrets via stdin (`--api-key-stdin`, `--psk-stdin`, `edge set-key --stdin`) or interactive prompts.
- **Official API keys first:** Prefer `switchgear accounts add-key` with official provider keys. Never scrape consumer OAuth tokens or call undocumented internal provider endpoints.
- **Google Antigravity (Section 6):** Never extract Antigravity OAuth tokens or proxy Antigravity traffic. Only use the read-only `[sensors.antigravity]` CLI sensor (`agy -p "/usage" --output-format json`) for quota visibility and Capacity Oracle scoring.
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

Pick the simplest tier that fits the user's machines:

| Tier | Setup | Layout | Client URL (everywhere) |
|---|---|---|---|
| **Tier 0 — Local Telemetry** | 1 machine, zero stored keys | `switchgear hub --passthrough` (loopback only) | `http://127.0.0.1:8317` |
| **Tier 1 — Solo Pool** | 1 machine, 1+ providers/accounts | `switchgear hub` locally with encrypted vault | `http://127.0.0.1:8317` |
| **Tier 2 — Hub + Leaves** | 1 always-on host + laptops | `switchgear hub` + `tailscale serve`; `switchgear edge` on leaves | `http://127.0.0.1:8317` |
| **Tier 3 — HA Fleet** | 2+ always-on hosts + laptops | Primary `hub` + Standby `hub` (AEAD encrypted sync) + `tailscale serve`; `switchgear edge` on leaves | `http://127.0.0.1:8317` |

**Key invariant:** A `hub` is a superset of an `edge`. Both hubs and leaf machines point local coding agents at `http://127.0.0.1:8317` — agents never need to know which hub is currently Primary.

## Step 2: Bootstrap a Primary Hub

1. **Initialize hub config** (creates `~/.config/switchgear/config.toml` and `~/.local/share/switchgear/` with `0700`/`0600` permissions):
   ```bash
   switchgear init --role hub
   ```
2. **Add provider accounts** (API key read securely from prompt or stdin — never passed as a CLI flag):
   ```bash
   # Official API keys (providers: anthropic, openai, gemini, xai, openrouter, vercel, typesafe, openai-compat)
   switchgear accounts add-key anthropic --label claude-work --capacity 6.5 --tag work
   switchgear accounts add-key openai    --label codex-work  --capacity 10.0 --tag work
   switchgear accounts add-key gemini    --label gemini-api  --capacity 5.0 --tag work
   switchgear accounts add-key openai-compat --label local-vllm --base-url http://127.0.0.1:8000

   # Optional: import an existing local Codex auth.json
   switchgear accounts import-codex --label codex-sub --capacity 10.0 --tag work
   ```
   - Leave `allow_overage = false` (default) so capped accounts fail over cleanly at `overage_guard_threshold` (`0.98`) instead of spilling into paid overage.
   - To enable the read-only Antigravity CLI sensor (`agy -p "/usage"`), add `[sensors.antigravity]` with `enabled = true` to `config.toml`, then verify with `switchgear sensors --refresh --json`.
3. **Install and start the background service** (zero `sudo`: macOS `LaunchAgent` or Linux `systemd --user` with linger):
   ```bash
   switchgear service install --role hub
   switchgear status --json
   ```
   - On macOS the agent starts at GUI login. An account with no GUI login (a headless server user) gets a `Background` agent that macOS does **not** start again after a reboot: `install` warns, and `doctor`'s `service` check flags it. Use `switchgear service install --role hub --boot`, which writes a LaunchDaemon that runs as the user and prints the `sudo` commands for the human to run; never run them yourself without asking.
4. **Expose privately on Tailscale** (Tier 2 & Tier 3 only):
   ```bash
   tailscale serve --bg --https=8317 http://127.0.0.1:8317
   ```
   Verify from another tailnet machine that `https://<hub>.<tailnet>.ts.net:8317/healthz` returns `200 OK`.

## Step 3: Add a Standby Hub (Tier 3 HA Only)

Only the active Primary refreshes rotating OAuth tokens and pushes AEAD-encrypted (`ChaCha20-Poly1305`), generation-fenced snapshots to Standby peers.

1. On the **Primary**, initialize cluster mode with the Standby peer registered, reload the service, and pipe the cluster PSK over SSH stdin (never printed to a terminal):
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
3. Verify mirror parity (`generation:seq` match) and failover readiness:
   ```bash
   switchgear peer status --json
   switchgear peer drill --json
   ```

## Step 4: Connect Leaf Machines (`edge`), Scoped Keys & Circuit Breakers

On each laptop or workstation that should not hold provider credentials:

```bash
switchgear init --role edge \
  --hub "https://<primary-host>.<tailnet>.ts.net:8317" \
  --hub "https://<standby-host>.<tailnet>.ts.net:8317"
```

Mint a dedicated per-machine client key on the Primary (piped securely over stdin) and install the `edge` service:

```bash
ssh <primary-host> 'switchgear keys mint <machine-name>' | switchgear edge set-key --stdin
switchgear service install --role edge
switchgear doctor --json
```

### Scoped Keys, Wake-Time Reserves & Runaway Breakers

- **Work / personal isolation (fail-closed):**
  ```bash
  switchgear accounts tag claude-work work
  ssh <primary-host> 'switchgear keys mint work-laptop --allow-tags work' | switchgear edge set-key --stdin
  switchgear route explain --model claude-opus-5-5 --client work-laptop --json
  ```
  Scope is evaluated before pin overrides and session affinity; out-of-scope accounts show `not_in_key_scope`, and exhausting all in-scope accounts returns `503` rather than crossing scope boundaries.
- **Background keys & hourly circuit breakers:**
  ```bash
  # Mint a background key subject to [routing.reserve] floors and hourly caps
  switchgear keys mint nightly-jobs --background --max-req-per-hour 120 --max-tokens-per-hour 40000000

  # Update caps on an existing key without rotating its secret
  switchgear keys limits nightly-jobs --background true --max-req-per-hour 90

  # Trip or restore a key's circuit breaker immediately (429 client_key_paused; replicates to Standby)
  switchgear keys pause nightly-jobs
  switchgear keys unpause nightly-jobs
  switchgear keys list
  ```
- **Wake-time reserve floors** (`~/.config/switchgear/config.toml`):
  ```toml
  [routing.reserve]
  enabled = true
  timezone = "America/Los_Angeles"
  active_start_hour = 8
  active_end_hour = 22
  wake_reserve_floor = 0.25
  session_reserve_floor = 0.20
  ```

## Step 5: Wire Clients & MCP Capacity Oracle

### Claude Code
Point Claude Code at the local loopback endpoint (identical on hubs and edges):
- `ANTHROPIC_BASE_URL=http://127.0.0.1:8317`
- `ANTHROPIC_AUTH_TOKEN=<machine-client-key>`
- `ANTHROPIC_API_KEY=` (empty, so Claude Code sends bearer auth)
- `CLAUDE_CODE_PROMPT_CACHE_TTL=1h` (matches switchgear's default 1h session affinity)

### OpenAI / Codex CLI
Configure a custom provider in `~/.codex/config.toml` pointing at `http://127.0.0.1:8317/v1` with `wire_api = "responses"`.

### Capacity Oracle & `switchgear mcp`
Query the strict role-matrix capacity oracle from the CLI or attach the read-only stdio MCP server (`pool_status`, `route_explain`, `recommend_model`) to an orchestrator:

```bash
switchgear recommend --role reviewer --exclude-provider anthropic --json
```

```json
{
  "mcpServers": {
    "switchgear": {
      "command": "switchgear",
      "args": ["mcp"]
    }
  }
}
```

### T3 Code Drop-In Compatibility
Enable the read-only CLIProxy usage shim in `config.toml`:

```toml
[compat]
cliproxy = true
```

## Day-2 Operations & Diagnostics

Always prefer `--json` when inspecting state programmatically:

```bash
# Pool health, fuel-gauge runway, prompt-cache savings, and external CLI sensors
switchgear status --json
switchgear forecast --json
switchgear telemetry --json
switchgear sensors --json

# Explain exact routing scores right now (optionally under a scoped client key or provider)
switchgear route explain --model claude-opus-5-5 --client work-laptop --json
switchgear route explain --provider openai --model gpt-6.2-sol --json

# Steer routing live without restarting
switchgear route policy drain-expiring   # drain-expiring | paced-balance | fill-first
switchgear route pin claude-work --for 6h
switchgear route pause claude-ci --for 12h
switchgear route clear claude-ci

# Inspect HA cluster, transfer leadership cleanly, or run a live failover drill
switchgear peer status --json
switchgear peer promote <standby-hub-id>
switchgear peer failback
switchgear peer drill --json

# Full preflight check (config, 0600/0700 permissions, daemon, hubs, overage guard)
switchgear doctor --json
```

## Safe Rollback

- Switchgear never overwrites native provider credential directories; rolling back any single agent means unsetting `ANTHROPIC_BASE_URL` (or switching back to the direct provider).
- Stop the local background service without deleting vault state: `switchgear service stop`.
