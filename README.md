# Switchgear

**A single-binary Rust LLM traffic router, quota-pacing scheduler, prompt-cache protector, and Active/Standby HA fleet console.**

[![CI](https://github.com/beckhq/switchgear/actions/workflows/ci.yml/badge.svg)](https://github.com/beckhq/switchgear/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/beckhq/switchgear?color=d9844b)](https://github.com/beckhq/switchgear/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/rust-single%20binary-d9844b.svg)](#architecture--security-guarantees)
[![Console: Zero-CDN](https://img.shields.io/badge/console-embedded%20zero--CDN-4fd18b.svg)](#live-telemetry--embedded-console)
[![MCP: Ready](https://img.shields.io/badge/MCP-capacity%20oracle-101318.svg)](#capacity-oracle--switchgear-mcp)

> **The substation control plane for parallel AI coding agents.**
>
> Built at [BeckHQ](https://github.com/beckhq) for engineers and teams running parallel coding agents (`Claude Code`, `Codex`, `Antigravity`, `T3 Code`, `Cursor`) across workstations, laptops, and overnight swarms — without gambling your accounts on sketchy token scrapers, silently torching 95%+ prompt caches, waking up to a drained quota window, triggering surprise overage bills, or losing an overnight run to a single-node proxy crash.

```bash
# macOS & Linux (Homebrew — auto-updates via `brew upgrade`)
brew install beckhq/tap/switchgear

# Linux native packages (auto-detects pacman / apt / dnf — auto-updates with OS)
curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- switchgear

# Or zero-sudo standalone binary (Linux static musl / macOS, installs to ~/.local/bin)
curl -fsSL https://pkg.becklabs.dev/switchgear/install.sh | sh
```

```bash
# Option 1: Hand setup to your coding agent (recommended for solo or fleet)
switchgear skill install

# Option 2: Try live telemetry in 30 seconds with zero stored credentials
switchgear hub --passthrough
# Open http://127.0.0.1:8317
```

**Why "Switchgear"?** In electrical power distribution, *switchgear* is the substation apparatus — busbars, disconnect switches, meters, and circuit breakers — that routes load across multiple feeds, trips before an overload causes damage, and transfers cleanly to standby power without dropping the building. Switchgear brings the same industrial discipline to your LLM traffic across providers, accounts, and machines.

---

## Live Telemetry & Embedded Console

Every `switchgear` binary ships with a self-hosted, zero-CDN **Obsidian Studio Instrument** console embedded directly in Rust (`rust-embed`, self-hosted SIL OFL fonts, zero external network calls).

<img alt="Switchgear Obsidian Studio Instrument Console — Pool Fuel Gauge, Prompt-Cache Telemetry, and Live SSE Signal Flow (anonymized demo fleet)" src="./docs/assets/console-hero.png" width="100%" />

*Embedded web console rendered with anonymized demo fleet data: 270° capacity-weighted Pool Fuel Gauge, live Prompt-Cache Hit sparkline (`96.8%`), 24h Cache Savings (`$418.40`), TTFT distribution (`420 ms` p50), zero Cache Busts, and real-time in-flight SSE signal flow (`Client Keys → HA Hubs → Pooled Accounts`).*

---

## Get Started With Your Agent (Solo, Fleet, or Migrating from CLIProxy)

You do not have to hand-write configs or guess whether you need a single local hub or a multi-machine Tailscale cluster. Install the binary, install Switchgear's bundled skill ([`skills/switchgear/SKILL.md`](./skills/switchgear/SKILL.md)), and let your coding agent walk you through it:

```bash
brew install beckhq/tap/switchgear   # or: cargo install --git https://github.com/beckhq/switchgear switchgear-cli
switchgear skill install
```

Paste this into **Claude Code**, **Codex**, **Antigravity**, or **T3 Code**:

> ```text
> I just installed `switchgear` and its bundled skill (`skills/switchgear/SKILL.md`).
> Run `switchgear doctor --json` and check if `tailscale` is available, then ask me 3 quick questions before making changes:
> 1. Am I starting solo (30-second loopback `--passthrough` telemetry or single local hub), building a multi-machine `hub` + `edge` fleet, or migrating off an existing CLIProxy setup?
> 2. Which providers/accounts do I want to connect (Claude Code, Codex, official API keys, or read-only `agy` sensor)?
> 3. Do I want work/personal key isolation or drop-in T3 Code compatibility?
>
> Walk me through setup step by step — never print secrets, never overwrite my existing CLI logins, and pause for any interactive sign-in.
> ```

Prefer to start manually or adopt progressively? Jump to [Progressive Adoption](#progressive-adoption-start-in-30-seconds-scale-to-a-fleet) or [Quickstart & Operator Recipes](#quickstart--operator-recipes).

---

## Built for Agentic Fleets: Seven Expensive Footguns Solved

Static proxies and round-robin API wrappers break down fast once you run multiple coding agents across staggered plan limits, overnight loops, and multiple machines:

1. **Account-Ban Anxiety → Above-Board & ToS-First by Design**
   Every developer evaluating a multi-account router shares the same fear: waking up to a suspended account because a proxy scraped consumer tokens, patched an official CLI binary, or spoofed an internal endpoint. Switchgear stays strictly inside each provider's green lane — native pass-through only, zero runtime spoofing, zero undocumented quota scraping, and transparent boundaries on which consumer subscriptions are vs. aren't balanceable (see [Supported Providers](#supported-providers-gateways--read-only-sensors) and [ToS-First & Above-Board by Design](#tos-first--above-board-by-design)).
2. **Silent 10× Prompt-Cache Destruction → 1h Sticky Affinity & Live Cache Telemetry**
   Naive load balancers bounce active conversations across upstream accounts mid-session, turning cheap cache reads into 10× cache-write penalties. Switchgear pins active sessions to the same account for your prompt-cache TTL (`1h` default) and tracks live **Cache Hit %**, **Cache Savings ($)**, **API-Equivalent Spend**, **TTFT p50/p95**, and a **Cache Bust** counter on every streaming and non-streaming request.
3. **Wasted Expiring Quota & Empty Morning Tanks → Dynamic Pacing + Wake-Time Reserves**
   Instead of manually editing static weight sliders, Switchgear's deterministic scheduler (`drain-expiring`, `paced-balance`, `fill-first`) drains accounts ahead of weekly pace before their reset deadline, respects 5-hour session caps, auto-calibrates each account's real capacity from traffic (`obs 6.6×`, `obs 19.8×`), and enforces **Wake-Time Reserve Floors** so overnight background jobs burn freely into pre-wake resets while protecting your morning interactive tank.
4. **Surprise Pay-As-You-Go Bills & Runaway Loops → 98% Overage Guard + Per-Key Breakers**
   Accounts with pay-as-you-go overage enabled report `allowed` even past 100% subscription utilization. Switchgear defaults to `allow_overage = false` with a hard **Guard 98%** cutoff so traffic fails over cleanly instead of silently billing overage. Pair that with **Per-Key Runaway Circuit Breakers**: one-click Pause (`429`) plus hourly request and token caps (`max_requests_per_hour`, `max_tokens_per_hour`) replicated across HA hubs.
5. **Overnight Proxy Crashes & OAuth Refresh Races → Single-Binary Active/Standby HA**
   One binary runs as `hub` or `edge`. Every machine — hubs and laptops alike — points its agents at `http://127.0.0.1:8317`. Primary and Standby hubs replicate an AEAD-encrypted `ChaCha20-Poly1305` `state.enc` vault with monotonic `(generation, seq)` fencing so rotating tokens never race, with one-click **Make Primary** transfers and live **Failover Drills**.
6. **Work / Personal Credential Leakage → Fail-Closed Scoped Client Keys**
   Tag accounts (`work`, `personal`) and mint client keys restricted to specific tags or account IDs (`--allow-tags work`). Scope is enforced strictly on the hub *before* pin overrides and session affinity, and fails closed with `503` rather than ever leaking work traffic onto personal capacity.
7. **Blind Parallel Orchestrators → Strict Role-Matrix Capacity Oracle & `switchgear mcp`**
   Stop multi-agent swarms from spawning 6 parallel reviewers onto a nearly-empty provider while another provider sits at 90% surplus. Declare strict role sets (`author`, `reviewer` with `distinct_provider_from = "author"`, `fast`) and let orchestrators query live headroom via `switchgear recommend` or the built-in 3-tool **`switchgear mcp`** server (`pool_status`, `route_explain`, `recommend_model`).

---

## Inside the Control Plane

### Multi-Provider Pacing, HA Parity & Mechanical Circuit Breakers

Monitor pooled subscription and API-key accounts across Anthropic, OpenAI/Codex, Google Gemini, xAI, OpenRouter, Vercel AI Gateway, TypeSafe Jev, custom OpenAI-compatible gateways, and read-only external CLI sensors (`agy -p "/usage"`) alongside your Primary/Standby cluster parity, 24-hour Wake-Reserve clock dial, and per-machine circuit breakers:

<img alt="Switchgear Providers, Accounts, CLI Sensors, HA Cluster, and Client Key Circuit Breakers (anonymized demo fleet)" src="./docs/assets/console-providers-ha.png" width="100%" />

### Deterministic `route explain` & Cross-Provider Capacity Oracle

Every routing decision is 100% deterministic and inspectable — never a black box. Inspect exact pacing scores, `outside key scope` exclusions, and live cross-provider role recommendations right from the console or CLI:

<img alt="Switchgear Routing Policy, Route Explain breakdown, and Capacity Oracle role matrix (anonymized demo fleet)" src="./docs/assets/console-routing-oracle.png" width="100%" />

### Scriptable CLI (`--json` Everywhere) & Live Failover Drills

Every inspection command supports structured `--json` output so both humans and coding agents can audit routing math, query cross-provider capacity, or run a live round-trip Primary → Standby → Primary failover drill in milliseconds:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/cli-workflow-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/cli-workflow-light.svg" />
  <img alt="switchgear route explain, recommend capacity oracle, and peer drill terminal output" src="./docs/assets/cli-workflow-dark.svg" width="100%" />
</picture>

---

## Supported Providers, Gateways & Read-Only Sensors

Switchgear is **native pass-through first** — it never translates one vendor's wire protocol into another or spoofs official runtimes. Just as important: **standard Claude Code and Codex accounts can be balanced without burning API credits**, while **Antigravity and Grok consumer subscriptions are intentionally excluded due to their current Terms of Service — not a technical limitation.**

| Provider / Gateway | Subscription Balancing (No API Credits) | Official API Keys | Wire Endpoints & Notes |
| :--- | :--- | :--- | :--- |
| **Anthropic (Claude Code)** | **Yes — balanceable** *(staggered 5h/7d windows, Guard 98% overage cutoff)* | **Yes** (`x-api-key`) | `/v1/messages`, `/v1/messages/count_tokens` · live prompt-cache tap |
| **OpenAI (Codex)** | **Yes — balanceable** *(`accounts import-codex`, live `x-codex` quota headers)* | **Yes** (`Bearer`) | `/v1/responses`, `/v1/chat/completions`, `/v1/models` |
| **Google Gemini / Vertex AI** | **No** *(consumer Antigravity excluded by Section 6 ToS)* | **Yes** (`x-goog-api-key`) | `/v1beta/*` · official AI Studio & Vertex AI keys route natively |
| **Antigravity (`agy`) Sensor** | **Read-only visibility only** *(no proxying — Section 6 ToS)* | — | Polls official `agy -p "/usage" --output-format json`; feeds the Capacity Oracle |
| **xAI (Grok)** | **No** *(consumer Grok excluded by ToS)* | **Yes** (`Bearer`) | `/v1/chat/completions`, `/v1/responses` · official xAI API keys |
| **OpenRouter** | — | **Yes** | `/v1/chat/completions`, `/v1/responses` (custom `base_url` supported) |
| **Vercel AI Gateway** | — | **Yes** | `/v1/chat/completions`, `/v1/responses` + custom gateway URL |
| **TypeSafe Jev** | — | **Yes** | `/v1/typesafe/*` · native pass-through for structured `choice` / `score` / `noul` |
| **Custom OpenAI-Compatible** | — | **Yes** | `/v1/chat/completions`, `/v1/responses` (`vLLM`, `Ollama`, internal gateways via `--base-url`) |

> [!NOTE]
> **Why aren't Antigravity or Grok consumer accounts balanced today?** Strictly because of their current Terms of Service (such as Google Antigravity Additional Terms Section 6) — **not** because of any technical barrier. We actively monitor provider policy updates and will only add capabilities that keep your accounts safely in the green lane. Meanwhile, official Gemini API / Vertex AI and xAI API keys route natively, and the read-only `agy -p "/usage"` sensor still surfaces your Antigravity headroom in the console and Capacity Oracle.

---

## Progressive Adoption: Start in 30 Seconds, Scale to a Fleet

You do not need multiple accounts or a multi-machine cluster to get immediate value from Switchgear. Adopt it at whatever depth fits your workflow:

| Tier | Command | Setup Time | What You Get |
| :--- | :--- | :--- | :--- |
| **1 · Local Instrument** | `switchgear hub --passthrough` | **30 sec** | Zero stored provider credentials. Loopback pass-through telemetry giving live Prompt-Cache Hit %, `$ saved`, TTFT p50/p95, and Live Signal Flow for unmodified local CLIs. |
| **2 · Multi-Provider Pool** | `switchgear init --role hub` + `accounts add-key` / `import-codex` | **2 min** | Dynamic quota pacing, 98% overage guard, 1h cache affinity, empirical `obs X.Y×` capacity calibration, wake-time reserve floors, per-key circuit breakers, and `switchgear mcp`. |
| **3 · Active/Standby HA Fleet** | `switchgear peer init` + `switchgear edge` | **5 min** | Encrypted Primary/Standby replication over Tailscale or LAN, zero credentials on laptops, every agent pointed at `127.0.0.1:8317`, fail-closed `[work]`/`[personal]` keys, one-click transfer & failover drills. |

---

## Multi-Node HA Architecture (`hub` + `edge`)

Every machine in your fleet runs the exact same single binary. Hubs hold the encrypted `state.enc` vault; laptops and workstations run thin, credential-free `edge` forwarders on `127.0.0.1:8317` with automatic pre-stream failover to Standby.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/topology-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/topology-light.svg" />
  <img alt="Switchgear multi-node hub and edge HA fleet architecture" src="./docs/assets/topology-dark.svg" width="100%" />
</picture>

---

## Drop-In T3 Code Compatibility & Migrating from CLIProxy

Already running **CLIProxyAPI** with **T3 Code**? Switchgear speaks the exact read-only management API that T3 Code's `Claude Pool` provider and `kind: 'cliproxy'` usage-limit dashboard expect — so **T3 Code "just works" out of the box**, without running CLIProxy.

Enable two lines in `~/.config/switchgear/config.toml`:

```toml
[compat]
cliproxy = true
```

That mounts a strictly **read-only, zero-secret** compatibility layer (isolated in `switchgear-compat` so CLIProxy schemas never leak into `switchgear-core`):

| Route | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /v0/management/auth-files` | Management key | Exposes pooled accounts, weights, cooldowns, and live quota signals in CLIProxy's `AuthFile` shape (zero tokens, keys, or disk paths) |
| `GET /v0/management/auth-files/models?name=<id>` | Management key | Lists the models an individual account can serve |
| `POST /v0/management/api-call` | Management key | Synthesizes **only** the Claude usage payload from Switchgear's cached quota snapshot (never proxies arbitrary upstream calls) |
| `GET /v1/models` | Client or management key | OpenAI-style model discovery |

Point T3 Code at `http://127.0.0.1:8317` (or your hub's private Tailscale Serve URL), use a client key for inference and `switchgear keys management | pbcopy` for the usage-limit dashboard, and every T3 Code usage bar lights up immediately.

### Zero-Downtime Migration Off CLIProxy (Tell Your Agent)

If you already run CLIProxy with a coding agent, you don't need to cut over blind. Run Switchgear alongside CLIProxy first, verify routing and T3 Code meters, then retire CLIProxy cleanly — paste this into your agent after `switchgear skill install`:

> ```text
> I'm currently running CLIProxy (with T3 Code) and want to migrate cleanly to `switchgear` using `skills/switchgear/SKILL.md`.
> 1. Keep CLIProxy running until Switchgear is verified.
> 2. Initialize Switchgear (hub + optional standby/edges), enable `[compat] cliproxy = true`, and guide me through onboarding my accounts without scraping credentials or printing secrets.
> 3. Verify `switchgear doctor --json`, `switchgear route explain`, and T3 Code's `/v0/management/auth-files` read-only usage dashboard.
> 4. Once a live smoke request succeeds through Switchgear, switch my client configs to Switchgear and stop CLIProxy cleanly (leaving rollback instructions if needed).
> ```

---

## Quickstart & Operator Recipes

### 1. Install & Auto-Update (macOS & Linux)

**macOS & Linux (Homebrew):**
```bash
brew install beckhq/tap/switchgear
```

**Linux native packages (`pacman`, `apt`, `dnf` — automatic OS updates via `https://pkg.becklabs.dev`):**
```bash
# One-liner: detects Arch/Omarchy (pacman), Ubuntu/Debian (apt), or Fedora/RHEL (dnf)
curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- switchgear
```

**Zero-`sudo` standalone binary (static Linux `musl` / macOS universal, SHA-256 verified, installs to `~/.local/bin`):**
```bash
curl -fsSL https://pkg.becklabs.dev/switchgear/install.sh | sh
```

**Or configure your Linux repository manually:**

<details>
<summary>Arch / Omarchy / CachyOS (<code>pacman</code> — auto-updates via <code>pacman -Syu</code>)</summary>

```bash
curl -fsSL https://pkg.becklabs.dev/gpg.asc | sudo pacman-key --add -
sudo pacman-key --lsign-key FF881196B02FA696041C5887774A4CBDE856C3DD
printf '\n[becklabs]\nServer = https://pkg.becklabs.dev/pacman/$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Sy switchgear
```

</details>

<details>
<summary>Ubuntu / Debian / WSL2 (<code>apt</code> — auto-updates via <code>apt upgrade</code>)</summary>

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkg.becklabs.dev/gpg.asc | sudo tee /etc/apt/keyrings/becklabs.asc >/dev/null
cat <<'EOF' | sudo tee /etc/apt/sources.list.d/becklabs.sources
Types: deb
URIs: https://pkg.becklabs.dev/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/becklabs.asc
EOF
sudo apt-get update && sudo apt-get install -y switchgear
```

</details>

<details>
<summary>Fedora / RHEL / Rocky (<code>dnf</code> — auto-updates via <code>dnf upgrade</code>)</summary>

```bash
cat <<'EOF' | sudo tee /etc/yum.repos.d/becklabs.repo
[becklabs]
name=Beck Labs Repository
baseurl=https://pkg.becklabs.dev/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://pkg.becklabs.dev/gpg.asc
EOF
sudo dnf install -y switchgear
```

</details>

**Start locally:**

```bash
# Option A: Instant zero-key telemetry on loopback
switchgear hub --passthrough

# Option B: Full local hub with encrypted vault
switchgear init --role hub
switchgear accounts add-key anthropic --label claude-work --capacity 6.5 --tag work
switchgear accounts add-key openai    --label codex-work  --capacity 10.0 --tag work
switchgear service install --role hub   # LaunchAgent (macOS) or systemd --user (Linux); zero sudo
# Headless Mac account (no GUI login)? Add --boot: it writes a LaunchDaemon that runs as you
# and prints the two sudo commands that start it at every boot

# Inspect health, fuel gauge, cache savings, and exact routing math
switchgear doctor --json
switchgear status
switchgear forecast
switchgear telemetry
switchgear route explain --model claude-opus-5-5
```

### 2. Scoped Client Keys, Wake-Time Reserves & Circuit Breakers

Isolate work machines from personal accounts, protect your morning interactive tank from overnight swarms, and cap runaway agent loops:

```bash
# Tag accounts and mint fail-closed scoped keys (values printed once for piping)
switchgear accounts tag claude-work work
switchgear keys mint work-laptop --allow-tags work

# Mint a background overnight key with hourly circuit-breaker caps
switchgear keys mint nightly-jobs --background --max-req-per-hour 120 --max-tokens-per-hour 40000000

# Trip or restore a key's circuit breaker instantly (replicates to Standby)
switchgear keys pause nightly-jobs
switchgear keys unpause nightly-jobs

# Verify exact scope & breaker enforcement before sending traffic
switchgear route explain --model claude-opus-5-5 --client work-laptop
```

Enable Wake-Time Reserve floors in `~/.config/switchgear/config.toml`:

```toml
[routing.reserve]
enabled = true
timezone = "America/Los_Angeles"
active_start_hour = 8       # protect morning interactive tank by 08:00
active_end_hour = 22
wake_reserve_floor = 0.25   # preserve 25% weekly headroom for wake time unless account resets earlier
session_reserve_floor = 0.20
```

### 3. Capacity Oracle & `switchgear mcp`

Declare strict per-role model candidates in `~/.config/switchgear/config.toml` (Switchgear never invents or silently downgrades to an unlisted model):

```toml
[[oracle.roles]]
name = "author"
candidates = [
  { provider = "anthropic",   model = "claude-opus-5-5" },
  { provider = "openai",      model = "gpt-6.3-astra" },
  { provider = "antigravity", model = "gemini-4-neon" },
]

[[oracle.roles]]
name = "reviewer"
distinct_provider_from = "author"
candidates = [
  { provider = "openai",      model = "gpt-6.3-astra" },
  { provider = "anthropic",   model = "claude-opus-5-5" },
  { provider = "antigravity", model = "gemini-4-neon" },
]
```

Query from the CLI or wire the read-only stdio MCP server into Claude Code, Codex, or T3 Code:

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

`switchgear mcp` exposes three read-only JSON-RPC 2.0 tools: `pool_status`, `route_explain`, and `recommend_model`.

### 4. Multi-Node HA (`hub` + `edge`)

```bash
# On the Primary hub: initialize cluster + pipe PSK to Standby over SSH stdin (never printed)
switchgear peer init \
  --primary-url "https://hub-east.example.ts.net:8317" \
  --peer "hub-west=https://hub-west.example.ts.net:8317"
switchgear peer export-psk | ssh hub-west \
  'switchgear init --role standby --node-id hub-west \
    --primary-id hub-east \
    --primary-url "https://hub-east.example.ts.net:8317" \
    --advertise-url "https://hub-west.example.ts.net:8317" \
    --psk-stdin'

# On each laptop / workstation edge (zero credentials on disk)
switchgear init --role edge \
  --hub "https://hub-east.example.ts.net:8317" \
  --hub "https://hub-west.example.ts.net:8317"
ssh hub-east 'switchgear keys mint work-laptop --allow-tags work' | switchgear edge set-key --stdin
switchgear service install --role edge

# Day-2 HA operations
switchgear peer status
switchgear peer promote hub-west    # Planned zero-downtime leadership transfer
switchgear peer drill               # Live step-down + failback verification
```

---

## How `switchgear` Compares to CLIProxyAPI

Tools like CLIProxyAPI proved how useful a local multi-account proxy can be, but they were built as protocol-translating token multiplexers — not as quota-aware, cache-safe, above-board fleet routers.

| Capability | CLIProxyAPI | `switchgear` |
| :--- | :--- | :--- |
| **Quota scheduling** | Static weights / manual priority edits | **Dynamic quota pacing** — adapts automatically to 5h/7d windows, reset deadlines & wake-time reserves |
| **Overage & runaway safety** | None (can silently spill into paid overage) | **Built-in 98% Overage Guard** (`allow_overage = false` default) + **per-key hourly breakers & instant Pause** |
| **Prompt-cache safety** | Failover/balancing can silently bust prompt caches | **1h session affinity** + live **Cache Hit %**, **$ saved**, **TTFT p50/p95**, and **Cache Bust** counter |
| **Runway & capacity** | Raw percentages | **Fuel Gauge forecaster** (runway ETA, refill countdown, expiry alerts) + empirical `obs X.Y×` calibration |
| **Multi-machine HA** | Single node + external load balancer | **Single-binary `hub` + `edge` HA** — encrypted Primary/Standby sync, one-click transfer & failover drills |
| **Work / personal isolation** | Shared global pool | **Fail-closed scoped client keys** (`--allow-tags`, `--allow-accounts`, `503` on exhaustion) |
| **Orchestrator awareness** | None | **Role-matrix Capacity Oracle** (`switchgear recommend`) + 3-tool **`switchgear mcp`** server |
| **T3 Code dashboard** | Native CLIProxy management API | **Drop-in read-only `[compat] cliproxy = true`** shim (zero secrets exposed) |
| **Observability** | Basic counters | **Embedded zero-CDN console** with live in-flight SSE SVG flow (`Clients → Hubs → Accounts`) + CLI `--json` |
| **Protocol & ToS posture** | Cross-provider protocol translation + consumer token scraping | **Native pass-through + ToS-first design** (see below) |

---

## ToS-First & Above-Board by Design

We built `switchgear` for **above-board enablement** — helping developers and teams who pay for their capacity maximize throughput, protect prompt caches, prevent accidental overages, and keep their workflows reliable across machines **without risking account bans**.

That led to deliberate engineering boundaries we will not cross:

1. **Clear provider boundaries — ToS, not technical limits.**
   - **Anthropic (Claude Code) & OpenAI (Codex):** Official API keys and standard Claude Code / Codex accounts are balanceable across staggered quota windows with Guard 98% overage protection.
   - **Google (Gemini / Antigravity) & xAI (Grok):** Official **Gemini API / Vertex AI** and **xAI API** keys route natively. Consumer **Antigravity** and **Grok** accounts are **not** balanced or proxied due to their current Terms of Service — not a technical limitation — and we actively monitor for policy changes.
2. **Native pass-through, never runtime spoofing.**
   `switchgear` forwards native provider payloads (`/v1/messages`, `/v1/responses`, `/v1/chat/completions`, `/v1beta/*`) without impersonating vendor desktop apps, patching official CLI binaries, or pretending one provider's endpoint is another.
3. **Strict respect for provider harness policies (including Google Antigravity Section 6).**
   - We do **not** extract, harvest, or proxy Antigravity / consumer-runtime OAuth tokens outside their official runtime.
   - We do **not** call undocumented internal provider endpoints to scrape subscription quota. Where read-only quota telemetry is desired for official harnesses, `switchgear` uses only documented, vendor-supported interfaces (such as official API response headers or supported CLI outputs like `agy -p "/usage"`).
   - We do **not** build multi-user credential sharing, public account pools, or subscription resale features.
4. **Zero-credential single-machine telemetry is first-class.**
   Running `switchgear hub --passthrough` on `127.0.0.1` forwards unmodified local CLI headers untouched with zero stored tokens while delivering full Cache Hit %, `$ saved`, TTFT, and Live Signal Flow telemetry.
5. **Strict isolation between work and personal.**
   Scoped client keys ensure a work machine can only touch work-authorized credentials and fails closed (`503`) rather than ever leaking traffic across billing or compliance boundaries.

<details>
<summary>View primary provider policy receipts &amp; public leadership references</summary>

| Provider | What the Policy Allows vs. Prohibits | Primary Sources & Statements |
| :--- | :--- | :--- |
| **Anthropic** | Official API keys (`x-api-key`) and unmodified official CLI usage are supported. Extracting consumer/subscription OAuth tokens for third-party proxies, modifying the Claude Code binary, or pooling/reselling credentials across users is prohibited. | [Claude Code Legal & Compliance](https://code.claude.com/docs/en/legal-and-compliance) · [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) · [Consumer Terms](https://www.anthropic.com/legal/consumer-terms) |
| **Google (Antigravity & Gemini)** | Official **Gemini API / Vertex AI** keys are permitted for routing. Under **Antigravity Additional Terms (Section 6)**, extracting Antigravity OAuth tokens, acting as a raw model proxy, hitting undocumented internal usage endpoints, or pooling accounts is explicitly prohibited. Wrapping the unmodified harness via ACP, headless CLI (`agy -p`, including `agy -p "/usage"`), or MCP is explicitly permitted — and violations affect only Antigravity access, not your broader Google account. | [Antigravity Terms (Section 6)](https://antigravity.google/terms/) · [Antigravity FAQ](https://antigravity.google/docs/faq) · [Headless CLI Docs](https://antigravity.google/docs/cli/headless) · [Gemini API Terms](https://ai.google.dev/gemini-api/terms) · Varun Mohan ([Dec 1, 2026](https://x.com/_mohansolo/status/2127598572006744189)) · Sundar Pichai ([Dec 1, 2026](https://x.com/sundarpichai/status/2127606738878874103)) · Logan Kilpatrick ([Dec 1, 2026](https://x.com/OfficialLoganK/status/2127605036725448744)) · Rody Davis ([harness & proxy line](https://x.com/rodydavis/status/2127794616963580208), [`agy -p "/usage"`](https://x.com/rodydavis/status/2127795079528214756)) |
| **OpenAI** | Official API keys are governed by the Services Agreement and built for private routing, telemetry, and failover. Consumer subscription accounts remain subject to individual Terms of Use and must not be pooled or resold. | [OpenAI Services Agreement (API & Business)](https://openai.com/policies/services-agreement/) · [OpenAI Terms of Use](https://openai.com/policies/terms-of-use/) |

</details>

---

## Command Reference

| Command | Purpose |
| :--- | :--- |
| `switchgear init --role <hub\|standby\|edge>` | Initialize config and private `0700` state directory |
| `switchgear hub [--passthrough]` | Run a hub (or zero-key loopback pass-through telemetry proxy) |
| `switchgear edge [set-key --stdin]` | Run thin local `127.0.0.1:8317` forwarder with pre-stream hub failover |
| `switchgear accounts add-key \| import-codex \| tag` | Manage API-key accounts, Codex credentials, custom `base_url`s, and scope tags |
| `switchgear status [--json]` | Live pool health, quotas, capacity weights, and cluster role |
| `switchgear forecast [--json]` | Pool fuel gauge, burn rate, runway ETA, refill countdown, and expiry-waste alerts |
| `switchgear telemetry [--json]` | Rolling token ledger, Prompt-Cache Hit %, `$ saved`, TTFT p50/p95, and empirical `obs X.Y×` |
| `switchgear sensors [--json]` | Read-only external CLI quota sensors (e.g., Antigravity `agy -p "/usage"`) |
| `switchgear route explain \| policy \| pin \| pause \| clear` | Inspect deterministic candidate scoring or steer routing live |
| `switchgear recommend --role <role> [--json]` | Query the strict role-matrix capacity oracle across providers & sensors |
| `switchgear mcp` | Run the read-only 3-tool MCP JSON-RPC 2.0 server over stdio |
| `switchgear keys mint \| list \| pause \| unpause \| limits \| revoke` | Manage scoped client keys, background flags, and hourly circuit breakers |
| `switchgear peer init \| export-psk \| status \| promote \| failback \| drill` | Operate Primary/Standby HA replication, planned transfers, and failover drills |
| `switchgear service install \| stop \| status` | Install per-user background daemon (`LaunchAgent` / `systemd --user`); never runs `sudo`. On macOS the agent starts at GUI login; `install --boot` writes a LaunchDaemon for headless accounts and prints the `sudo` commands that install it |
| `switchgear doctor [--json]` | Full preflight audit: config, `0600`/`0700` permissions, daemon, Tailscale, accounts, overage guard |
| `switchgear skill install` | Install the bundled [`skills/switchgear/SKILL.md`](./skills/switchgear/SKILL.md) for coding agents |

---

## Architecture & Security Guarantees

Switchgear is organized into clean Rust workspace crates with strict boundaries (see [`ARCHITECTURE.md`](./ARCHITECTURE.md) and [`SECURITY.md`](./SECURITY.md)):

- `crates/switchgear-core` — Domain types, telemetry/forecast contracts, `ProviderAdapter` trait, `SecretString`, config schema (zero HTTP/storage I/O)
- `crates/switchgear-scheduler` — Pure, deterministic quota-pacing engine, overage guard, 1h session affinity, prompt-cache telemetry, empirical calibrator, fuel-gauge forecaster, wake-time reserve floors, per-key breakers, and role-matrix oracle
- `crates/switchgear-store` — Atomic `write → fsync → rename` persistence (`0600` files in `0700` dirs) + `ChaCha20-Poly1305` + HKDF-SHA256 encrypted credential vault (`state.enc`) with monotonic `(generation, seq)` fencing
- `crates/switchgear-providers` — Native pass-through provider adapters (Anthropic, OpenAI/Codex, Gemini, xAI, OpenRouter, Vercel AI Gateway, TypeSafe Jev, OpenAI-compatible) + read-only `agy` CLI sensor
- `crates/switchgear-cluster` — Primary/Standby lease & heartbeat, encrypted state sync, fenced generation reconciliation, and `edge` pre-stream forwarder
- `crates/switchgear-compat` — Opt-in read-only CLIProxy / T3 Code compatibility shim (`/v0/management/auth-files`)
- `crates/switchgear-server` — `axum` HTTP/2 SSE proxy, constant-time (`subtle::ConstantTimeEq`) auth middleware, `/api/v1/*` + `/api/v1/stream` SSE, embedded zero-CDN console (`web/dist/`)
- `crates/switchgear-cli` — Single `switchgear` binary, stdio MCP server, and zero-`sudo` OS service management

**Security invariants enforced across every crate:**
1. Every OAuth token, API key, client access key, and cluster PSK is wrapped in `SecretString` (redacted in `Debug`, `Display`, tracing, status JSON, and error messages) and zeroized on drop.
2. All sensitive on-disk state is written atomically (`0600` inside `0700`) and verified with AEAD AAD binding on cluster replication.
3. Bearer, client, and management key authentication uses constant-time comparison (`subtle::ConstantTimeEq`).
4. The entire test suite (`cargo test --workspace`) runs 100% offline with deterministic injected clocks — zero flaky sleeps and zero live provider network calls.

---

## Contributing & License

- Contributions welcome! See [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`ARCHITECTURE.md`](./ARCHITECTURE.md), and [`SECURITY.md`](./SECURITY.md).
- Licensed under the [MIT License](./LICENSE).
