# switchgear

**A single-binary Rust LLM traffic router, quota-pacing scheduler, and HA fleet console (`hub` + `edge`).**

Built for engineers and teams who pay for their AI capacity and want to get real work done — without waking up to a drained quota window, a surprise overage bill, a silently busted prompt cache, or a single-point-of-failure proxy.

---

## Why `switchgear`?

If you run coding agents across multiple machines and multiple accounts or API keys (for example, heterogeneous plan tiers with staggered reset windows, or separate work and personal pools), static proxies leave massive value on the table — and create expensive footguns:

- **Dynamic quota pacing instead of static weights:** Automatically drains expiring quota before its reset deadline (respecting both 5-hour session windows and 7-day rolling limits), spills overflow into deeper capacity, and parks accounts that are behind weekly pace — no more manually editing weight sliders every afternoon.
- **Built-in overage guard:** Stops routing to an account at its subscription ceiling (`allow_overage = false` by default, configurable threshold) so accounts with pay-as-you-go overage enabled never silently rack up unexpected charges while other capacity is still available.
- **Prompt-cache session affinity & bust telemetry:** Pins active conversations to the same upstream account for your prompt-cache TTL (default `1h`) so you keep 95–99% cache hit rates instead of silently paying 10× cache-write penalties on every failover. Tracks live **Cache Hit %**, **Cache Savings ($)**, **API-Equivalent Spend**, **TTFT EWMA**, and **Cache Busts**.
- **Pool Fuel Gauge & empirical capacity calibration:** Forecasts pool runway (`Healthy` / `Tight` / `Will Run Dry`), next quota refill countdown, and expiry-waste warnings — and automatically observes each account's real throughput (`obs X.Y×`) from actual traffic rather than trusting guesswork.
- **Multi-node HA without HAProxy:** One binary runs in `hub` or `edge` mode. Every machine — hubs and laptops alike — points its agents at `http://127.0.0.1:8317`. Primary and Standby hubs replicate AEAD-encrypted state with monotonic generation fencing, one-click **Make Primary** promotion, and live **Failover Drills**.
- **Fail-closed scoped client keys (work/personal isolation):** Tag accounts (`work`, `personal`) and mint client keys restricted to specific tags or account IDs. Enforced strictly on the hub and fail-closed (`503`, never silent cross-over).
- **Zero-CDN embedded web console & live topology:** Single embedded dark UI served directly from the Rust binary with a real-time animated SVG flow map (`Machines → Hubs → Accounts`) over authenticated SSE.
- **Agent-ready:** Ships with [`skills/switchgear/SKILL.md`](skills/switchgear/SKILL.md) and machine-readable `--json` diagnostics (`doctor`, `status`, `forecast`, `telemetry`, `route explain`, `peer status`).

---

## How `switchgear` Compares to CLIProxyAPI

Tools like CLIProxyAPI proved how useful a local multi-account proxy can be, but they were built as protocol-translating token multiplexers — not as quota-aware, cache-safe, above-board fleet routers.

| Capability | CLIProxyAPI | `switchgear` |
|---|---|---|
| **Quota scheduling** | Static weights / manual priority edits | **Dynamic quota pacing** — adapts automatically to 5h/7d windows & reset deadlines |
| **Overage protection** | None (can silently spill into paid overage) | **Built-in Overage Guard** (`allow_overage = false` default, hard stop at ceiling) |
| **Prompt-cache safety** | Failover/balancing can silently bust prompt caches | **1h session affinity** + live **Cache Hit %**, **$ saved**, and **Cache Bust** counter |
| **Runway & capacity** | Raw percentages | **Fuel Gauge forecaster** (runway ETA, refill countdown, expiry alerts) + empirical `obs X.Y×` calibration |
| **Multi-machine HA** | Single node + external load balancer | **Single-binary `hub` + `edge` HA** — encrypted Primary/Standby sync, one-click transfer & failover drills |
| **Work / personal isolation** | Shared global pool | **Fail-closed scoped client keys** (`--allow-tags`, `--allow-accounts`) |
| **Observability** | Basic counters | **Embedded zero-CDN console** with live animated SVG flow (`Machines → Hubs → Accounts`) + CLI `--json` |
| **Protocol & ToS posture** | Cross-provider protocol translation + consumer token scraping | **Native pass-through + ToS-first design** (see below) |

`switchgear` also includes an opt-in, **read-only** CLIProxy / T3 Code compatibility shim (`compat.cliproxy = true`) so existing usage dashboards work out of the box during migration.

---

## ToS-First & Above-Board by Design

We built `switchgear` for **above-board enablement** — helping developers and teams who pay for their capacity maximize throughput, protect prompt caches, prevent accidental overages, and keep their workflows reliable across machines.

That led to deliberate engineering boundaries we will not cross:

1. **Official API keys & authorized credentials first.**
   `switchgear` is designed around official provider API keys (Anthropic `x-api-key`, Google AI Studio / Vertex AI `x-goog-api-key`, OpenAI API, xAI API) and authorized organizational credentials. Official developer API traffic is explicitly built for private routing, observability, rate-limit handling, and failover.
2. **Native pass-through, never runtime spoofing.**
   `switchgear` forwards native provider payloads (`/v1/messages`, `/v1/responses`, `/v1/chat/completions`) without impersonating vendor desktop apps, patching official CLI binaries, or pretending one provider's endpoint is another.
3. **Strict respect for provider harness policies (including Google Antigravity Section 6).**
   - We do **not** extract, harvest, or proxy Antigravity / consumer-runtime OAuth tokens outside their official runtime.
   - We do **not** call undocumented internal provider endpoints to scrape subscription quota. Where read-only quota telemetry is desired for official harnesses, `switchgear` uses only documented, vendor-supported interfaces (such as official API response headers or supported CLI outputs like `agy -p "/usage"`).
   - We do **not** build multi-user credential sharing, public account pools, or subscription resale features.
4. **Even single-machine telemetry is first-class.**
   You don't need a multi-account pool to get value from `switchgear`. Running a single local `hub` gives you live prompt-cache hit rates, dollar savings tracking, TTFT latency, runway forecasting, overage guardrails, and an inspectable routing/request timeline — completely locally on `127.0.0.1`.
5. **Strict isolation between work and personal.**
   Scoped client keys ensure a work machine can only touch work-authorized credentials and fails closed (`503`) rather than ever leaking traffic across billing or compliance boundaries.

### Policy Receipts & References

Rather than waving hands at "compliance," here are the primary provider documents and public leadership statements that directly shaped `switchgear`'s architecture:

| Provider | What the Policy Allows vs. Prohibits | Primary Sources & Statements |
|---|---|---|
| **Anthropic** | Official API keys (`x-api-key`) and unmodified official CLI usage are supported. Extracting consumer/subscription OAuth tokens for third-party proxies, modifying the Claude Code binary, or pooling/reselling credentials across users is prohibited. | [Claude Code Legal & Compliance](https://code.claude.com/docs/en/legal-and-compliance) · [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) · [Consumer Terms](https://www.anthropic.com/legal/consumer-terms) |
| **Google (Antigravity & Gemini)** | Official **Gemini API / Vertex AI** keys are permitted for routing. Under **Antigravity Additional Terms (Section 6)**, extracting Antigravity OAuth tokens, acting as a raw model proxy, hitting undocumented internal usage endpoints, or pooling accounts is explicitly prohibited. Wrapping the unmodified harness via ACP, headless CLI (`agy -p`, including `agy -p "/usage"`), or MCP is explicitly permitted — and violations affect only Antigravity access, not your broader Google account. | [Antigravity Terms (Section 6)](https://antigravity.google/terms/) · [Antigravity FAQ](https://antigravity.google/docs/faq) · [Headless CLI Docs](https://antigravity.google/docs/cli/headless) · [Gemini API Terms](https://ai.google.dev/gemini-api/terms) · Varun Mohan ([Dec 1, 2026](https://x.com/_mohansolo/status/2127598572006744189)) · Sundar Pichai ([Dec 1, 2026](https://x.com/sundarpichai/status/2127606738878874103)) · Logan Kilpatrick ([Dec 1, 2026](https://x.com/OfficialLoganK/status/2127605036725448744)) · Rody Davis ([harness & proxy line](https://x.com/rodydavis/status/2127794616963580208), [`agy -p "/usage"`](https://x.com/rodydavis/status/2127795079528214756)) |
| **OpenAI** | Official API keys are governed by the Services Agreement and built for private routing, telemetry, and failover. Consumer subscription accounts remain subject to individual Terms of Use and must not be pooled or resold. | [OpenAI Services Agreement (API & Business)](https://openai.com/policies/services-agreement/) · [OpenAI Terms of Use](https://openai.com/policies/terms-of-use/) |

> **Why this matters:** You should never have to gamble your accounts on a black-box token scraper just to see your prompt-cache hit rate, prevent silent overage charges, or keep an overnight run from stalling on a dead proxy. `switchgear` stays strictly inside the green lane for every provider.

---

## Quickstart

```bash
# Build single release binary (no Node.js or external CDN required)
cargo build --release

# Start a local hub on 127.0.0.1:8317
switchgear hub

# Inspect pool health, quotas, runway forecast, and live routing scores
switchgear doctor --json
switchgear status
switchgear forecast
switchgear telemetry
switchgear route explain --model claude-opus-5-5
```

Open `http://127.0.0.1:8317/` in your browser (or publish privately over Tailscale Serve) to access the embedded **Switchgear** console with the Fuel Gauge, Cache Efficiency strip, Account Pacing cards, Route Explain inspector, and Live Topology & Cluster Flow diagram.

---

## Multi-Node HA (`hub` + `edge`)

Every machine in your fleet runs the exact same binary:

- **Primary & Standby `hub`s** maintain an encrypted `ChaCha20-Poly1305` `state.enc` vault with monotonic generation fencing so failover never races or corrupts state.
- **Laptop / workstation `edge`s** bind `127.0.0.1:8317` locally, forward traffic to the active Primary over your private network (e.g., Tailscale), and fail over automatically to Standby on outage.

```bash
# On a hub
switchgear service install --role hub

# On a workstation edge
switchgear edge init --primary https://hub-a.example.ts.net:8317 --standby https://hub-b.example.ts.net:8317
switchgear service install --role edge

# Operate HA cleanly from CLI or the Web Console
switchgear peer status
switchgear peer promote <standby-hub-id>   # Planned zero-downtime Primary transfer
switchgear peer drill                      # Verify failover readiness & latency live
```

---

## Scoped Client Keys (Work / Personal Isolation)

Tag accounts, then mint a client key restricted to specific tags or account IDs:

```bash
switchgear accounts tag work-a work                    # tag an account live
switchgear accounts tag personal --clear               # remove its tags

switchgear keys mint work-laptop --allow-tags work     # only accounts tagged `work`
switchgear keys mint ci --allow-accounts acct-a,acct-b # only these account ids
switchgear keys list                                   # e.g. `work-laptop  [tags: work]`, `laptop  [all]`
switchgear route explain --model claude-opus-5-5 --client work-laptop
```

- A key with no `--allow-*` flags (and the management key) may use every account.
- With both flags, an account is in scope if its ID is listed *or* it has any listed tag (tags are case-insensitive).
- Scope is evaluated **before** Pin overrides and session affinity, so neither can ever cross a scope boundary, and scoped sessions never share affinity bindings with other keys.
- Out-of-scope accounts appear in `route explain` as `not_in_key_scope`. If every in-scope account is unavailable, the hub returns `503` instead of falling back to another account.
- Scopes and tags live inside the encrypted `state.enc` vault and replicate automatically with the client-key registry.

---

## Architecture

- `crates/switchgear-core` — Core types, telemetry/forecast contracts, `ProviderAdapter` trait, `SecretString`, config
- `crates/switchgear-scheduler` — Dynamic pacing engine, overage guard, 1h session affinity, prompt-cache telemetry, empirical capacity calibrator, fuel-gauge forecaster
- `crates/switchgear-store` — Atomic `0600`/`0700` storage + `ChaCha20-Poly1305` encrypted vault (`state.enc`)
- `crates/switchgear-providers` — Native pass-through provider adapters
- `crates/switchgear-cluster` — Primary/Standby lease, encrypted peer replication, `edge` forwarder
- `crates/switchgear-compat` — Opt-in read-only CLIProxy / T3 Code management shim
- `crates/switchgear-server` — `axum` HTTP/2 SSE proxy, `/api/v1/*` API + authenticated `/api/v1/stream` SSE, embedded zero-CDN web console (`web/dist/`)
- `crates/switchgear-cli` — Single `switchgear` binary + systemd/launchd service management
- `skills/switchgear/SKILL.md` — Drop-in skill file for coding agents operating `switchgear`

---

## Roadmap

- **v0.1.5 (Current):** Dynamic quota pacing, overage guard, 1h prompt-cache affinity, cache efficiency & bust telemetry, empirical capacity calibration, pool fuel-gauge forecaster, fail-closed scoped client keys, Primary/Standby HA with one-click transfer & failover drills, live animated SVG topology console.
- **v0.2 (Next):**
  - Transparent Pass-Through Mode (observe unmodified official CLIs locally with zero stored provider credentials)
  - Official API-key adapters for OpenAI, Google Gemini / Vertex AI, and xAI
  - Wake-time-aware reserve floors (burn aggressively into overnight resets without waking up to an empty window)
  - `switchgear mcp` capacity oracle (let orchestrators ask which provider/account has the most headroom before spawning parallel swarms)

---

## License

MIT — see [LICENSE](LICENSE).
