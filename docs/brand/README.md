# Switchgear — Brand & Visual Identity Study

This document captures the end-to-end visual identity, typography, console UI, and logo design evolution for **Switchgear**, from the initial functional prototype to the shipped **Obsidian Studio Instrument** console and **Machined Keyway Detent** brand mark.

---

## 1. Starting Point & Design Goals

Switchgear began as a single-binary Rust LLM traffic router, quota-pacing scheduler, and active/standby HA proxy. The v0.1 web console worked well functionally, using a dark charcoal palette, an inline copper chevron-in-a-box favicon, flat horizontal quota bars, and system fonts.

Before opening the project more broadly, we ran a structured design overhaul with four goals:

1. **Unmistakable industrial craft:** Feel like precision electrical distribution switchgear or a Braun/Tektronix relay instrument—calm, tactile, high-trust—never generic SaaS dashboard chrome.
2. **Living telemetry without visual noise:** Traffic flows continuously through Switchgear. Surface live SSE request paths and real rolling micro-charts clearly while keeping control surfaces (accounts, policies, breakers) calm and legible.
3. **Zero-CDN single-binary purity:** Every font, stylesheet, and vector mark ships embedded inside the Rust binary (`rust-embed` from `web/dist/`) with zero external network requests.
4. **Stamp-test brand mark:** A logo that holds its own at `16px` in a browser tab, at `34px` in the console masthead, embroidered in 1-color thread on a canvas hat, or screenprinted on a heavyweight tee.

---

## 2. Typography Study

We wanted a warm humanist sans-serif for readable operator copy paired with a distinctive, non-cliché developer monospace for tabular numbers and routing telemetry, topped by an industrial display face for the `SWITCHGEAR` wordmark.

### UI & Telemetry Pairings Explored
Five humanist-sans + terminal-mono candidates were rendered side-by-side against real quota percentages, burndown rates, and model names:

| # | Humanist Sans | Developer Mono | Notes |
|---|---|---|---|
| 1 | Instrument Sans | Spline Sans Mono | Crisp and airy; distinctive `0` and `6` |
| 2 | Hanken Grotesk | Azeret Mono | Technical feel, slightly wide mono rhythm |
| 3 | Atkinson Hyperlegible Next | Chivo Mono | Maximum legibility, softer personality |
| 4 | **Figtree** | Red Hat Mono | Warm, contemporary humanist sans with effortless hierarchy |
| 5 | Commissioner | Martian Mono | Bold geometry, heavier tabular density |

**Decision (UI + Telemetry):** **`Figtree`** (400, 500, 600, 700) + **`Commit Mono`** (400, 700). Figtree gives headings and prose a modern, friendly precision; Commit Mono brings an understated, engineered terminal feel with crystal-clear tabular numerals without the overused JetBrains/Fira look.

### 1900s Industrial Wordmark Study
To anchor the brand mark with heritage electrical-engineering authority, we evaluated five SIL OFL early-1900s industrial all-caps typefaces next to the circular gear mark:

| Font | Historical Lineage | Impression |
|---|---|---|
| Oswald · 700 | 1903 Alternate Gothic | Strong American foundry gothic; classic utility feel |
| **Big Shoulders Display · 800** | **1900s Chicago industrial signage** | **Immediate standout—tall, commanding, unmistakable substation nameplate** |
| Archivo · 800 | Late-1800s grotesque | Wide stamped-brass proportions, lower vertical contrast |
| Barlow Condensed · 700 | Mid-century highway/utility | Clean and warm, less iconic as a standalone merch wordmark |
| Saira Semi Condensed · 700 | Precision instrument chassis | Squared tech corners, leans slightly modern-industrial |

**Decision (Wordmark):** **`Big Shoulders Display · 800`** set in uppercase (`SWITCHGEAR`, `letter-spacing: 0.09em`), bundled self-hosted in `web/dist/fonts/big-shoulders-800.woff2` (~14 KB, SIL OFL 1.1).

---

## 3. Console UI Exploration & Architecture

We ran a four-concept design bake-off before unifying the strongest components into production:

1. **Concept 01 — Honed Dispatch:** Refined evolution of the original console; proved that a 3-column Clients → Hubs → Accounts live flow diagram is immediately legible.
2. **Concept 02 — Substation Busbar:** High-contrast industrial panel framing with busbar metaphors and crisp section indices (`01`–`07`).
3. **Concept 03 — Obsidian Studio Instrument:** Deep obsidian surfaces (`#090b0e` / `#101318`) with a dramatic **270° segmented Pool Fuel Gauge**, subtle micro-dot grid, and restrained copper/emerald signal lighting. Selected as the visual backbone.
4. **Concept 04 — Kinetic Operations Cockpit:** Introduced tactile mechanical circuit-breaker switches, inline Route Explain drawers, a 24h Wake-Reserve clock dial, and dense real-time feedback.

### Production Synthesis & Real-Data Refinements
After building an interactive unified prototype across 5 real states (Live 2-Hub Fleet, Fresh Zero-State, Standalone 1-Hub, Multi-Standby 4-Hub Fleet, and Standby Read-Only), we honed the production UI against live fleet traffic:

- **Calm Section 03 vs. Kinetic Section 02:** Removed flashing green animations on account rows in `03 Providers, Accounts & CLI Sensors`; all live traffic motion lives exclusively in `02 Live Signal Flow`.
- **In-flight streaming flow:** Added `request_id` + `streaming` metadata on `RequestFlow` and an RAII `RequestEnd` SSE event on stream completion, so active LLM responses continuously energize their `client → hub → account` bus until finished.
- **Zero-ambiguity account bars:** Replaced redundant `5h 100 · 7d 81` text (which read like durations next to `↻ 4d 10h`) with explicit `%` values integrated directly onto the `7d` and `5h` bars + generous padded hover tooltips, leaving the right column purely for pacing health (`+18% surplus` / `on pace`) and reset countdown.
- **100% real backend micro-charts:** Extended `TelemetrySnapshot` with rolling 24h hourly savings, 24h hourly cache busts, recent cache-hit sparkline samples, and a 16-bin TTFT distribution + p50/p95 percentiles.
- **Non-truncating client keys:** Protected client key names in `06 Client Keys · Breakers` from ever truncating by condensing multi-account scopes into compact badges with full scope details on hover.

---

## 4. Logo Design Spike & Mechanical Honesty

Inspired by Allan Peters' bold, humanist, 1-color stamp methodology, we started with six distinct geometric marks tested across four surfaces (Console Copper, Black Tee 1-Color, Cream Hat Ink, Pine Woven Patch), wordmark lockups, and `16px` favicons:

1. **01 · Monoline SPDT Seal** — Circular broken ring with an open/closed electrical throw.
2. **02 · Turnout "S" Monogram** — Heavy parallel rails forming an `S` with a center pivot.
3. **03 · Substation Rotary Dial** — Solid Braun/Tektronix knob pointing to perimeter detents.
4. **04 · Y-Turnout Crest** — Rounded squircle badge with curved negative-space railway split.
5. **05 · Heavy Toggle Pill** — Chunky stadium breaker switch housing.
6. **06 · Gear-Throw Crest** — Circular gear arc fusing both halves of the name (`switch` + `gear`).

### The Pivot Insight (`06` + `03` Fusion)
Mark `06` had the strongest identity and visual interest, but had one mechanical flaw: its lever pivot was offset toward the bottom-left inside a concentric circular gear arc, meaning the lever-to-tooth distance would vary as it rotated—mechanically impossible.

Moving the pivot to the exact concentric center `(32, 32)` (inspired by `03`'s honest rotary dial) made the mark **100% mechanically sound** like a watch hand or substation selector switch, while lighting the engaged gear tooth in copper created an unmistakable focal point.

We tested four center-pivot iterations (`6A` Watch-Hand Ring, `6B` Bridged Detent, `6C` Solid Gear Knob, `6D` Full-Crown 8-Tooth) and zoomed in on **`6B`**, which survived the **1-color stamp test** effortlessly because its open collar gap clearly distinguishes the active tooth even without color.

### Final Vector Engineering (`V1` → `V3`)
Our initial `6B` sketch had two subtle vector flaws: the engaged tooth was slightly wider than the intersecting hand, and the collar gap used a background-colored masking line instead of true transparent negative space.

We rebuilt the mark from first principles on a `64×64` coordinate grid:
- **Zero fake background masks:** The outer collar is a true open SVG circular arc (`gapDeg = 19.5°`), and the center pivot uses a `fill-rule="evenodd"` hollow compound path—100% transparent negative space for PNGs, stickers, embroidery, and laser engraving.
- **Exact shared width (`6.2`):** Every gear tooth, the inner switch lever, and the engaged copper tooth share an exact `6.2` width and `28.2` outer radius.
- **Selected Mark — `V3` (Machined Keyway Detent) at Position 2 (`-30°`):** A crisp `3.2`-unit keyway slit right at the collar line keeps the center-pivoted hand and the engaged copper gear tooth visually distinct while aligned along the exact same `6.2` machined axis.

### Geometric Specification (`viewBox="0 0 64 64"`)
- **Center pivot:** `(32, 32)` · outer hub `r = 6.2`, hollow bore `r = 2.6`
- **Collar ring:** centerline `r = 20.0`, `stroke-width = 6.0`, `stroke-linecap = butt`, open gap `±19.5°` around active detent
- **Selector detents (5 positions):** `-60°`, **`-30°` (default static / Primary)**, `0°`, **`+30°` (Standby failover state)**, `+60°`
- **Teeth & lever:** uniform width `6.2`, outer tip radius `r = 28.2`, keyway slit from `r = 16.4` to `r = 19.6`

---

## 5. Color Palette & Merch Colorways

### Console Surfaces & Signal Palette
| Role | Token | Hex | Usage |
|---|---|---|---|
| Canvas | `--bg` | `#090b0e` | Primary obsidian backdrop + 18px micro-dot grid |
| Panel | `--panel` | `#101318` | Console cards and chrome |
| Recessed Well | `--well` | `#0c0f13` | Gauge readouts, segmented tracks, breaker housing |
| Primary Ink | `--text` | `#e6e8eb` | Headlines and primary numerals |
| Brand Mark Cream | — | `#eceae4` | Collar and inactive teeth on dark backgrounds |
| **Switchgear Copper** | `--copper` | **`#d9844b`** | Primary hub, engaged detent lever/tooth, active controls |
| Healthy / Cache Hit | `--emerald` | `#4fd18b` | Fuel gauge, prompt-cache hits, healthy pace surplus |
| Caution / Reserve | `--amber` | `#eab348` | Expiry waste alerts, cache busts, paused overrides |
| Fault / Breaker Open | `--red` | `#ee6363` | Open circuit breakers, unreachable peers, critical caps |

### Merch & Print Colorways
| Application | Surface | Collar / Wordmark | Engaged Lever & Tooth |
|---|---|---|---|
| **Console / Black Tee** | `#0d1015` | `#eceae4` (Warm Cream) | `#d9844b` (Switchgear Copper) |
| **Heritage Pine Hat Patch** | `#295238` | `#f4efe4` (Bone) | `#e59352` (Warm Copper) |
| **Cream Canvas Hat / Light Print** | `#f2ede3` | `#191c21` (Obsidian Ink) | `#c9682d` (Burnt Copper) |
| **1-Color Stamp / Embroidery** | Any | `currentColor` | `currentColor` |

---

## 6. Brand Assets in This Directory

| Asset | File | Purpose |
|---|---|---|
| Dark Surface Master | [`switchgear-mark-dark.svg`](./switchgear-mark-dark.svg) | Dark UI, black tees, die-cut stickers |
| Light Surface Master | [`switchgear-mark-light.svg`](./switchgear-mark-light.svg) | Cream hats, light docs, white stickers |
| 1-Color Stamp Master | [`switchgear-mark-mono.svg`](./switchgear-mark-mono.svg) | 1-color screenprint, embroidery, laser engraving |
| Heritage Pine Patch | [`switchgear-mark-pine-patch.svg`](./switchgear-mark-pine-patch.svg) | Embroidered hat patch & square badge master |

Self-hosted font files and SIL OFL 1.1 attributions live in [`web/dist/fonts/`](../../web/dist/fonts/LICENSE.txt).
