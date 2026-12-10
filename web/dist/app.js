// switchgear management console — dependency-free ES module, served from web/dist by rust-embed.
//
// Native API (all under /api/v1, management key as `Authorization: Bearer …`):
//   GET    status                     { role, node_id, version, generation, seq, policy, overage_guard_pct, passthrough, oauth_login_enabled, mirror_warnings, reserve, oracle_roles, primary_url }
//   GET    accounts                   { accounts: AccountRecord[] } (+ optional `override`)
//   POST   accounts/api-key           { provider, label, api_key, capacity_weight, allow_overage, tags, base_url? }
//   POST   accounts/:id/toggle        { enabled }
//   DELETE accounts/:id
//   GET    route/explain?provider=&model=[&client=<key name>]
//   PUT    route/policy               { policy }
//   POST   route/override             { account_id, kind, duration_secs }
//   DELETE route/override/:account_id
//   POST   recommend                  { role } -> OracleRecommendation
//   GET    events                     { events: RoutingEvent[] }
//   GET    cluster/peers              { local?, peers: PeerStatus[] }
//   POST   cluster/failback
//   POST   cluster/transfer           { target_hub_id }
//   POST   cluster/drill              {}
//   GET    telemetry                  TelemetrySnapshot (+ rolling micro-chart arrays)
//   GET    forecast                   PoolForecast
//   GET    sensors                    { sensors: ExternalSensorReading[] }
//   POST   sensors/refresh            { sensors: ExternalSensorReading[] }
//   GET    keys                       { keys, entries }
//   PATCH  keys/:name                 { paused?, background?, max_requests_per_hour?, max_tokens_per_hour? }
//   POST   login/claude/start         {} -> { login_id, authorize_url }
//   POST   login/claude/finish        { login_id, code, label, capacity, tags? }
//   GET    stream                     SSE LiveFlowEvent (request_flow | topology_changed | drill_result)

const API = "/api/v1";
const KEY_STORE = "switchgear.managementKey";
const CORE_POLL_MS = 10_000;
const EVENTS_POLL_MS = 5_000;
const TICK_MS = 30_000;
const PIN_SECS = 6 * 3600;
const PAUSE_SECS = 12 * 3600;
const DEFAULT_GUARD_PCT = 98;
const MAX_EVENTS = 120;
const SVG_NS = "http://www.w3.org/2000/svg";
const STREAM_MIN_BACKOFF_MS = 1_000;
const STREAM_MAX_BACKOFF_MS = 30_000;

const POLICY_META = {
  "drain-expiring": {
    label: "Drain expiring",
    note: "Spend the capacity that resets soonest first, so quota does not expire unused at refill.",
  },
  "paced-balance": {
    label: "Paced balance",
    note: "Keep every account near its linear burndown pace while preserving warm prompt-cache affinity.",
  },
  "fill-first": {
    label: "Fill first",
    note: "Fill accounts in priority order up to the overage guard before moving to the next account.",
  },
};

const PROVIDER_META = {
  anthropic: {
    name: "Anthropic",
    compat: "claude",
    tone: "emerald",
    keyPlaceholder: "sk-ant-…",
    baseUrlPlaceholder: "https://api.anthropic.com",
    labelPlaceholder: "e.g. anthropic-work",
  },
  openai: {
    name: "OpenAI / Codex",
    compat: "codex",
    tone: "copper",
    keyPlaceholder: "sk-…",
    baseUrlPlaceholder: "https://api.openai.com",
    labelPlaceholder: "e.g. openai-prod",
  },
  gemini: {
    name: "Google Gemini",
    compat: "gemini",
    tone: "emerald",
    keyPlaceholder: "AIza…",
    baseUrlPlaceholder: "https://generativelanguage.googleapis.com",
    labelPlaceholder: "e.g. gemini-dev",
  },
  xai: {
    name: "xAI / Grok",
    compat: "grok",
    tone: "emerald",
    keyPlaceholder: "xai-…",
    baseUrlPlaceholder: "https://api.x.ai",
    labelPlaceholder: "e.g. xai-grok",
  },
  openrouter: {
    name: "OpenRouter",
    compat: "openrouter",
    tone: "emerald",
    keyPlaceholder: "sk-or-…",
    baseUrlPlaceholder: "https://openrouter.ai/api",
    labelPlaceholder: "e.g. openrouter-main",
  },
  vercel: {
    name: "Vercel AI Gateway",
    compat: "vercel",
    tone: "emerald",
    keyPlaceholder: "vck_…",
    baseUrlPlaceholder: "https://ai-gateway.vercel.sh",
    labelPlaceholder: "e.g. vercel-gateway",
  },
  typesafe: {
    name: "TypeSafe Jev",
    compat: "jev",
    tone: "emerald",
    keyPlaceholder: "jv_live_…",
    baseUrlPlaceholder: "https://api.typesafe.ai",
    labelPlaceholder: "e.g. typesafe-jev",
  },
  "openai-compat": {
    name: "OpenAI-Compat",
    compat: "openai-compat",
    tone: "emerald",
    keyPlaceholder: "sk-…",
    baseUrlPlaceholder: "http://127.0.0.1:11434",
    labelPlaceholder: "e.g. local-ollama",
  },
};

const PROVIDER_ORDER = Object.keys(PROVIDER_META);

const EXCLUSION_LABELS = {
  disabled: "disabled",
  wrong_provider: "wrong provider",
  already_tried: "already tried",
  paused_override: "paused",
  in_cooldown: "cooldown",
  session_cap_reached: "5h cap reached",
  weekly_cap_reached: "weekly cap reached",
  model_bucket_cap_reached: "model cap reached",
  overage_guard_tripped: "overage guard",
  not_in_key_scope: "outside key scope",
  wake_reserve_protected: "wake reserve",
};

const state = {
  key: storageGet(KEY_STORE),
  conn: "connecting",
  status: null,
  accounts: [],
  peers: null,
  events: [],
  forecast: null,
  forecastFetchedAt: 0,
  telemetry: null,
  sensors: [],
  keys: [],
  oracleRole: "author",
  oracleData: null,
  providerFilter: null,
  hideIdleKeys: false,
  liveClients: new Map(),
  lastFlow: null,
  selectedClient: null,
  streamState: "idle",
  seenEvents: new Set(),
  eventsPaused: false,
  feedHolding: false,
  feedQueue: [],
  selectedDecisionKey: null,
  arrivals: [],
  inFlight: new Map(),
  clusterLogs: [],
  authPrompted: false,
  explainedOnce: false,
  oracleLoadedOnce: false,
  lastAccountsSig: "",
  busy: new Set(),
  mutations: 0,
  lastDrillMs: null,
};

// ---------------------------------------------------------------- request ordering

let requestGen = 0;
let authEpoch = 0;
const currentGen = { core: 0, events: 0, explain: 0, oracle: 0, inspect: 0 };
const inflight = { core: null, events: null, explain: null, oracle: null, inspect: null };

function beginCycle(kind) {
  inflight[kind]?.abort();
  const controller = new AbortController();
  inflight[kind] = controller;
  const gen = ++requestGen;
  currentGen[kind] = gen;
  const epoch = authEpoch;
  return {
    opts: { signal: controller.signal, epoch },
    isCurrent: () => currentGen[kind] === gen && epoch === authEpoch && !controller.signal.aborted,
    done: () => {
      if (inflight[kind] === controller) inflight[kind] = null;
    },
  };
}

function invalidate(kind) {
  inflight[kind]?.abort();
  inflight[kind] = null;
  currentGen[kind] = ++requestGen;
}

function setKey(value) {
  state.key = value;
  storageSet(KEY_STORE, value);
  authEpoch += 1;
  state.authPrompted = false;
  for (const kind of Object.keys(inflight)) invalidate(kind);
  stopStream();
  updateKeyButton();
}

const $ = (id) => document.getElementById(id);
const $$ = (sel) => [...document.querySelectorAll(sel)];

// ---------------------------------------------------------------- storage & helpers

function storageGet(key) {
  try {
    return sessionStorage.getItem(key) || "";
  } catch {
    return "";
  }
}

function storageSet(key, value) {
  try {
    if (value) sessionStorage.setItem(key, value);
    else sessionStorage.removeItem(key);
  } catch {
    /* private mode or blocked storage */
  }
}

const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));
const pad2 = (n) => String(n).padStart(2, "0");
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n) => Math.round(Number(n) || 0).toLocaleString("en-US");
const pct = (fraction, digits = 0) => `${(clamp(Number(fraction) || 0, 0, 1) * 100).toFixed(digits)}%`;
const signed = (fraction) => {
  const v = Math.round((Number(fraction) || 0) * 100);
  return `${v >= 0 ? "+" : "−"}${Math.abs(v)}%`;
};
const safeHttpUrl = (raw) => (typeof raw === "string" && /^https?:\/\//i.test(raw.trim()) ? raw.trim() : null);

function svgEl(tag, attrs = {}, parent) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    el.setAttribute(k, v === true ? "" : String(v));
  }
  if (parent) parent.appendChild(el);
  return el;
}

function duration(secs) {
  if (secs == null || !Number.isFinite(Number(secs))) return "—";
  const s = Math.max(0, Math.round(Number(secs)));
  const d = Math.floor(s / 86400);
  const hr = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${hr}h`;
  if (hr > 0) return `${hr}h ${pad2(m)}m`;
  if (m > 0) return `${m}m`;
  return `${s}s`;
}

function capacity(weight) {
  const w = Number(weight) || 1;
  return `${Number.isInteger(w) ? w : w.toFixed(1)}×`;
}

function clock(ts) {
  const d = ts instanceof Date ? ts : new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

const USD_FMT = new Intl.NumberFormat("en-US", {
  style: "currency",
  currency: "USD",
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
});

function formatUsd(value) {
  if (value == null || !Number.isFinite(Number(value))) return "—";
  return USD_FMT.format(Number(value));
}

function compactNum(value) {
  if (value == null || !Number.isFinite(Number(value))) return "—";
  const n = Number(value);
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}k`;
  return String(Math.round(n));
}

function formatRunway(hours) {
  if (hours == null || !Number.isFinite(Number(hours))) return { val: "Idle", unit: "" };
  const h = Math.max(0, Number(hours));
  if (h >= 24) return { val: (h / 24).toFixed(1), unit: "d" };
  if (h >= 1) return { val: h.toFixed(1), unit: "h" };
  return { val: String(Math.max(1, Math.round(h * 60))), unit: "m" };
}

function formatTtftParts(ms) {
  if (ms == null || !Number.isFinite(Number(ms))) return null;
  const n = Math.max(0, Number(ms));
  if (n >= 1000) return { val: (n / 1000).toFixed(2), unit: "s" };
  return { val: String(Math.round(n)), unit: "ms" };
}

function formatTtftStr(ms) {
  const p = formatTtftParts(ms);
  return p ? `${p.val}${p.unit}` : "—";
}

function shortModel(model) {
  if (!model) return "";
  return String(model).replace(/^claude-/, "");
}

function truncate(str, max) {
  const s = String(str ?? "");
  return s.length <= max ? s : `${s.slice(0, Math.max(1, max - 1))}…`;
}

function formatBaseUrlHost(rawUrl) {
  if (!rawUrl) return "";
  try {
    return new URL(rawUrl).host || String(rawUrl);
  } catch {
    return String(rawUrl).replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
  }
}

function inferProviderForModel(model) {
  const m = String(model || "").trim().toLowerCase();
  if (!m) return "anthropic";
  if (m.includes("/")) return "openrouter";
  if (m.startsWith("claude") || m.includes("opus") || m.includes("sonnet") || m.includes("haiku")) return "anthropic";
  if (m.startsWith("gpt") || m.startsWith("o3") || m.startsWith("o4") || m.includes("codex")) return "openai";
  if (m.startsWith("gemini")) return "gemini";
  if (m.startsWith("grok")) return "xai";
  if (m.startsWith("jev")) return "typesafe";
  return "anthropic";
}

function cmdHTML(cmd, hint = "") {
  return `<div class="cmd"><span class="p">$</span><code>${esc(cmd)}</code>${hint ? `<span class="hint">${esc(hint)}</span>` : ""}<button class="copy" type="button" data-copy="${esc(cmd)}">copy</button></div>`;
}

function flashAnim(node, kf, ms = 550) {
  if (node && typeof node.animate === "function") {
    try {
      node.animate(kf, { duration: ms, easing: "cubic-bezier(.2,.7,.2,1)" });
    } catch {
      /* ignore */
    }
  }
}

// ---------------------------------------------------------------- locks, tooltips, toasts, copy

function lock(el, on, reason) {
  if (!el) return;
  if (on) {
    el.setAttribute("aria-disabled", "true");
    if (reason) el.dataset.lock = reason;
  } else {
    el.removeAttribute("aria-disabled");
    delete el.dataset.lock;
  }
}

document.addEventListener(
  "click",
  (e) => {
    const d = e.target.closest?.('[aria-disabled="true"]');
    if (d) {
      e.preventDefault();
      e.stopImmediatePropagation();
      toast(d.dataset.lock || "Unavailable", "warn");
    }
  },
  true,
);

const tipEl = $("tip");
document.addEventListener("mouseover", (e) => {
  const t = e.target.closest?.("[data-lock],[data-tip]");
  if (!t || !tipEl) {
    tipEl?.classList.remove("on");
    return;
  }
  const text = t.dataset.lock || t.dataset.tip;
  if (!text) {
    tipEl.classList.remove("on");
    return;
  }
  tipEl.textContent = text;
  const r = t.getBoundingClientRect();
  tipEl.classList.add("on");
  const tw = tipEl.offsetWidth;
  const th = tipEl.offsetHeight;
  tipEl.style.left = `${clamp(r.left + scrollX + r.width / 2 - tw / 2, 8 + scrollX, scrollX + document.documentElement.clientWidth - tw - 8)}px`;
  tipEl.style.top = `${r.top + scrollY - th - 8 < scrollY ? r.bottom + scrollY + 8 : r.top + scrollY - th - 8}px`;
});

document.addEventListener("mouseout", (e) => {
  if (!e.relatedTarget || !e.relatedTarget.closest?.("[data-lock],[data-tip]")) {
    tipEl?.classList.remove("on");
  }
});

function toast(msg, tone = "ok") {
  const host = $("toasts");
  if (!host) return;
  const t = document.createElement("div");
  t.className = `toast ${tone}`;
  t.innerHTML = `<span class="led"></span><span>${esc(msg)}</span>`;
  host.append(t);
  while (host.children.length > 4) host.firstChild.remove();
  setTimeout(() => {
    t.classList.add("out");
    setTimeout(() => t.remove(), 260);
  }, 3200);
}

document.addEventListener("click", (e) => {
  const b = e.target.closest?.(".copy[data-copy]");
  if (!b) return;
  const text = b.dataset.copy;
  const done = () => {
    b.classList.add("done");
    b.textContent = "copied";
    setTimeout(() => {
      b.classList.remove("done");
      b.textContent = "copy";
    }, 1400);
  };
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).then(done, done);
  } else {
    done();
  }
});

function pushClusterLog(msg, tone = "") {
  state.clusterLogs.unshift({ ts: new Date(), msg, tone });
  if (state.clusterLogs.length > 5) state.clusterLogs.length = 5;
  renderClusterLog();
}

function renderClusterLog() {
  const ul = $("cluster-log");
  if (!ul) return;
  ul.innerHTML = state.clusterLogs
    .map(
      (item, idx) =>
        `<li${idx === 0 ? ' class="new"' : ""}><span class="t">${clock(item.ts)}</span><span class="m"${item.tone ? ` style="color:var(--${item.tone})"` : ""}>${esc(item.msg)}</span></li>`,
    )
    .join("");
}

// ---------------------------------------------------------------- API client

class ApiError extends Error {
  constructor(status, message, { aborted = false, stale = false } = {}) {
    super(message);
    this.status = status;
    this.aborted = aborted;
    this.stale = stale;
  }
  get quiet() {
    return this.aborted || this.stale;
  }
}

const isAbort = (err, signal) => err?.name === "AbortError" || Boolean(signal?.aborted);

async function api(method, path, body, { signal, epoch = authEpoch } = {}) {
  const headers = { Accept: "application/json" };
  if (state.key) headers.Authorization = `Bearer ${state.key}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const fresh = () => epoch === authEpoch && !signal?.aborted;
  let res;
  let text;
  try {
    res = await fetch(`${API}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      credentials: "same-origin",
      signal,
    });
    text = res.status === 401 ? "" : await res.text();
  } catch (err) {
    if (isAbort(err, signal)) throw new ApiError(0, "Request cancelled", { aborted: true });
    if (!fresh()) throw new ApiError(0, "Hub unreachable", { stale: true });
    setConn("offline");
    throw new ApiError(0, "Hub unreachable");
  }
  if (res.status === 401) {
    if (!fresh()) throw new ApiError(401, "Management key required", { stale: true });
    setConn("auth");
    requestKey(state.key ? "The hub rejected that key." : "This hub needs its management key.");
    throw new ApiError(401, "Management key required");
  }
  if (fresh()) setConn("online");
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const msg =
      (data && typeof data === "object" && (data.message || data.error?.message || data.error)) ||
      (typeof data === "string" && data.slice(0, 200)) ||
      `HTTP ${res.status}`;
    throw new ApiError(res.status, String(msg));
  }
  return data;
}

const listOf = (data, key) => (Array.isArray(data) ? data : Array.isArray(data?.[key]) ? data[key] : []);

async function mutate(fn) {
  state.mutations += 1;
  invalidate("core");
  try {
    return await fn();
  } finally {
    state.mutations -= 1;
    if (state.mutations === 0) refreshCore();
    else invalidate("core");
  }
}

async function act(busyKey, fn, okMessage) {
  if (state.busy.has(busyKey)) return;
  state.busy.add(busyKey);
  renderAllViews();
  try {
    await mutate(async () => {
      try {
        await fn();
        if (okMessage) toast(okMessage, "ok");
      } catch (err) {
        if (err.status !== 401 && !err.quiet) toast(err.message || "Request failed", "bad");
      } finally {
        state.busy.delete(busyKey);
      }
    });
  } finally {
    renderAllViews();
  }
}

// ---------------------------------------------------------------- connection & auth

function setConn(next) {
  state.conn = next;
  const el = $("conn");
  if (el) el.dataset.state = next;
  updateConnLabel();
  document.querySelector(".console")?.classList.toggle("is-stale", next === "offline");
  renderBanner();
}

function updateConnLabel() {
  const tx = $("conn-text");
  if (!tx) return;
  if (state.conn === "online") {
    tx.textContent =
      state.streamState === "live"
        ? "live · SSE"
        : state.streamState === "reconnecting"
          ? "online · reconnecting"
          : "online · polling";
  } else {
    tx.textContent = { offline: "offline", auth: "key required", connecting: "connecting" }[state.conn] ?? state.conn;
  }
}

function renderBanner() {
  const banner = $("banner");
  if (!banner) return;
  if (state.conn === "offline") {
    banner.dataset.tone = "bad";
    banner.innerHTML = `<span>Hub unreachable. Showing the last known state; retrying every 10s.</span><button class="btn sm" type="button" id="banner-retry">Retry now</button>`;
    $("banner-retry")?.addEventListener("click", () => refreshAll());
    banner.hidden = false;
  } else if (state.conn === "auth") {
    banner.dataset.tone = "warn";
    banner.innerHTML = `<span>This console needs the hub's management key.</span><button class="btn sm copper" type="button" id="banner-key">Enter key</button>`;
    $("banner-key")?.addEventListener("click", () => openKeyDialog());
    banner.hidden = false;
  } else {
    banner.innerHTML = "";
    banner.hidden = true;
  }
}

function requestKey(reason) {
  if (state.authPrompted) return;
  state.authPrompted = true;
  openKeyDialog(reason);
}

function openKeyDialog(reason) {
  const dialog = $("key-dialog");
  if (!dialog) return;
  const reasonEl = $("key-reason");
  reasonEl.textContent = reason || "";
  reasonEl.hidden = !reason;
  $("key-input").value = "";
  if (!dialog.open) dialog.showModal();
  $("key-input").focus();
}

function updateKeyButton() {
  $("key-button-text").textContent = state.key ? "Key ✓" : "Key";
  $("key-button").dataset.tip = state.key ? "Management key set for this tab" : "Set the management key";
}

// ---------------------------------------------------------------- domain normalization

function currentRole() {
  return String(state.status?.role || state.status?.cluster_role || "unknown").toLowerCase();
}

function isStandby() {
  return currentRole() === "standby";
}

function standbyReason() {
  const prim = activePrimaryId();
  return prim
    ? `Standby hub is read-only. Make this change on the active primary (${prim}).`
    : "Standby hub is read-only. Make this change on the active primary.";
}

function clusterNodes() {
  const data = state.peers;
  const s = state.status || {};
  const peers = listOf(data, "peers");
  const local =
    (data && !Array.isArray(data) && data.local) ||
    (s.node_id || s.role
      ? {
          id: s.node_id ?? "this-hub",
          role: s.role,
          reachable: true,
          generation: s.generation,
          seq: s.seq,
          software_version: s.version ?? null,
        }
      : null);
  const nodes = [];
  if (local) nodes.push({ ...local, isLocal: true, reachable: true });
  for (const p of peers) {
    if (!local || String(p.id) !== String(local.id)) nodes.push(p);
  }
  return nodes;
}

function activePrimaryId() {
  const hubs = clusterNodes();
  const primary =
    hubs.find((h) => String(h.role || "").toLowerCase() === "primary") ||
    hubs.find((h) => String(h.role || "").toLowerCase() === "standalone") ||
    hubs.find((h) => h.isLocal) ||
    hubs[0];
  return primary ? String(primary.id) : null;
}

function normalizeAccount(raw) {
  const c = raw.config ?? raw;
  const id = String(c.id ?? raw.id ?? "");
  const overrides = listOf(state.status, "overrides");
  const override =
    raw.override ?? raw.active_override ?? overrides.find((o) => String(o.account_id) === id) ?? null;
  return {
    id,
    label: c.label || id,
    provider: c.provider || "anthropic",
    capacity: Number(c.capacity_weight) || 1,
    priority: c.priority ?? 0,
    enabled: c.enabled !== false,
    allowOverage: Boolean(c.allow_overage),
    hasSessionLimit: c.has_session_limit,
    tags: Array.isArray(c.tags) ? c.tags.map(String).filter(Boolean) : [],
    baseUrl: c.base_url ? String(c.base_url).trim() : null,
    authType: String(raw.auth_type ?? c.auth_type ?? "").toLowerCase() || null,
    observedAt: raw.quota?.observed_at ?? null,
    session: raw.quota?.session_5h ?? null,
    weekly: raw.quota?.weekly_7d ?? null,
    cooldownUntil: raw.health?.cooldown_until ?? null,
    cooldownReason: raw.health?.cooldown_reason ?? null,
    override,
    guardPct: raw.overage_guard_pct ?? state.status?.overage_guard_pct ?? DEFAULT_GUARD_PCT,
  };
}

function windowInfo(w, now) {
  if (!w) return null;
  const reset = w.reset_at ? Date.parse(w.reset_at) : NaN;
  const known = Number.isFinite(reset);
  const elapsedReset = known && now >= reset;
  const used = elapsedReset ? 0 : clamp(Number(w.utilization) || 0, 0, 1.5);
  const remaining = clamp(1 - used, 0, 1);
  const secsLeft = known && !elapsedReset ? (reset - now) / 1000 : null;
  const span = Number(w.window_secs) || null;
  const elapsed = secsLeft != null && span ? clamp(1 - secsLeft / span, 0, 1) : null;
  const expectedRemaining = elapsed != null ? clamp(1 - elapsed, 0, 1) : null;
  return {
    used,
    remaining,
    secsLeft,
    elapsed,
    expectedRemaining,
    surplus: elapsed != null ? elapsed - used : null,
    rejected: w.status === "rejected" && !elapsedReset,
  };
}

function accountStatus(a, now) {
  if (!a.enabled) return "disabled";
  if (a.cooldownUntil && Date.parse(a.cooldownUntil) > now) return "cooldown";
  return "active";
}

function overrideInfo(a, now) {
  const o = a.override;
  if (!o) return null;
  const until = Date.parse(o.expires_at);
  if (Number.isFinite(until) && until <= now) return null;
  return { kind: o.kind, secsLeft: Number.isFinite(until) ? (until - now) / 1000 : null };
}

function accountBindingPct(a, now) {
  const w7 = windowInfo(a.weekly, now);
  const w5 = windowInfo(a.session, now);
  if (w7 && w5) return Math.round(Math.min(w7.remaining, w5.remaining) * 100);
  if (w7) return Math.round(w7.remaining * 100);
  if (w5) return Math.round(w5.remaining * 100);
  return null;
}

function telemetryAccountById(id) {
  const list = state.telemetry?.accounts;
  if (!Array.isArray(list)) return null;
  return list.find((a) => String(a.account_id) === String(id)) ?? null;
}

function aggregateWeekly(accounts, now) {
  let weight = 0;
  let rem = 0;
  let pace = 0;
  let pacedW = 0;
  let count = 0;
  for (const a of accounts) {
    if (!a.enabled) continue;
    const info = windowInfo(a.weekly, now);
    if (!info) continue;
    count += 1;
    weight += a.capacity;
    rem += info.remaining * a.capacity;
    if (info.expectedRemaining != null) {
      pace += info.expectedRemaining * a.capacity;
      pacedW += a.capacity;
    }
  }
  if (!count || weight <= 0) return null;
  return {
    remainingPct: (rem / weight) * 100,
    pacePct: pacedW > 0 ? (pace / pacedW) * 100 : null,
    capacity: weight,
    count,
  };
}

function isUnrestrictedScope(scope) {
  if (!scope || typeof scope !== "object") return true;
  const accts = Array.isArray(scope.allowed_accounts) ? scope.allowed_accounts : [];
  const tags = Array.isArray(scope.allowed_tags) ? scope.allowed_tags : [];
  return accts.length === 0 && tags.length === 0;
}

function formatScopeSummary(scope) {
  if (!scope || isUnrestrictedScope(scope)) return "all";
  const parts = [];
  if (Array.isArray(scope.allowed_tags) && scope.allowed_tags.length) {
    parts.push(`tags: ${scope.allowed_tags.join(", ")}`);
  }
  if (Array.isArray(scope.allowed_accounts) && scope.allowed_accounts.length) {
    parts.push(`accts: ${scope.allowed_accounts.join(", ")}`);
  }
  return parts.join(" · ") || "scoped";
}

/** Compact scope badge for Section 06 so key names never truncate; full detail stays in tooltip. */
function compactScopeBadge(scope) {
  if (!scope || isUnrestrictedScope(scope)) {
    return { label: "all", cls: "", tip: "Unrestricted key: can route to any eligible account" };
  }
  const tags = Array.isArray(scope.allowed_tags) ? scope.allowed_tags : [];
  const accts = Array.isArray(scope.allowed_accounts) ? scope.allowed_accounts : [];
  const fullTip = `Scope: ${formatScopeSummary(scope)}`;
  if (tags.length && !accts.length) {
    const label = tags.length === 1 ? tags[0] : `${tags.length} tags`;
    return { label, cls: "tag", tip: fullTip };
  }
  if (accts.length && !tags.length) {
    const label = accts.length === 1 ? truncate(accts[0], 14) : `${accts.length} accts`;
    return { label, cls: "tag", tip: fullTip };
  }
  return { label: `${tags.length}t · ${accts.length}a`, cls: "tag", tip: fullTip };
}

function clientAllowsAccount(client, acct) {
  if (!client || !client.restricted) return true;
  const scope = client.scope;
  if (scope && !isUnrestrictedScope(scope)) {
    const allowedAccounts = Array.isArray(scope.allowed_accounts) ? scope.allowed_accounts.map(String) : [];
    const allowedTags = Array.isArray(scope.allowed_tags)
      ? scope.allowed_tags.map((t) => String(t).trim().toLowerCase())
      : [];
    if (allowedAccounts.includes(String(acct.id)) || allowedAccounts.includes(String(acct.label))) return true;
    if (acct.tags.some((t) => allowedTags.includes(String(t).trim().toLowerCase()))) return true;
    return false;
  }
  return true;
}

function mergedClients() {
  const map = new Map();
  const keyMap = new Map();
  for (const entry of state.keys) {
    if (!entry?.name) continue;
    keyMap.set(String(entry.name), entry);
  }
  const telClients = Array.isArray(state.telemetry?.clients) ? state.telemetry.clients : [];
  for (const c of telClients) {
    const name = String(c.client_name || "");
    if (!name) continue;
    const entry = keyMap.get(name) || null;
    const scope = entry?.scope ?? null;
    const req1h = Number(entry?.requests_1h ?? 0);
    map.set(name, {
      client_name: name,
      scope,
      scope_summary: c.scope_summary || formatScopeSummary(scope),
      restricted: Boolean(c.restricted) || (scope != null && !isUnrestrictedScope(scope)),
      paused: Boolean(entry?.paused ?? scope?.paused),
      background: Boolean(entry?.background ?? scope?.background),
      max_requests_per_hour: entry?.max_requests_per_hour ?? scope?.max_requests_per_hour ?? null,
      last_seen: c.last_seen ?? null,
      last_model: c.last_model ?? null,
      last_account: c.last_account ?? null,
      requests_total: Number(c.requests_total || 0),
      requests_1h: req1h || Number(c.requests_total || 0),
      tokens_1h: Number(entry?.tokens_1h ?? c.tokens_total ?? 0),
      idle: false,
    });
  }
  for (const [name, live] of state.liveClients.entries()) {
    const entry = keyMap.get(name) || null;
    const scope = entry?.scope ?? null;
    if (map.has(name)) {
      const existing = map.get(name);
      if (live.last_seen && (!existing.last_seen || Date.parse(live.last_seen) > Date.parse(existing.last_seen))) {
        existing.last_seen = live.last_seen;
        existing.last_model = live.last_model || existing.last_model;
        existing.last_account = live.last_account || existing.last_account;
      }
      existing.requests_1h = Math.max(existing.requests_1h, live.requests_total || 0);
    } else {
      map.set(name, {
        client_name: name,
        scope,
        scope_summary: live.scope_summary || formatScopeSummary(scope),
        restricted: Boolean(live.restricted) || (scope != null && !isUnrestrictedScope(scope)),
        paused: Boolean(entry?.paused ?? scope?.paused),
        background: Boolean(entry?.background ?? scope?.background),
        max_requests_per_hour: entry?.max_requests_per_hour ?? scope?.max_requests_per_hour ?? null,
        last_seen: live.last_seen ?? null,
        last_model: live.last_model ?? null,
        last_account: live.last_account ?? null,
        requests_total: live.requests_total || 1,
        requests_1h: live.requests_total || 1,
        tokens_1h: Number(entry?.tokens_1h ?? 0),
        idle: false,
      });
    }
  }
  for (const entry of state.keys) {
    const name = String(entry?.name || "");
    if (!name || map.has(name)) continue;
    const scope = entry.scope || null;
    const req1h = Number(entry.requests_1h ?? 0);
    map.set(name, {
      client_name: name,
      scope,
      scope_summary: formatScopeSummary(scope),
      restricted: !isUnrestrictedScope(scope),
      paused: Boolean(entry.paused ?? scope?.paused),
      background: Boolean(entry.background ?? scope?.background),
      max_requests_per_hour: entry.max_requests_per_hour ?? scope?.max_requests_per_hour ?? null,
      last_seen: null,
      last_model: null,
      last_account: null,
      requests_total: req1h,
      requests_1h: req1h,
      tokens_1h: Number(entry.tokens_1h ?? 0),
      idle: req1h === 0,
    });
  }
  return [...map.values()].sort((a, b) => {
    const aAct = a.idle ? 0 : 1;
    const bAct = b.idle ? 0 : 1;
    return bAct - aAct || (b.requests_1h || 0) - (a.requests_1h || 0) || a.client_name.localeCompare(b.client_name);
  });
}

// ---------------------------------------------------------------- masthead & banners

const MARK_ANGLES = [-60, -30, 0, 30, 60];
let lastBrandDetent = -1;

function renderBrandMark(activeIdx = 1) {
  const mark = $("mark");
  if (!mark || lastBrandDetent === activeIdx) return;
  lastBrandDetent = activeIdx;
  const deg = MARK_ANGLES[activeIdx % MARK_ANGLES.length];
  const gapDeg = 19.5;
  const r = 20;
  const polar = (d) => {
    const rad = (d * Math.PI) / 180;
    return [32 + r * Math.cos(rad), 32 + r * Math.sin(rad)];
  };
  const [x0, y0] = polar(deg + gapDeg);
  const [x1, y1] = polar(deg - gapDeg);
  const teeth = MARK_ANGLES.map((a, i) =>
    i === activeIdx
      ? ""
      : `<rect x="52.8" y="28.9" width="7.4" height="6.2" fill="currentColor" transform="rotate(${a} 32 32)"/>`,
  ).join("");
  mark.innerHTML = `${teeth}<path d="M${x0.toFixed(2)} ${y0.toFixed(2)} A20 20 0 1 1 ${x1.toFixed(2)} ${y1.toFixed(2)}" stroke="currentColor" stroke-width="6" stroke-linecap="butt"/><g transform="rotate(${deg} 32 32)" fill="var(--copper)"><path d="M36.8 28.9 H48.4 V35.1 H36.8 Z"/><path d="M51.6 28.9 H60.2 V35.1 H51.6 Z"/><path fill-rule="evenodd" d="M38.2 32 A6.2 6.2 0 1 0 25.8 32 A6.2 6.2 0 1 0 38.2 32 Z M34.6 32 A2.6 2.6 0 1 1 29.4 32 A2.6 2.6 0 1 1 34.6 32 Z"/></g>`;
}

function renderStatus() {
  const s = state.status || {};
  const role = currentRole();
  const badge = $("role-badge");
  if (badge) {
    badge.dataset.role = role;
    badge.className = `badge ${role === "primary" ? "primary" : role === "standalone" ? "standalone" : "standby"}`;
    badge.textContent = role === "unknown" ? "—" : role.toUpperCase();
  }
  const pt = $("passthrough-badge");
  if (pt) pt.hidden = !s.passthrough;

  const nodeId = s.node_id ?? s.node?.id ?? "";
  $("node-id").textContent = nodeId || "—";
  $("node-ver").textContent = s.version ? ` · v${s.version}` : "";

  // Center-pivot V3 Machined Keyway Detent mark: tooth 2 (-30°) on Primary/Standalone, tooth 4 (+30°) on Standby
  renderBrandMark(role === "standby" ? 3 : 1);

  // Standby read-only banner
  const ro = isStandby();
  const roBanner = $("ro-banner");
  if (roBanner) {
    roBanner.hidden = !ro;
    if (ro) {
      $("ro-self").textContent = nodeId || "standby";
      $("ro-primary").textContent = activePrimaryId() || "primary";
      const openLink = $("ro-open");
      const safePrimary = safeHttpUrl(s.primary_url);
      if (openLink) {
        if (safePrimary) {
          openLink.href = safePrimary;
          openLink.hidden = false;
        } else {
          openLink.hidden = true;
        }
      }
      const promoteBtn = $("ro-promote");
      if (promoteBtn) {
        promoteBtn.disabled = state.busy.has(`transfer:${nodeId}`) || !nodeId;
      }
    }
  }

  // Mirror parity warnings banner
  const mirrorBanner = $("mirror-banner");
  const warnings = Array.isArray(s.mirror_warnings) ? s.mirror_warnings : [];
  if (mirrorBanner) {
    if (warnings.length) {
      mirrorBanner.innerHTML = `<span class="ic" aria-hidden="true">!</span><div class="tx"><b>Mirror parity warning.</b> ${warnings.map((w) => esc(w)).join(" · ")}</div>`;
      mirrorBanner.hidden = false;
    } else {
      mirrorBanner.innerHTML = "";
      mirrorBanner.hidden = true;
    }
  }

  // Global action button visibility & locks
  const loginBtn = $("login-claude-btn");
  if (loginBtn) {
    loginBtn.hidden = !s.oauth_login_enabled;
    lock(loginBtn, ro, "Standby hub is read-only; sign in accounts on the active primary.");
  }
  const addKeyBtn = $("add-api-key-btn");
  if (addKeyBtn) {
    lock(addKeyBtn, ro, "Standby hub is read-only; add API keys on the active primary.");
  }

  const hubs = clusterNodes();
  const hasCluster = (role === "primary" || role === "standby") && hubs.length > 1;
  const drillBtn = $("failover-drill");
  if (drillBtn) {
    lock(
      drillBtn,
      !hasCluster || state.busy.has("drill"),
      !hasCluster ? "Needs a configured standby hub in 05 · HA cluster." : "Failover drill in progress.",
    );
  }
  const fbBtn = $("failback");
  if (fbBtn) {
    lock(
      fbBtn,
      !hasCluster || state.busy.has("failback"),
      !hasCluster ? "Needs a configured standby hub in 05 · HA cluster." : "Failback in progress.",
    );
    $("fb-led").className = `led${hasCluster && role === "standby" ? " copper" : ""}`;
  }

  renderPolicy(s.policy);
  renderOracleRoleTabs();
  renderWake();
}

// ---------------------------------------------------------------- 01 hero: fuel gauge & real micro-charts

function renderGauge(remPct, pacePct, hasData) {
  const g = $("gauge");
  if (!g) return;
  g.innerHTML = "";
  const cx = 140;
  const cy = 126;
  const A0 = 135;
  const SW = 270;
  const P = (r, a) => {
    const t = (a * Math.PI) / 180;
    return [cx + r * Math.cos(t), cy + r * Math.sin(t)];
  };
  const arc = (r, a0, a1) => {
    const [x0, y0] = P(r, a0);
    const [x1, y1] = P(r, a1);
    return `M${x0.toFixed(2)} ${y0.toFixed(2)} A${r} ${r} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
  };
  const defs = svgEl("defs", {}, g);
  const f = svgEl("filter", { id: "gglow", x: "-50%", y: "-50%", width: "200%", height: "200%" }, defs);
  svgEl("feGaussianBlur", { stdDeviation: "2.2", result: "b" }, f);
  const m = svgEl("feMerge", {}, f);
  svgEl("feMergeNode", { in: "b" }, m);
  svgEl("feMergeNode", { in: "SourceGraphic" }, m);

  svgEl(
    "path",
    { d: arc(104, A0 - 2, A0 + SW + 2), fill: "none", stroke: "#0b0e12", "stroke-width": 22, "stroke-linecap": "round" },
    g,
  );
  if (!hasData) {
    svgEl("path", { d: arc(113, A0, A0 + SW), fill: "none", stroke: "#2c333e", "stroke-width": 1, "stroke-dasharray": "3 5" }, g);
    svgEl("path", { d: arc(95, A0, A0 + SW), fill: "none", stroke: "#2c333e", "stroke-width": 1, "stroke-dasharray": "3 5" }, g);
  }
  for (let i = 0; i <= 40; i++) {
    const a = A0 + (SW * i) / 40;
    const major = i % 10 === 0;
    const [x0, y0] = P(119, a);
    const [x1, y1] = P(major ? 126 : 122.5, a);
    svgEl(
      "line",
      {
        x1: x0,
        y1: y0,
        x2: x1,
        y2: y1,
        stroke: hasData ? (major ? "#5a616c" : "#2f3641") : major ? "#3a414c" : "#232a33",
        "stroke-width": major ? 1.4 : 1,
      },
      g,
    );
  }
  [
    ["E", 0],
    ["½", 0.5],
    ["F", 1],
  ].forEach(([txt, v]) => {
    const [x, y] = P(137, A0 + SW * v);
    svgEl("text", { x, y: y + 3.5, "text-anchor": "middle", class: "g-scale" }, g).textContent = txt;
  });

  const N = 54;
  const segW = SW / N;
  const v = hasData ? clamp(remPct / 100, 0, 1) : 0;
  const lit = hasData ? Math.round(N * v) : 0;
  const tone = v < 0.12 ? "#ee6363" : v < 0.28 ? "#eab348" : null;
  for (let i = 0; i < N; i++) {
    const a0 = A0 + i * segW + 0.7;
    const a1 = A0 + (i + 1) * segW - 0.7;
    let stroke = hasData ? "#1b2129" : "#151a21";
    let filt = null;
    if (hasData && i < lit) {
      const hue = i / N;
      stroke = tone || (hue > 0.8 ? "#4fd18b" : `rgba(79,209,139,${(0.62 + hue * 0.38).toFixed(2)})`);
      if (i === lit - 1) filt = "url(#gglow)";
    }
    svgEl("path", { d: arc(104, a0, a1), fill: "none", stroke, "stroke-width": 14, class: "g-seg", filter: filt }, g);
  }

  if (hasData && pacePct != null && Number.isFinite(pacePct)) {
    const pa = A0 + (SW * clamp(pacePct, 0, 100)) / 100;
    const [px0, py0] = P(88, pa);
    const [px1, py1] = P(118, pa);
    svgEl(
      "line",
      { x1: px0, y1: py0, x2: px1, y2: py1, stroke: "#fff", "stroke-width": 2, "stroke-linecap": "round", filter: "url(#gglow)" },
      g,
    );
    const [tx, ty] = P(120, pa);
    const [bl, bly] = P(126, pa - 2.5);
    const [br, bry] = P(126, pa + 2.5);
    svgEl("path", { d: `M${tx} ${ty} L${bl} ${bly} L${br} ${bry} Z`, fill: "#fff" }, g);
    const [lx, ly] = P(78, pa);
    svgEl("text", { x: lx, y: ly + 3, "text-anchor": "middle", class: "g-pace" }, g).textContent = "PACE";
  }

  const big = svgEl("text", { x: cx - 8, y: cy + 14, "text-anchor": "middle", class: "g-big", style: hasData ? "" : "fill:#3a414c" }, g);
  big.textContent = hasData ? String(Math.round(remPct)) : "—";
  const bw = big.getComputedTextLength ? big.getComputedTextLength() : 60;
  svgEl("text", { x: cx - 8 + bw / 2 + 3, y: cy - 8, class: "g-unit" }, g).textContent = "%";

  const sub1 = hasData ? "POOL LEFT" : state.accounts.length ? "NO WEEKLY WINDOW DATA" : "NO ACCOUNTS CONNECTED";
  svgEl("text", { x: cx, y: cy + 36, "text-anchor": "middle", class: "g-lbl", style: hasData ? "" : "fill:var(--amber)" }, g).textContent =
    sub1;

  let sub2 = "GAUGE UNARMED";
  let sub2Color = "var(--faint)";
  if (hasData && pacePct != null) {
    const diff = Math.round(remPct - pacePct);
    sub2 = `${diff >= 0 ? "+" : "−"}${Math.abs(diff)}% ${diff >= 0 ? "AHEAD OF" : "BEHIND"} PACE`;
    sub2Color = diff >= 0 ? "var(--emerald)" : "var(--amber)";
  } else if (hasData) {
    sub2 = "WEEKLY CAPACITY";
    sub2Color = "var(--muted)";
  }
  svgEl(
    "text",
    { x: cx, y: cy + 53, "text-anchor": "middle", class: "g-lbl", style: `fill:${sub2Color};letter-spacing:.12em` },
    g,
  ).textContent = sub2;

  svgEl("circle", { cx, cy, r: 86, fill: "none", stroke: "rgba(255,255,255,.035)", "stroke-dasharray": hasData ? "" : "2 4" }, g);
  g.setAttribute("aria-label", hasData ? `Pool ${Math.round(remPct)}% left` : "Gauge unarmed");
}

function renderTelemetry() {
  const f = state.forecast;
  const t = state.telemetry;
  const now = Date.now();
  const agg = aggregateWeekly(state.accounts, now);

  // Expiry waste banner
  const wasteBox = $("waste-banner");
  const wasteAccounts = Array.isArray(f?.accounts) ? f.accounts.filter((a) => a.expiry_waste_warning) : [];
  if (wasteBox) {
    if (wasteAccounts.length) {
      const draining = state.status?.policy === "drain-expiring";
      const items = wasteAccounts
        .map((a) => {
          const unused = a.projected_unused_at_reset_pct != null ? `${Math.round(a.projected_unused_at_reset_pct)}% unused` : "unused quota";
          const hrs = a.hours_until_reset != null ? ` · ↻ ${duration(a.hours_until_reset * 3600)}` : "";
          return `<span class="mono">${esc(a.label || a.account_id)}</span> (${unused}${hrs})`;
        })
        .join(", ");
      wasteBox.innerHTML = `<div class="waste ${draining ? "ok" : ""}" role="alert"><span class="led ${draining ? "emerald" : "amber"}"></span>
        <span><b>${draining ? "Draining expiring capacity" : "Expiry waste alert"}</b> · ${items}${draining ? " · prioritized until refill" : ""}</span>
        ${draining ? "" : '<button class="btn sm" type="button" id="waste-fix">Switch to Drain expiring</button>'}</div>`;
      const fix = $("waste-fix");
      if (fix) {
        lock(fix, isStandby(), standbyReason());
        fix.addEventListener("click", () => updatePolicy("drain-expiring"));
      }
    } else {
      wasteBox.innerHTML = "";
    }
  }

  // Fuel gauge
  const remPct =
    f?.overall_remaining_pct != null && Number.isFinite(Number(f.overall_remaining_pct))
      ? clamp(Number(f.overall_remaining_pct), 0, 100)
      : agg
        ? agg.remainingPct
        : null;
  const pacePct = agg ? agg.pacePct : null;
  const hasFuel = remPct != null;
  renderGauge(remPct ?? 0, pacePct, hasFuel);

  // Runway & next refill readouts
  const runway = formatRunway(f?.runway_hours);
  $("g-runway").innerHTML = hasFuel ? `${esc(runway.val)}${runway.unit ? `<small>${esc(runway.unit)}</small>` : ""}` : "—";
  const burn = f && Number(f.pool_burn_pct_per_hour) > 0 ? `${Number(f.pool_burn_pct_per_hour).toFixed(2)}%/h burn` : "0%/h burn";
  $("g-runway-s").textContent = hasFuel ? burn : "no burn yet";

  const elapsedSinceFetch = state.forecastFetchedAt ? Math.max(0, (now - state.forecastFetchedAt) / 1000) : 0;
  const refillSecs =
    f?.next_refill_in_secs != null ? Math.max(0, Number(f.next_refill_in_secs) - elapsedSinceFetch) : null;
  const refillGain = f?.next_refill_gain_pct != null ? `+${Math.round(Number(f.next_refill_gain_pct))}%` : null;
  const refillLabel = f?.next_refill_label || f?.next_refill_account || "";
  $("g-refill").innerHTML = refillGain ? `<em>${esc(refillGain)}</em>` : hasFuel ? "—" : "—";
  $("g-refill-s").textContent =
    refillSecs != null
      ? `${refillLabel ? `${refillLabel} · ` : ""}in ${duration(refillSecs)}`
      : "no windows tracked";

  // Header aside
  const totalCap = f?.total_capacity > 0 ? f.total_capacity : agg?.capacity ?? 0;
  const activeCount = state.accounts.filter((a) => a.enabled).length;
  $("hero-aside").innerHTML = hasFuel
    ? `${wasteAccounts.length ? '<span class="pill warn">expiry waste</span>' : ""}<span>capacity-weighted · ${activeCount} accts · pool <b>${capacity(totalCap)}</b></span>`
    : `<span class="pill">unarmed</span><span>${state.accounts.length ? "awaiting first quota header" : "waiting for the first account"}</span>`;

  // 4 Hero Micro-Charts (100% real TelemetrySnapshot data)
  const totals = t?.totals ?? null;
  const reqTotal = Number(totals?.requests_total ?? 0);
  const hasTraffic = reqTotal > 0;

  // 1. Prompt-cache hit + real sparkline
  const hitRate = t?.cache_hit_rate != null && Number.isFinite(Number(t.cache_hit_rate)) ? clamp(Number(t.cache_hit_rate), 0, 1) : null;
  const stHit = $("st-hit");
  stHit.innerHTML = hitRate != null ? `${(hitRate * 100).toFixed(1)}<small>%</small>` : "—";
  stHit.className = `v ${hitRate == null ? "dim" : hitRate >= 0.7 ? "emerald" : "amber"}`;
  $("led-hit").className = `led ${hitRate == null ? "" : hitRate >= 0.7 ? "emerald" : "amber"}`;
  const cacheReads = Number(totals?.cache_read_input_tokens ?? 0);
  const promptTotal =
    Number(totals?.input_tokens ?? 0) + Number(totals?.cache_creation_input_tokens ?? 0) + cacheReads;
  $("st-hit-s").innerHTML = hasTraffic
    ? `<span class="mono">${compactNum(cacheReads)}</span> / <span class="mono">${compactNum(promptTotal)}</span> prompt tok warm`
    : "waiting for traffic";
  drawSpark(Array.isArray(t?.recent_cache_hit_pct) ? t.recent_cache_hit_pct : []);

  // 2. Cache savings + real 24h hourly savings bars
  const savings = Number(totals?.estimated_cache_savings_usd ?? 0);
  const spend = Number(totals?.estimated_api_cost_usd ?? 0);
  const stSave = $("st-save");
  stSave.textContent = totals ? formatUsd(savings) : "—";
  stSave.className = `v ${hasTraffic ? "" : "dim"}`;
  $("led-save").className = `led ${savings > 0 ? "copper" : ""}`;
  $("st-save-s").innerHTML = hasTraffic
    ? `API-equiv <span class="mono">${formatUsd(spend)}</span> · <span class="mono">${fmt(reqTotal)}</span> req`
    : "vs. uncached API price";
  const hourlySavings = Array.isArray(t?.hourly_savings_usd) && t.hourly_savings_usd.length === 24
    ? t.hourly_savings_usd
    : Array(24).fill(0);
  const maxSave = Math.max(0, ...hourlySavings);
  const saveHist = $("savehist");
  saveHist.classList.toggle("off", maxSave <= 0);
  saveHist.innerHTML = hourlySavings
    .map((val, i) => {
      const hPct = maxSave > 0 ? Math.max(val > 0 ? 8 : 0, Math.round((val / maxSave) * 100)) : 0;
      const isNow = i === hourlySavings.length - 1 && val > 0;
      return `<i class="${isNow ? "on" : ""}" style="height:${hPct}%" data-tip="${i === 23 ? "This hour" : `${23 - i}h ago`}: ${formatUsd(val)} saved"></i>`;
    })
    .join("");

  // 3. Median TTFT + real 16-bin histogram
  const p50 = t?.ttft_p50_ms ?? (totals?.ttft_ms_ewma != null ? Math.round(totals.ttft_ms_ewma) : null);
  const p95 = t?.ttft_p95_ms ?? null;
  const p50Parts = formatTtftParts(p50);
  const stTtft = $("st-ttft");
  stTtft.innerHTML = p50Parts ? `${esc(p50Parts.val)}<small>${esc(p50Parts.unit)}</small>` : "—";
  stTtft.className = `v ${p50Parts ? "" : "dim"}`;
  $("led-ttft").className = `led ${p50Parts ? "emerald" : ""}`;
  const primName = activePrimaryId();
  $("st-ttft-s").innerHTML = p50Parts
    ? `p95 <span class="mono">${esc(formatTtftStr(p95))}</span>${primName ? ` · via <span class="mono">${esc(primName)}</span>` : ""}`
    : "p95 — · no samples yet";
  const ttftBins = Array.isArray(t?.ttft_histogram_ms) && t.ttft_histogram_ms.length === 16
    ? t.ttft_histogram_ms
    : Array(16).fill(0);
  const maxBin = Math.max(0, ...ttftBins);
  const p50Bin = p50 != null ? Math.min(15, Math.floor(Number(p50) / 200)) : -1;
  const ttftHist = $("ttfthist");
  ttftHist.classList.toggle("off", maxBin <= 0);
  ttftHist.innerHTML = ttftBins
    .map((count, i) => {
      const hPct = maxBin > 0 ? Math.max(count > 0 ? 10 : 0, Math.round((count / maxBin) * 100)) : 0;
      const loMs = i * 200;
      const rangeLbl = i === 15 ? "3.0s+" : `${(loMs / 1000).toFixed(1)}–${((loMs + 200) / 1000).toFixed(1)}s`;
      return `<i class="${i === p50Bin && count > 0 ? "on" : ""}" style="height:${hPct}%" data-tip="${rangeLbl}: ${count} req"></i>`;
    })
    .join("");

  // 4. Cache busts + real 24h bust heatmap
  const busts = Number(totals?.cache_busts ?? 0);
  const stBust = $("st-bust");
  stBust.textContent = totals ? String(busts) : "—";
  stBust.className = `v ${!totals ? "dim" : busts > 0 ? "amber" : ""}`;
  $("led-bust").className = `led ${!hasTraffic ? "" : busts > 0 ? "amber" : "emerald"}`;
  $("st-bust-s").innerHTML = !hasTraffic
    ? 'no traffic · <span class="mono">24h</span>'
    : busts > 0
      ? `<span class="mono">${busts}</span> mid-TTL account switch${busts === 1 ? "" : "es"}`
      : 'prefix stable · <span class="mono">0</span> mid-TTL switches';
  const hourlyBusts = Array.isArray(t?.hourly_cache_busts) && t.hourly_cache_busts.length === 24
    ? t.hourly_cache_busts
    : Array(24).fill(0);
  const bm = $("bustmap");
  bm.classList.toggle("off", !hasTraffic);
  bm.innerHTML = hourlyBusts
    .map((cnt, i) => {
      const cls = [cnt > 0 ? "bust" : "", hasTraffic && i === 23 ? "now" : ""].filter(Boolean).join(" ");
      const tip = `${i === 23 ? "This hour" : `${23 - i}h ago`}: ${cnt} bust${cnt === 1 ? "" : "s"}`;
      return `<i class="${cls}" data-tip="${tip}"></i>`;
    })
    .join("");

  $("ff-total").textContent = fmt(reqTotal);
}

function drawSpark(samples) {
  const sp = $("spark");
  const loLbl = $("spark-lo");
  if (!sp) return;
  if (!samples || samples.length < 2) {
    sp.innerHTML =
      '<line x1="0" x2="200" y1="31" y2="31" stroke="#2a313c" stroke-dasharray="2 3" vector-effect="non-scaling-stroke"/>';
    if (loLbl) loLbl.textContent = samples?.length === 1 ? "1 sample" : "no samples";
    return;
  }
  const minV = Math.min(...samples);
  const maxV = Math.max(...samples);
  const span = Math.max(4, maxV - minV);
  const lo = clamp(minV - span * 0.15, 0, 96);
  const hi = clamp(maxV + span * 0.15, lo + 4, 100);
  const Y = (v) => (34 - ((clamp(v, lo, hi) - lo) / (hi - lo)) * 30 - 2).toFixed(1);
  const pts = samples.map((v, i) => `${((i / (samples.length - 1)) * 200).toFixed(1)},${Y(v)}`);
  const avg = samples.reduce((s, v) => s + v, 0) / samples.length;
  sp.innerHTML = `<polyline points="0,34 ${pts.join(" ")} 200,34" fill="rgba(79,209,139,.08)" stroke="none"/>
    <polyline points="${pts.join(" ")}" fill="none" stroke="#4fd18b" stroke-width="1.4" vector-effect="non-scaling-stroke"/>
    <line x1="0" x2="200" y1="${Y(avg)}" y2="${Y(avg)}" stroke="rgba(255,255,255,.14)" stroke-dasharray="2 3" vector-effect="non-scaling-stroke"/>`;
  if (loLbl) loLbl.textContent = `last ${samples.length} req`;
}

// ---------------------------------------------------------------- 02 live signal flow (SVG + SSE pulses)

const flowEl = $("flow");
const CW = 176;
const HW = 176;
const AW = 176;
const FH = 404;
const TRAIL = 78;
let FW = 0;
let VIS = null;
let PATHS = { ch: {}, ha: {} };
let NODES = { c: {}, h: {}, a: {}, mirrors: [], geom: null };
let gTrails = null;
let gHeads = null;
let promoEl = null;
let promoRect = null;
let promoTxt = null;
let flowSig = "";
const pulses = [];

const curve = (x1, y1, x2, y2) => {
  const k = (x2 - x1) * 0.5;
  return `M${x1} ${y1} C${x1 + k} ${y1} ${x2 - k} ${y2} ${x2} ${y2}`;
};
const flowWidth = () => (flowEl?.parentElement?.clientWidth < 960 ? 900 : 1200);
const colYs = (n, gap) => {
  const c = 228;
  return Array.from({ length: n }, (_, i) => c + (i - (n - 1) / 2) * gap);
};

function clearPulses() {
  pulses.splice(0).forEach((p) => {
    p.g.remove();
    p.head.remove();
  });
}

function flowModel() {
  const allClients = mergedClients();
  const active = allClients.filter((c) => !c.idle).slice(0, 4);
  const shown = active.length ? active : allClients.slice(0, 4);
  const rest = allClients.filter((c) => !shown.includes(c));
  const clients = shown.map((c) => ({ id: c.client_name, client: c }));
  if (rest.length) clients.push({ id: "__idle", idle: true, names: rest.map((c) => c.client_name) });
  if (!allClients.length) clients.push({ id: "__none", ghost: true });

  const allHubs = clusterNodes();
  const primId = activePrimaryId();
  let hubs;
  if (allHubs.length > 2) {
    const prim = allHubs.find((h) => String(h.id) === primId) || allHubs[0];
    const others = allHubs.filter((h) => h !== prim);
    const pick = [prim, others[0]].filter(Boolean);
    const hidden = others.slice(1);
    hubs = [...pick.map((h) => ({ id: String(h.id), hub: h })), { id: "__more", more: true, list: hidden }];
  } else {
    hubs = allHubs.map((h) => ({ id: String(h.id), hub: h }));
    if (allHubs.length === 1) hubs.push({ id: "__addsb", ghost: true });
    if (allHubs.length === 0) hubs.push({ id: "hub", hub: { id: "hub", role: "unknown", reachable: true } });
  }

  const sortedAccts = [...state.accounts].sort((x, y) => y.priority - x.priority || x.label.localeCompare(y.label));
  let accts = sortedAccts.map((a) => ({ id: a.id, acct: a }));
  if (accts.length > 5) {
    const hid = accts.slice(4);
    accts = [...accts.slice(0, 4), { id: "__amore", more: true, list: hid.map((x) => x.acct) }];
  }
  if (!accts.length) accts.push({ id: "__noacct", ghost: true });
  return { clients, hubs, accts, allClients, allHubs };
}

function buildFlow(force = false) {
  if (!flowEl) return;
  const W = flowWidth();
  const m = flowModel();
  const sig = `${W}|${m.clients.map((c) => c.id).join(",")}|${m.hubs.map((h) => h.id).join(",")}|${m.accts.map((a) => a.id).join(",")}`;
  if (!force && sig === flowSig) {
    renderFlowNodes();
    renderBuses();
    return;
  }
  flowSig = sig;
  clearPulses();
  FW = W;
  VIS = m;
  const CX0 = W === 1200 ? 40 : 18;
  const HX0 = (W - HW) / 2;
  const AX0 = W - CX0 - AW;

  flowEl.innerHTML = "";
  flowEl.setAttribute("viewBox", `0 0 ${W} ${FH}`);
  flowEl.classList.toggle("narrow", W < 1200);

  const defs = svgEl("defs", {}, flowEl);
  const glow = svgEl("filter", { id: "tglow", x: "-20%", y: "-20%", width: "140%", height: "140%" }, defs);
  svgEl("feGaussianBlur", { stdDeviation: "3" }, glow);
  const hglow = svgEl("filter", { id: "hglow", x: "-200%", y: "-200%", width: "500%", height: "500%" }, defs);
  svgEl("feGaussianBlur", { stdDeviation: "2.6", result: "b" }, hglow);
  const hm = svgEl("feMerge", {}, hglow);
  ["b", "b", "SourceGraphic"].forEach((x) => svgEl("feMergeNode", { in: x }, hm));
  const pat = svgEl("pattern", { id: "dots", width: 16, height: 16, patternUnits: "userSpaceOnUse" }, defs);
  svgEl("circle", { cx: 1, cy: 1, r: 0.8, fill: "rgba(255,255,255,.045)" }, pat);
  svgEl("rect", { x: 0, y: 0, width: W, height: FH, fill: "url(#dots)" }, flowEl);

  const nKeys = m.allClients.length;
  const nAct = m.allClients.filter((c) => !c.idle).length;
  const nSb = Math.max(0, m.allHubs.length - 1);
  const provs = new Set(state.accounts.map((a) => a.provider)).size;
  const gCols = svgEl("g", {}, flowEl);
  [
    ["CLIENT KEYS", CX0, nKeys ? `${nKeys} keys · ${nAct} active` : "none minted"],
    ["HA CLUSTER", HX0, nSb === 0 ? "standalone · no failover" : nSb === 1 ? "primary + hot standby" : `primary + ${nSb} standbys`],
    ["POOLED ACCOUNTS", AX0, state.accounts.length ? `${provs} provider${provs === 1 ? "" : "s"} · ${state.accounts.length} accts` : "none connected"],
  ].forEach(([t, x, s]) => {
    svgEl("text", { x, y: 24, class: "colhead" }, gCols).textContent = t;
    svgEl("text", { x, y: 38, class: "colsub" }, gCols).textContent = s;
  });

  if (!nKeys || !state.accounts.length) {
    svgEl("text", { x: W / 2, y: FH - 6, "text-anchor": "middle", class: "listen" }, gCols).textContent =
      "LISTENING · WAITING FOR FIRST TRAFFIC";
  }

  const gBeds = svgEl("g", {}, flowEl);
  const gBus = svgEl("g", {}, flowEl);
  const gCarrier = svgEl("g", {}, flowEl);
  gTrails = svgEl("g", {}, flowEl);
  const gNodes = svgEl("g", {}, flowEl);
  gHeads = svgEl("g", {}, flowEl);
  const gPromo = svgEl("g", {}, flowEl);

  const cGap = m.clients.length >= 5 ? 66 : 78;
  const hGap = m.hubs.length >= 3 ? 100 : 122;
  const aGap = m.accts.length >= 5 ? 66 : 84;
  const cy = colYs(m.clients.length, cGap);
  const hy = colYs(m.hubs.length, hGap);
  const ay = colYs(m.accts.length, aGap);
  m.clients.forEach((c, i) => { c.y = cy[i]; });
  m.hubs.forEach((h, i) => { h.y = hy[i]; });
  m.accts.forEach((a, i) => { a.y = ay[i]; });

  PATHS = { ch: {}, ha: {}, chFlow: {}, haFlow: {} };
  const realHubs = m.hubs.filter((h) => !h.ghost);
  for (const c of m.clients) {
    PATHS.ch[c.id] = {};
    PATHS.chFlow[c.id] = {};
    for (const h of realHubs) {
      const d = curve(CX0 + CW, c.y, HX0, h.y + (c.y - 228) * 0.08);
      svgEl("path", { d, class: "bed" }, gBeds);
      PATHS.ch[c.id][h.id] = svgEl("path", { d, class: "bus" }, gBus);
      PATHS.chFlow[c.id][h.id] = svgEl("path", { d, class: "bus-flow", style: "display:none" }, gCarrier);
    }
  }
  for (const h of realHubs) {
    if (h.more) continue;
    PATHS.ha[h.id] = {};
    PATHS.haFlow[h.id] = {};
    for (const a of m.accts) {
      const d = curve(HX0 + HW, h.y + (a.y - 228) * 0.09, AX0, a.y);
      svgEl("path", { d, class: "bed" }, gBeds);
      PATHS.ha[h.id][a.id] = svgEl("path", { d, class: "bus" }, gBus);
      PATHS.haFlow[h.id][a.id] = svgEl("path", { d, class: "bus-flow", style: "display:none" }, gCarrier);
    }
  }

  NODES = { c: {}, h: {}, a: {}, mirrors: [], geom: { CX0, HX0, AX0 } };
  for (let i = 0; i < m.hubs.length - 1; i++) {
    const A = m.hubs[i];
    const B = m.hubs[i + 1];
    const hA = A.more || A.ghost ? 25 : 35;
    const hB = B.more || B.ghost ? 25 : 35;
    const d = `M${HX0 + HW / 2} ${A.y + hA} L${HX0 + HW / 2} ${B.y - hB}`;
    if (B.ghost) {
      svgEl("path", { d, class: "bus ghost" }, gBus);
      continue;
    }
    const p = svgEl("path", { d, class: "mirror" }, gBus);
    NODES.mirrors.push({ p, A, B, i });
    if (i === 0) {
      svgEl("text", { x: HX0 + HW / 2 + 10, y: (A.y + hA + B.y - hB) / 2 + 3, class: "colsub", style: "fill:#5a616c" }, gBus).textContent =
        "mirror";
    }
  }

  function nodeBox(x, y, w, h, cls) {
    const g = svgEl("g", { class: `node ${cls}` }, gNodes);
    svgEl("rect", { x, y: y - h / 2, width: w, height: h, rx: 7, class: "body" }, g);
    svgEl("rect", { x: x + 0.5, y: y - h / 2 + 0.5, width: w - 1, height: h - 1, rx: 6.5, class: "inner" }, g);
    return g;
  }

  function svgLamp(g, x, y, color) {
    const halo = svgEl("circle", { cx: x, cy: y, r: 9, fill: color, opacity: 0 }, g);
    const l = svgEl("circle", { cx: x, cy: y, r: 3.6, fill: color, class: "lamp" }, g);
    return { halo, l };
  }

  const ch = m.clients.length >= 5 ? 48 : 52;
  for (const c of m.clients) {
    const cls = c.ghost ? "client ghost click" : c.idle ? "client dim" : "client click";
    const g = nodeBox(CX0, c.y, CW, ch, cls);
    const lp = svgLamp(g, CX0 + 18, c.y - 4, c.ghost || c.idle ? "#3a414c" : "#4fd18b");
    const nm = svgEl("text", { x: CX0 + 32, y: c.y - 2, class: "nm" }, g);
    const sb = svgEl("text", { x: CX0 + 32, y: c.y + 14, class: "sb" }, g);
    let ct = null;
    if (c.ghost) {
      nm.textContent = "no client keys";
      sb.textContent = "keys mint <name>";
      g.addEventListener("click", () => $("keys-list")?.scrollIntoView({ behavior: "smooth", block: "center" }));
    } else if (c.idle) {
      nm.textContent = `+${c.names.length} idle`;
      sb.textContent = truncate(c.names.slice(0, 2).join(", ") + (c.names.length > 2 ? ", …" : ""), 22);
    } else {
      nm.textContent = truncate(c.id, 13);
      const badge = compactScopeBadge(c.client.scope);
      sb.textContent = truncate(
        c.client.background
          ? `[BG] ${c.client.max_requests_per_hour ? `${c.client.max_requests_per_hour}/h` : badge.label}`
          : `[${badge.label}]`,
        20,
      );
      ct = svgEl("text", { x: CX0 + CW - 12, y: c.y - 2, "text-anchor": "end", class: "ct" }, g);
      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        state.selectedClient = state.selectedClient === c.id ? null : c.id;
        renderFlowNodes();
        renderBuses();
      });
    }
    svgEl("circle", { cx: CX0 + CW, cy: c.y, r: 2.8, class: "port" }, g);
    NODES.c[c.id] = { g, ...lp, ct, c };
  }

  for (const h of m.hubs) {
    if (h.ghost) {
      const g = nodeBox(HX0 + 14, h.y, HW - 28, 46, "hub ghost click");
      svgEl("text", { x: HX0 + HW / 2, y: h.y - 2, "text-anchor": "middle", class: "nm", style: "font-size:12px" }, g).textContent =
        "+ add hot standby";
      svgEl("text", { x: HX0 + HW / 2, y: h.y + 13, "text-anchor": "middle", class: "sb" }, g).textContent = "switchgear peer init";
      g.addEventListener("click", () => {
        const d = $("addsb-details");
        if (d) d.open = true;
        $("cluster")?.scrollIntoView({ behavior: "smooth", block: "center" });
      });
      NODES.h[h.id] = { g };
      continue;
    }
    const hh = h.more ? 52 : 72;
    const g = nodeBox(HX0, h.y, HW, hh, "hub");
    const lp = svgLamp(g, HX0 + 18, h.more ? h.y - 4 : h.y - 17, "#d9844b");
    const nm = svgEl("text", { x: HX0 + 32, y: h.more ? h.y - 2 : h.y - 13, class: "nm" }, g);
    const top = h.y - hh / 2;
    const tagbox = svgEl(
      "rect",
      { x: HX0 + HW - 70, y: top - 7.5, width: 60, height: 15, rx: 3, fill: "#0f1216", "stroke-width": 1, style: h.more ? "display:none" : "" },
      g,
    );
    const tag = svgEl("text", { x: HX0 + HW - 40, y: top + 3, "text-anchor": "middle", class: "tag", style: h.more ? "display:none" : "" }, g);
    const s1 = svgEl("text", { x: h.more ? HX0 + 32 : HX0 + 14, y: h.more ? h.y + 14 : h.y + 9, class: "sb" }, g);
    const s2 = h.more ? null : svgEl("text", { x: HX0 + 14, y: h.y + 25, class: "sb" }, g);
    const sonar = svgEl("circle", { cx: HX0 + 18, cy: h.more ? h.y - 4 : h.y - 17, r: 4, class: "sonar", style: "display:none" }, g);
    svgEl("circle", { cx: HX0, cy: h.y, r: 2.8, class: "port" }, g);
    if (!h.more) svgEl("circle", { cx: HX0 + HW, cy: h.y, r: 2.8, class: "port" }, g);
    NODES.h[h.id] = { g, ...lp, nm, tagbox, tag, s1, s2, sonar, h };
  }

  for (const a of m.accts) {
    if (a.ghost) {
      const g = nodeBox(AX0, a.y, AW, 54, "acct-n ghost click");
      svgEl("text", { x: AX0 + AW / 2, y: a.y - 2, "text-anchor": "middle", class: "nm", style: "font-size:12px" }, g).textContent =
        "no accounts";
      svgEl("text", { x: AX0 + AW / 2, y: a.y + 14, "text-anchor": "middle", class: "sb" }, g).textContent = "+ add API key · login";
      svgEl("circle", { cx: AX0, cy: a.y, r: 2.8, class: "port" }, g);
      g.addEventListener("click", () => openApiKeyDialog("anthropic"));
      NODES.a[a.id] = { g };
      continue;
    }
    const g = nodeBox(AX0, a.y, AW, a.more ? 48 : 54, "acct-n");
    const lp = svgLamp(g, AX0 + 18, a.y - 4, "#2a313c");
    const nm = svgEl("text", { x: AX0 + 32, y: a.y - 2, class: "nm" }, g);
    const sb = svgEl("text", { x: AX0 + 32, y: a.y + 13, class: "sb" }, g);
    const ct = svgEl("text", { x: AX0 + AW - 12, y: a.y - 2, "text-anchor": "end", class: "ct" }, g);
    let fill = null;
    let tick = null;
    if (!a.more) {
      svgEl("rect", { x: AX0 + 12, y: a.y + 20, width: AW - 24, height: 2, rx: 1, fill: "#0b0e12" }, g);
      fill = svgEl("rect", { x: AX0 + 12, y: a.y + 20, width: 0, height: 2, rx: 1, opacity: 0.78 }, g);
      tick = svgEl("rect", { x: AX0 + 12, y: a.y + 17, width: 1.5, height: 8, fill: "#fff", opacity: 0.85 }, g);
    }
    svgEl("circle", { cx: AX0, cy: a.y, r: 2.8, class: "port" }, g);
    NODES.a[a.id] = { g, ...lp, nm, sb, ct, fill, tick, a, x0: AX0 + 12, w: AW - 24 };
  }

  promoEl = svgEl("g", { class: "promo" }, gPromo);
  promoRect = svgEl("rect", { width: 150, height: 20, rx: 4, fill: "#1c1510", stroke: "#d9844b", "stroke-width": 1 }, promoEl);
  promoTxt = svgEl("text", { fill: "#d9844b", "text-anchor": "middle" }, promoEl);

  flowEl.onclick = () => {
    if (state.selectedClient) {
      state.selectedClient = null;
      renderFlowNodes();
      renderBuses();
    }
  };

  renderFlowNodes();
  renderBuses();
}

const MODE_STYLE = {
  primary: { tag: "PRIMARY", color: "#d9844b" },
  standby: { tag: "STANDBY", color: "#7f8792" },
  standalone: { tag: "STANDALONE", color: "#4fd18b" },
  offline: { tag: "OFFLINE", color: "#ee6363" },
  unknown: { tag: "HUB", color: "#7f8792" },
};

function renderFlowNodes() {
  if (!VIS) return;
  const now = Date.now();
  const primId = activePrimaryId();
  const warnings = Array.isArray(state.status?.mirror_warnings) ? state.status.mirror_warnings : [];
  const focusClient = state.selectedClient
    ? VIS.allClients.find((c) => c.client_name === state.selectedClient) || null
    : null;

  for (const h of VIS.hubs) {
    const n = NODES.h[h.id];
    if (!n || !n.tag) continue;
    if (h.more) {
      const bad = h.list.some((x) => x.reachable === false);
      n.nm.textContent = `+${h.list.length} standbys`;
      n.s1.textContent = truncate(h.list.map((x) => x.id).join(" · "), 22);
      n.s1.style.fill = bad ? "#ee6363" : "";
      const st = MODE_STYLE[bad ? "offline" : "standby"];
      n.tag.textContent = st.tag;
      n.tag.setAttribute("fill", st.color);
      n.tagbox.setAttribute("stroke", st.color);
      n.tagbox.setAttribute("stroke-opacity", 0.6);
      n.l.setAttribute("fill", bad ? "#ee6363" : "#4fd18b");
      n.g.classList.toggle("warn", bad);
      continue;
    }
    const hub = h.hub;
    const role = String(hub.role || "unknown").toLowerCase();
    const m = hub.reachable === false ? "offline" : MODE_STYLE[role] ? role : "unknown";
    const st = MODE_STYLE[m];
    n.nm.textContent = truncate(hub.id, 13);
    n.g.classList.toggle("primary", m === "primary" || m === "standalone");
    n.g.classList.toggle("warn", m === "offline" || (m === "primary" && warnings.length > 0));
    n.tag.textContent = st.tag;
    n.tag.setAttribute("fill", st.color);
    n.tagbox.setAttribute("stroke", st.color);
    n.tagbox.setAttribute("stroke-opacity", 0.6);
    const tw = st.tag.length * 6.4 + 12;
    const tx = NODES.geom.HX0 + HW - 10 - tw;
    n.tagbox.setAttribute("width", tw);
    n.tagbox.setAttribute("x", tx);
    n.tag.setAttribute("x", tx + tw / 2);
    n.l.setAttribute("fill", m === "standby" ? "#4fd18b" : st.color);
    const quiet = !state.accounts.length || state.arrivals.length === 0;
    n.sonar.style.display = (m === "standalone" || m === "primary") && quiet ? "" : "none";
    n.sonar.setAttribute("stroke", st.color);

    const genStr = hub.generation != null ? `g${hub.generation}:${hub.seq ?? 0}` : "—";
    if (m === "primary") {
      n.s1.textContent = `gen:seq ${genStr.replace(/^g/, "")}`;
      n.s2.textContent = warnings.length ? `⚠ ${warnings.length} parity warning` : "mirror parity ✓";
    } else if (m === "standalone") {
      n.s1.textContent = `gen:seq ${genStr.replace(/^g/, "")}`;
      n.s2.textContent = "single-node hub";
    } else if (m === "offline") {
      n.s1.textContent = "unreachable";
      n.s2.textContent = genStr;
    } else {
      const lag = hub.sync_lag_ms != null ? `lag ${hub.sync_lag_ms}ms` : hub.rtt_ms != null ? `rtt ${hub.rtt_ms}ms` : "hot standby";
      n.s1.textContent = lag;
      n.s2.textContent = genStr;
    }
  }

  for (const a of VIS.accts) {
    const n = NODES.a[a.id];
    if (!n || !n.nm) continue;
    if (a.more) {
      n.nm.textContent = `+${a.list.length} more`;
      n.sb.textContent = truncate(a.list.map((x) => x.label).slice(0, 2).join(", "), 22);
      const sumReq = a.list.reduce((s, x) => s + Number(telemetryAccountById(x.id)?.metrics?.requests_total ?? 0), 0);
      n.ct.textContent = sumReq ? fmt(sumReq) : "";
      continue;
    }
    const A = a.acct;
    const ov = overrideInfo(A, now);
    const paused = ov?.kind === "pause";
    const left = accountBindingPct(A, now);
    const w7 = windowInfo(A.weekly, now);
    const tel = telemetryAccountById(A.id);
    const reqs = Number(tel?.metrics?.requests_total ?? 0);
    const allowed = !focusClient || clientAllowsAccount(focusClient, A);

    n.nm.textContent = truncate(A.label, 12);
    n.sb.textContent = !A.enabled
      ? "disabled"
      : paused
        ? `paused ${duration(ov.secsLeft)}`
        : `${capacity(A.capacity)}${left != null ? ` · ${left}% left` : ""}${ov?.kind === "pin" ? " · pin" : ""}`;
    n.ct.textContent = reqs > 0 ? fmt(reqs) : "";
    n.g.classList.toggle("paused", paused);
    n.g.classList.toggle("dim", !A.enabled || !allowed);
    if (n.fill && n.tick) {
      if (left != null) {
        n.fill.setAttribute("width", (n.w * left) / 100);
        n.fill.setAttribute("fill", A.provider === "openai" ? "#d9844b" : "#4fd18b");
      } else {
        n.fill.setAttribute("width", 0);
      }
      if (w7?.expectedRemaining != null) {
        n.tick.style.display = "";
        n.tick.setAttribute("x", n.x0 + n.w * w7.expectedRemaining - 0.75);
      } else {
        n.tick.style.display = "none";
      }
    }
  }

  for (const c of VIS.clients) {
    const n = NODES.c[c.id];
    if (!n || !c.client) continue;
    const isSel = state.selectedClient === c.id;
    const dim = Boolean(focusClient && !isSel);
    n.g.classList.toggle("paused", Boolean(c.client.paused));
    n.g.classList.toggle("selected", isSel);
    n.g.classList.toggle("dim", dim);
    n.l.setAttribute("fill", c.client.paused ? "#ee6363" : c.client.idle ? "#3a414c" : "#4fd18b");
    if (n.ct) n.ct.textContent = c.client.paused ? "off" : c.client.requests_1h ? fmt(c.client.requests_1h) : "—";
  }

  for (const mr of NODES.mirrors) {
    const bad =
      warnings.length > 0 ||
      (mr.B.hub && mr.B.hub.reachable === false) ||
      (mr.B.more && mr.B.list.some((x) => x.reachable === false));
    mr.p.classList.toggle("warn", bad);
    const pi = VIS.hubs.findIndex((h) => h.id === primId);
    mr.p.classList.toggle("rev", pi > mr.i);
  }

  const s = state.status;
  $("ff-mirror").textContent =
    VIS.allHubs.length > 1
      ? s?.generation != null
        ? `gen:seq ${s.generation}:${s.seq ?? 0}`
        : "synced"
      : "n/a · standalone";
}

function renderBuses() {
  if (!VIS) return;
  const primId = activePrimaryId();
  const now = Date.now();
  const focusClient = state.selectedClient
    ? VIS.allClients.find((c) => c.client_name === state.selectedClient) || null
    : null;

  const activeClients = new Set();
  const activeAccts = new Set();
  const streamingClients = new Set();
  const streamingAccts = new Set();
  for (const f of state.inFlight.values()) {
    if (f.clientName) streamingClients.add(f.clientName);
    if (f.accountId) streamingAccts.add(f.accountId);
  }
  for (const c of VIS.clients) {
    if (c.client && !c.client.idle && !c.client.paused) activeClients.add(c.id);
  }
  for (const a of state.accounts) {
    const tel = telemetryAccountById(a.id);
    if (Number(tel?.metrics?.requests_total ?? 0) > 0 || state.lastFlow?.account_id === a.id) {
      activeAccts.add(a.id);
    }
  }

  for (const c of VIS.clients) {
    for (const hid in PATHS.ch[c.id]) {
      const live = hid === primId;
      const isStream = live && streamingClients.has(c.id);
      const isEnergized = live && activeClients.has(c.id) && (!focusClient || focusClient.client_name === c.id);
      let cls;
      if (focusClient) {
        cls = c.id === focusClient.client_name && live ? "focus" : "off";
      } else {
        cls = c.ghost
          ? "ghost"
          : c.idle
            ? live
              ? "idle"
              : "off"
            : c.client?.paused
              ? "paused"
              : isStream || isEnergized
                ? "energized"
                : live
                  ? "live"
                  : "standby";
      }
      PATHS.ch[c.id][hid].setAttribute("class", `bus ${cls}`);
      const cf = PATHS.chFlow?.[c.id]?.[hid];
      if (cf) {
        if (isStream || isEnergized) {
          cf.style.display = "";
          cf.setAttribute("class", `bus-flow${isStream ? " streaming" : " copper"}`);
        } else {
          cf.style.display = "none";
        }
      }
    }
  }

  for (const hid in PATHS.ha) {
    for (const aid in PATHS.ha[hid]) {
      const a = state.accounts.find((x) => x.id === aid);
      const ov = a ? overrideInfo(a, now) : null;
      const routable = !a || (a.enabled && ov?.kind !== "pause");
      const live = hid === primId;
      const isStream = live && routable && streamingAccts.has(aid);
      const isEnergized = live && routable && activeAccts.has(aid) && (!focusClient || (a && clientAllowsAccount(focusClient, a)));
      let cls;
      if (aid === "__noacct") cls = "ghost";
      else if (focusClient) {
        cls = live && a && routable && clientAllowsAccount(focusClient, a) ? "focus" : "off";
      } else {
        cls = !routable ? "off" : isStream || isEnergized ? "energized" : live ? "live" : "standby";
      }
      PATHS.ha[hid][aid].setAttribute("class", `bus ${cls}`);
      const af = PATHS.haFlow?.[hid]?.[aid];
      if (af) {
        if (isStream || isEnergized) {
          af.style.display = "";
          const isOpenAI = a?.provider === "openai";
          af.setAttribute("class", `bus-flow${isStream ? " streaming" : isOpenAI ? " copper" : ""}`);
        } else {
          af.style.display = "none";
        }
      }
    }
  }
}

function showPromo(hid, label) {
  if (!VIS || !promoEl) return;
  const v = VIS.hubs.find((h) => h.id === hid) || VIS.hubs.find((h) => h.more && h.list.some((x) => String(x.id) === hid));
  if (!v) return;
  const { HX0 } = NODES.geom;
  const y = v.y - 66 < 46 ? v.y + 44 : v.y - 64;
  promoRect.setAttribute("x", HX0 + HW / 2 - 75);
  promoRect.setAttribute("y", y);
  promoTxt.setAttribute("x", HX0 + HW / 2);
  promoTxt.setAttribute("y", y + 13.5);
  promoTxt.textContent = label;
  promoEl.classList.add("on");
  clearTimeout(showPromo.t);
  showPromo.t = setTimeout(() => promoEl?.classList.remove("on"), 3600);
}

const ease = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const setTrail = (el, s) => {
  el.setAttribute("stroke-dashoffset", (TRAIL - s).toFixed(1));
};

function spawnFlowPulse(ev, { wave = false } = {}) {
  if (!VIS || !gTrails || !gHeads) return;
  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  if (document.hidden || reducedMotion || pulses.length >= 24) return;

  const clientName = String(ev.client_name || "");
  const cNodeId = NODES.c[clientName] ? clientName : NODES.c.__idle ? "__idle" : null;
  const hubId = NODES.h[String(ev.hub_id || "")] ? String(ev.hub_id) : activePrimaryId();
  let acctId = String(ev.account_id || "");
  if (!NODES.a[acctId] && ev.account_label) {
    const found = state.accounts.find((a) => a.label === ev.account_label);
    if (found) acctId = found.id;
  }
  const aNodeId = NODES.a[acctId] ? acctId : NODES.a.__amore ? "__amore" : null;

  const seg1 = cNodeId && hubId ? PATHS.ch[cNodeId]?.[hubId] : null;
  const seg2 = hubId && aNodeId ? PATHS.ha[hubId]?.[aNodeId] : null;
  if (!seg1 || !seg2) return;

  const isBust = Boolean(ev.cache_bust);
  const isWarm = !isBust && (Boolean(ev.via_affinity) || (ev.cache_hit_rate != null && Number(ev.cache_hit_rate) >= 0.5));
  const color = isBust ? "amber" : isWarm ? "emerald" : "copper";

  const L1 = seg1.getTotalLength();
  const L2 = seg2.getTotalLength();
  const dashGap = Math.ceil(L1 + L2 + TRAIL * 3);

  const emitOne = () => {
    if (!gTrails || !gHeads || pulses.length >= 24) return;
    const g = svgEl("g", { class: `pulse ${color}` }, gTrails);
    const mk = (seg, cls, filt) => {
      const p = svgEl("path", { d: seg.getAttribute("d"), class: cls, "stroke-dasharray": `${TRAIL} ${dashGap}`, "stroke-dashoffset": String(TRAIL) }, g);
      if (filt) p.setAttribute("filter", "url(#tglow)");
      return p;
    };
    const p0 = seg1.getPointAtLength(0);
    pulses.push({
      g,
      seg1,
      seg2,
      L1,
      L2,
      aNodeId,
      hubId,
      color,
      g1: mk(seg1, "tglow", true),
      c1: mk(seg1, "tcore", false),
      g2: mk(seg2, "tglow", true),
      c2: mk(seg2, "tcore", false),
      head: svgEl("circle", { cx: p0.x, cy: p0.y, r: 3.6, class: `phead ${color}`, filter: "url(#hglow)" }, gHeads),
      start: performance.now(),
      dur: 1650,
      hubDone: false,
      done: false,
    });
  };

  emitOne();
  if (wave) {
    setTimeout(() => emitOne(), 320);
  }

  const cn = NODES.c[cNodeId];
  if (cn?.halo) flashAnim(cn.halo, [{ opacity: 0.6 }, { opacity: 0 }], 550);
}

function animatePulses(now) {
  for (let i = pulses.length - 1; i >= 0; i--) {
    const p = pulses[i];
    const t = (now - p.start) / p.dur;
    if (t >= 1.06) {
      p.g.remove();
      p.head.remove();
      pulses.splice(i, 1);
      continue;
    }
    const tt = Math.min(1, t);
    const total = p.L1 + p.L2;
    const s = ease(tt) * total + (t > 1 ? (t - 1) * 1400 : 0);
    setTrail(p.g1, s);
    setTrail(p.c1, s);
    setTrail(p.g2, s - p.L1);
    setTrail(p.c2, s - p.L1);
    if (t < 1) {
      const pt = s < p.L1 ? p.seg1.getPointAtLength(s) : p.seg2.getPointAtLength(Math.min(p.L2, s - p.L1));
      p.head.setAttribute("cx", pt.x);
      p.head.setAttribute("cy", pt.y);
    } else if (!p.done) {
      p.done = true;
      p.head.setAttribute("opacity", 0);
      // Light ONLY the Section 02 SVG account node lamp on delivery (never Section 03 rows).
      const an = NODES.a[p.aNodeId];
      if (an?.l && an?.halo) {
        const col = p.color === "amber" ? "#eab348" : p.color === "copper" ? "#d9844b" : "#4fd18b";
        an.l.setAttribute("fill", col);
        an.halo.setAttribute("fill", col);
        flashAnim(an.halo, [{ opacity: 0.7, r: 5 }, { opacity: 0, r: 14 }], 650);
        clearTimeout(an.t);
        an.t = setTimeout(() => an.l?.setAttribute("fill", "#2a313c"), 420);
      }
    }
    if (!p.hubDone && s >= p.L1) {
      p.hubDone = true;
      const hn = NODES.h[p.hubId];
      if (hn?.halo) flashAnim(hn.halo, [{ opacity: 0.5 }, { opacity: 0 }], 450);
    }
  }
  requestAnimationFrame(animatePulses);
}

// ---------------------------------------------------------------- 03 providers, accounts & CLI sensors

function renderProviderStrip() {
  const strip = $("provider-strip");
  if (!strip) return;
  const now = Date.now();
  const ro = isStandby();

  const byProv = new Map();
  for (const a of state.accounts) {
    if (!byProv.has(a.provider)) byProv.set(a.provider, []);
    byProv.get(a.provider).push(a);
  }

  const chips = PROVIDER_ORDER.map((id) => {
    const meta = PROVIDER_META[id];
    const list = byProv.get(id) || [];
    if (list.length) {
      const pcts = list.map((a) => accountBindingPct(a, now)).filter((v) => v != null);
      const avg = pcts.length ? Math.round(pcts.reduce((s, v) => s + v, 0) / pcts.length) : null;
      const activeCnt = list.filter((a) => a.enabled).length;
      const statStr = avg != null ? `${list.length} · ${avg}%` : `${activeCnt}/${list.length}`;
      return `<button class="pchip" type="button" data-prov="${id}" aria-pressed="${state.providerFilter === id}" data-tip="Filter accounts to ${esc(meta.name)}"><span class="lamp ${meta.tone}" style="color:var(--${meta.tone})"></span>${esc(meta.name)}<span class="n">${statStr}</span></button>`;
    }
    return `<button class="pchip off" type="button" data-prov="${id}" data-add="1" data-tip="Add a ${esc(meta.name)} API key">+ ${esc(meta.name)}</button>`;
  });

  const agy = (Array.isArray(state.sensors) ? state.sensors : []).find(
    (s) => s && String(s.id || "").toLowerCase() === "antigravity",
  );
  const agyStatus = String(agy?.status || "disabled").toLowerCase();
  const agyMeta =
    agyStatus === "ok" && agy?.overall_remaining_pct != null
      ? `${Math.round(Number(agy.overall_remaining_pct))}% · read-only`
      : agyStatus === "auth_required"
        ? "auth needed"
        : "setup";
  const agyDot = agyStatus === "ok" ? "#a9b1bd" : agyStatus === "auth_required" ? "#eab348" : "#2a313c";
  chips.push(
    `<button class="pchip sensor" type="button" id="chip-agy" data-tip="Google Antigravity read-only CLI usage sensor (agy -p &quot;/usage&quot;). Click for setup info."><span class="lamp" style="background:${agyDot}"></span>Antigravity CLI<span class="n">${esc(agyMeta)}</span></button>`,
  );

  strip.innerHTML = chips.join("");
  strip.querySelectorAll(".pchip[data-add]").forEach((b) => lock(b, ro, "Standby hub is read-only; add API keys on the active primary."));
}

function accountRowHTML(a, now) {
  const st = accountStatus(a, now);
  const ov = overrideInfo(a, now);
  const tel = telemetryAccountById(a.id);
  const w7 = windowInfo(a.weekly, now);
  const w5 = windowInfo(a.session, now);
  const left = accountBindingPct(a, now);
  const sur = w7?.surplus ?? null;
  const paused = ov?.kind === "pause";
  const lampTone =
    !a.enabled
      ? ""
      : st === "cooldown" || paused
        ? "amber"
        : left != null && left <= 12
          ? "red"
          : sur != null && sur < -0.05
            ? "amber"
            : a.provider === "openai"
              ? "copper"
              : "emerald";

  const chips = [];
  if (a.authType === "api_key") {
    chips.push('<span class="pill" data-tip="Official provider API key account">API Key</span>');
  }
  if (a.baseUrl) {
    const host = formatBaseUrlHost(a.baseUrl);
    if (host) chips.push(`<span class="pill" data-tip="Custom upstream base URL: ${esc(a.baseUrl)}">${esc(host)}</span>`);
  }
  const cal = tel?.calibration;
  if (cal?.observed_weight != null && Number(cal.confidence_ticks ?? 0) >= 1) {
    const ticks = Number(cal.confidence_ticks);
    chips.push(
      `<span class="pill" data-tip="Empirical observed capacity (${ticks} ${ticks === 1 ? "tick" : "ticks"})">obs ${capacity(cal.observed_weight)}</span>`,
    );
  }
  for (const tag of a.tags) {
    chips.push(`<span class="pill tag" data-tip="Account tag (scoped client keys can match it)">${esc(tag)}</span>`);
  }
  if (tel?.cache_hit_rate != null && Number.isFinite(Number(tel.cache_hit_rate))) {
    const rate = clamp(Number(tel.cache_hit_rate), 0, 1);
    chips.push(
      `<span class="pill ${rate >= 0.7 ? "ok" : "warn"}" data-tip="Prompt cache hit rate: ${pct(rate, 1)}">${Math.round(rate * 100)}% cache</span>`,
    );
  }
  chips.push(
    a.allowOverage
      ? '<span class="pill warn" data-tip="May spill into paid overage at 100%">Overage ON</span>'
      : `<span class="pill" data-tip="Overage guard: stops routing here before paid overage">Guard ${Math.round(a.guardPct)}%</span>`,
  );
  if (st === "cooldown") {
    const cdLeft = (Date.parse(a.cooldownUntil) - now) / 1000;
    chips.push(`<span class="pill warn" data-tip="${esc(a.cooldownReason || "In cooldown")}">Cooldown ${duration(cdLeft)}</span>`);
  }
  if (!a.enabled) chips.push('<span class="pill">Disabled</span>');
  if (ov) {
    chips.push(
      `<button class="pill ov ${ov.kind}" type="button" data-clear="${esc(a.id)}" data-tip="Click to clear override (DELETE /route/override/${esc(a.id)})">${ov.kind === "pin" ? "PINNED" : "PAUSED"} ${duration(ov.secsLeft)} <span class="x">×</span></button>`,
    );
  }

  const w7Pct = w7 ? Math.round(w7.remaining * 100) : null;
  const w5Pct = w5 ? Math.round(w5.remaining * 100) : null;
  const w7TipParts = [];
  if (w7Pct != null) {
    w7TipParts.push(`Weekly 7d: ${w7Pct}% left`);
    if (w7.expectedRemaining != null) {
      const paceStr = sur != null && Math.abs(sur) > 0.05 ? ` (${signed(sur)} ${sur > 0 ? "surplus" : "behind"})` : " (on pace)";
      w7TipParts.push(`linear pace ${Math.round(w7.expectedRemaining * 100)}%${paceStr}`);
    }
    if (w7.secsLeft != null) w7TipParts.push(`resets in ${duration(w7.secsLeft)}`);
  } else {
    w7TipParts.push(a.authType === "api_key" ? "API key account (no 7d subscription window)" : "No 7d weekly cap data yet");
  }
  const w7Tip = w7TipParts.join(" · ");

  const w5Tip =
    w5Pct != null
      ? `Session 5h: ${w5Pct}% left${w5.secsLeft != null ? ` · resets in ${duration(w5.secsLeft)}` : ""}`
      : a.authType === "api_key"
        ? "API key account (no 5h session window)"
        : "No 5h session cap reported";

  const w7Bar =
    w7Pct != null
      ? `<div class="burn-fill w7 ${a.provider === "openai" ? "cx" : ""}" style="width:${w7Pct}%"></div>${
          w7.expectedRemaining != null
            ? `<div class="pace" style="left:${(w7.expectedRemaining * 100).toFixed(1)}%"></div>`
            : ""
        }`
      : '<div class="burn-fill na" style="width:100%"></div>';
  const w5Bar =
    w5Pct != null
      ? `<div class="burn-fill h5" style="width:${w5Pct}%"></div>`
      : '<div class="burn-fill na" style="width:100%"></div>';

  const reqs = Number(tel?.metrics?.requests_total ?? 0);
  let primaryRead = '<span style="color:var(--faint)">no cap data</span>';
  let secondaryParts = [];
  if (w7) {
    primaryRead =
      w7.rejected || w7Pct === 0
        ? `<span class="${w7.rejected ? "bad" : "warn"}">exhausted</span>`
        : sur == null
          ? `<span style="color:var(--text-2)">${w7Pct}% left</span>`
          : Math.abs(sur) <= 0.05
            ? '<span style="color:var(--text-2)">on pace</span>'
            : `<span class="${sur > 0 ? "ok" : "warn"}">${signed(sur)} ${sur > 0 ? "surplus" : "behind"}</span>`;
    if (w7.secsLeft != null) secondaryParts.push(`↻ ${duration(w7.secsLeft)}`);
  } else if (w5) {
    primaryRead = `<span style="color:var(--text-2)">5h ${w5Pct}% left</span>`;
    if (w5.secsLeft != null) secondaryParts.push(`↻ ${duration(w5.secsLeft)}`);
  } else if (a.authType === "api_key") {
    primaryRead = '<span style="color:var(--muted)">pay-as-you-go</span>';
  }
  if (reqs > 0) secondaryParts.push(`${fmt(reqs)} req`);
  else if (!secondaryParts.length) secondaryParts.push("idle");

  const cls = [
    "acct",
    !a.enabled ? "disabled" : "",
    left != null && left <= 12 && a.enabled ? "crit" : sur != null && sur < -0.05 && a.enabled ? "caution" : "",
    state.providerFilter && state.providerFilter !== a.provider ? "fade" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return `<div class="${cls}" data-id="${esc(a.id)}">
    <span class="lamp ${lampTone}"></span>
    <div class="a-id">
      <span class="a-name" data-tip="Account ID: ${esc(a.id)}">${esc(a.label)}</span><span class="chip">${capacity(a.capacity)}</span>
      <div class="chips">${chips.join("")}</div>
    </div>
    <div class="bars">
      <span class="bl">7d</span>
      <div class="burn-hit" data-tip="${esc(w7Tip)}"><div class="burn-track">${w7Bar}</div></div>
      <span class="bv${w7Pct == null ? " na" : ""}" data-tip="${esc(w7Tip)}">${w7Pct != null ? `${w7Pct}%` : "—"}</span>
      <span class="bl">5h</span>
      <div class="burn-hit" data-tip="${esc(w5Tip)}"><div class="burn-track thin">${w5Bar}</div></div>
      <span class="bv sub${w5Pct == null ? " na" : ""}" data-tip="${esc(w5Tip)}">${w5Pct != null ? `${w5Pct}%` : "—"}</span>
    </div>
    <div class="a-read">
      <div class="pace-read">${primaryRead}</div>
      <div class="sm">${secondaryParts.join(" · ")}</div>
    </div>
    <button class="more" type="button" aria-haspopup="menu" aria-expanded="false" aria-label="Actions for ${esc(a.label)}" data-menu="${esc(a.id)}">⋯</button>
  </div>`;
}

function renderBoard() {
  renderProviderStrip();
  const board = $("board");
  const foot = $("acct-foot");
  const note = $("board-note");
  if (!board) return;
  const now = Date.now();
  const ro = isStandby();

  if (!state.accounts.length) {
    if (foot) foot.hidden = true;
    if (note) note.textContent = "";
    if (state.conn !== "online") {
      board.innerHTML = '<p class="empty">Waiting for accounts…</p>';
      return;
    }
    const loginAllowed = Boolean(state.status?.oauth_login_enabled);
    board.innerHTML = `<div class="onboard">
      <h3>${state.status?.passthrough ? "Pass-through active · no vaulted accounts" : "Connect your first account"}</h3>
      <p>The fuel gauge, signal flow, and quota pacer come alive once this hub has at least one account to route to. Add an API key for any supported provider, sign in a Claude account, or import an existing CLI login.</p>
      <div class="row">
        <button class="btn copper" type="button" id="ob-add">+ Add API Key</button>
        ${loginAllowed ? '<button class="btn" type="button" id="ob-login">+ Login Claude</button>' : ""}
      </div>
      <div class="cmds">
        ${cmdHTML("switchgear accounts import-codex", "reuse a Codex CLI login")}
        ${cmdHTML("switchgear hub --passthrough", "transparent loopback mode")}
      </div>
    </div>`;
    const obAdd = $("ob-add");
    const obLogin = $("ob-login");
    if (obAdd) {
      lock(obAdd, ro, standbyReason());
      obAdd.addEventListener("click", () => openApiKeyDialog("anthropic"));
    }
    if (obLogin) {
      lock(obLogin, ro, standbyReason());
      obLogin.addEventListener("click", () => openLoginClaudeDialog());
    }
    return;
  }

  if (foot) foot.hidden = false;
  const groups = new Map();
  for (const a of state.accounts) {
    if (!groups.has(a.provider)) groups.set(a.provider, []);
    groups.get(a.provider).push(a);
  }
  const sortedProvs = [...groups.keys()].sort((x, y) => {
    const ix = PROVIDER_ORDER.indexOf(x);
    const iy = PROVIDER_ORDER.indexOf(y);
    if (ix !== -1 || iy !== -1) return (ix === -1 ? 999 : ix) - (iy === -1 ? 999 : iy);
    return x.localeCompare(y);
  });

  board.innerHTML = sortedProvs
    .map((prov) => {
      const list = groups.get(prov).slice().sort((x, y) => y.priority - x.priority || x.label.localeCompare(y.label));
      const meta = PROVIDER_META[prov] || { name: prov };
      const totalW = list.reduce((s, a) => s + a.capacity, 0);
      return `<div class="sub-h">${esc(meta.name)}<span class="cnt">${list.length} · ${capacity(totalW)}</span></div><div class="acct-list">${list.map((a) => accountRowHTML(a, now)).join("")}</div>`;
    })
    .join("");

  board.querySelectorAll(".more").forEach((b) => lock(b, ro, "Standby hub is read-only; manage accounts on the active primary."));
  board.querySelectorAll(".pill.ov").forEach((b) => lock(b, ro, standbyReason()));
  if (note) note.textContent = `updated ${clock(now)}`;
}

// Account overflow popover
const popEl = $("pop");
let popFor = null;

function closeMenu() {
  if (!popEl) return;
  popEl.hidden = true;
  popEl.innerHTML = "";
  if (popFor) popFor.setAttribute("aria-expanded", "false");
  popFor = null;
}

function placePop(btn) {
  const r = btn.getBoundingClientRect();
  popEl.hidden = false;
  const w = popEl.offsetWidth;
  const h = popEl.offsetHeight;
  const vw = document.documentElement.clientWidth;
  const left = clamp(r.right + scrollX - w, scrollX + 8, scrollX + vw - w - 8);
  let top = r.bottom + scrollY + 6;
  if (r.bottom + h + 12 > innerHeight && r.top - h - 6 > 0) top = r.top + scrollY - h - 6;
  popEl.style.left = `${left}px`;
  popEl.style.top = `${top}px`;
}

function openAccountMenu(btn) {
  if (popFor === btn) {
    closeMenu();
    return;
  }
  closeMenu();
  const id = btn.dataset.menu;
  const a = state.accounts.find((x) => x.id === id);
  if (!a) return;
  const ov = overrideInfo(a, Date.now());
  const meta = PROVIDER_META[a.provider] || { name: a.provider };

  popFor = btn;
  btn.setAttribute("aria-expanded", "true");
  popEl.setAttribute("role", "menu");
  popEl.innerHTML = `<div class="ph2">${esc(a.label)} · ${esc(meta.name)}</div>
    <button class="mi" type="button" role="menuitem" data-act="pin">Pin 6h<span class="k">override</span></button>
    <button class="mi" type="button" role="menuitem" data-act="pause">Pause 12h<span class="k">override</span></button>
    ${ov ? '<button class="mi" type="button" role="menuitem" data-act="clear">Clear override<span class="k">clear</span></button>' : ""}
    <button class="mi" type="button" role="menuitem" data-act="toggle">${a.enabled ? "Disable" : "Enable"}<span class="k">toggle</span></button>
    <hr>
    <button class="mi red" type="button" role="menuitem" data-act="remove">Remove…<span class="k">vault</span></button>`;
  placePop(btn);
  popEl.querySelector(".mi")?.focus();

  popEl.onclick = (ev) => {
    const it = ev.target.closest?.("[data-act]");
    if (!it) return;
    const action = it.dataset.act;
    const enc = encodeURIComponent(a.id);
    if (action === "pin") {
      closeMenu();
      act(`pin:${a.id}`, () => api("POST", "/route/override", { account_id: a.id, kind: "pin", duration_secs: PIN_SECS }), `Pinned ${a.label} for 6h`);
    } else if (action === "pause") {
      closeMenu();
      act(`pause:${a.id}`, () => api("POST", "/route/override", { account_id: a.id, kind: "pause", duration_secs: PAUSE_SECS }), `Paused ${a.label} for 12h`);
    } else if (action === "clear") {
      closeMenu();
      act(`clear:${a.id}`, () => api("DELETE", `/route/override/${enc}`), `Cleared override on ${a.label}`);
    } else if (action === "toggle") {
      closeMenu();
      act(`toggle:${a.id}`, () => api("POST", `/accounts/${enc}/toggle`, { enabled: !a.enabled }), `${a.enabled ? "Disabled" : "Enabled"} ${a.label}`);
    } else if (action === "remove") {
      popEl.innerHTML = `<div class="confirm">Remove account <b class="mono">${esc(a.label)}</b> and delete its stored credentials from this hub?
        <div class="row"><button class="btn sm ghost" type="button" data-act="cancel">Cancel</button><button class="btn sm danger" type="button" data-act="confirm">Remove</button></div></div>`;
      placePop(btn);
      popEl.querySelector('[data-act="confirm"]')?.focus();
    } else if (action === "cancel") {
      closeMenu();
    } else if (action === "confirm") {
      closeMenu();
      act(`remove:${a.id}`, () => api("DELETE", `/accounts/${enc}`), `Removed ${a.label}`);
    }
  };
}

document.addEventListener("click", (e) => {
  if (popEl && !popEl.hidden && !e.composedPath().includes(popEl) && !e.target.closest?.("[data-menu]")) closeMenu();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && popEl && !popEl.hidden) {
    const b = popFor;
    closeMenu();
    b?.focus();
  }
});
window.addEventListener("resize", closeMenu);

async function refreshSensors() {
  if (isStandby() || state.busy.has("sensors-refresh")) return;
  state.busy.add("sensors-refresh");
  renderSensors();
  try {
    const data = await api("POST", "/sensors/refresh", {});
    state.sensors = listOf(data, "sensors");
    toast("External CLI sensors refreshed", "ok");
  } catch (err) {
    if (err.status !== 401 && !err.quiet) toast(err.message || "Could not refresh sensors", "bad");
  } finally {
    state.busy.delete("sensors-refresh");
    renderSensors();
    renderProviderStrip();
  }
}

function sensorBucketLabel(name) {
  const raw = String(name || "").trim();
  if (!raw) return "bucket";
  return raw
    .replace(/^Claude and GPT models\b/i, "Claude/GPT")
    .replace(/^Gemini Models\b/i, "Gemini")
    .replace(/\bModels\b/gi, "")
    .replace(/\bWeekly\b/gi, "7d")
    .replace(/\s*·\s*/g, " · ")
    .replace(/\s{2,}/g, " ")
    .trim();
}

function sensorBucketWindowSecs(name) {
  const s = String(name || "").toLowerCase();
  if (s.includes("weekly") || /\b7d\b/.test(s)) return 7 * 86400;
  if (/\b5h\b/.test(s) || s.includes("five hour")) return 5 * 3600;
  return null;
}

function formatResetClock(ms) {
  if (!Number.isFinite(ms)) return "";
  try {
    return new Date(ms).toLocaleString(undefined, {
      weekday: "short",
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    });
  } catch {
    return new Date(ms).toISOString();
  }
}

function renderSensors() {
  const box = $("sensors-strip");
  if (!box) return;
  const ro = isStandby();
  const refreshing = state.busy.has("sensors-refresh");
  const now = Date.now();

  const agy = (Array.isArray(state.sensors) ? state.sensors : []).find(
    (s) => s && String(s.id || "").toLowerCase() === "antigravity",
  );
  const status = String(agy?.status || "disabled").toLowerCase();

  if (!agy || status === "disabled" || status === "not_installed") {
    box.innerHTML = `<div class="sensor-card compact">
      <div>
        <div class="sn">Antigravity <span class="pill">CLI SENSOR</span><span class="pill">${status === "not_installed" ? "not installed" : "not configured"}</span></div>
        <div class="ss">read-only quota from the official agy CLI · never proxied (Section 6)</div>
      </div>
      <button class="btn sm" type="button" id="sn-setup">Setup</button>
    </div>`;
    $("sn-setup")?.addEventListener("click", () => openDialog("agy-sensor-dialog"));
    return;
  }

  const buckets = Array.isArray(agy.buckets) ? agy.buckets : [];
  const obsAgo = agy.observed_at ? `${duration((now - Date.parse(agy.observed_at)) / 1000)} ago` : "pending";
  const statusPill =
    status === "ok"
      ? '<span class="pill cu" data-tip="Google Antigravity Additional Terms, Section 6: read-only polling of the unmodified agy CLI; no token extraction or proxying.">SECTION 6</span>'
      : status === "auth_required"
        ? '<span class="pill warn">AUTH NEEDED</span>'
        : '<span class="pill bad">ERROR</span>';

  const minisHTML = buckets.length
    ? `<div class="minis">${buckets
        .slice(0, 4)
        .map((b) => {
          const rem = b?.remaining_pct != null ? clamp(Math.round(Number(b.remaining_pct)), 0, 100) : 0;
          const shortName = sensorBucketLabel(b?.name);
          const resetMs = b?.reset_at ? Date.parse(b.reset_at) : NaN;
          const secsLeft = Number.isFinite(resetMs) ? (resetMs - now) / 1000 : null;
          const winSecs = sensorBucketWindowSecs(b?.name);
          const isWeekly = winSecs === 7 * 86400;

          let resetInline = '<span class="idle">↻ idle</span>';
          let resetTip = "";
          if (secsLeft != null) {
            if (secsLeft > 0) {
              const dur = duration(secsLeft);
              resetInline = `<span>↻ ${esc(dur)}</span>`;
              resetTip = `Resets ${formatResetClock(resetMs)} (in ${dur})`;
            } else {
              resetInline = '<span class="idle">↻ due</span>';
              resetTip = "Window reset due";
            }
          } else if (b?.reset_hint) {
            resetInline = `<span>↻ ${esc(truncate(b.reset_hint, 18))}</span>`;
            resetTip = `Resets ${b.reset_hint}`;
          }

          let paceTickHTML = "";
          let paceDeltaHTML = "";
          let paceTip = "";
          if (isWeekly && secsLeft != null && secsLeft > 0 && winSecs) {
            const linearPct = clamp((secsLeft / winSecs) * 100, 0, 100);
            const delta = Math.round(rem - linearPct);
            paceTickHTML = `<div class="pace mini-pace" style="left:${linearPct.toFixed(1)}%"></div>`;
            if (delta >= 5) {
              paceDeltaHTML = `<span class="ok">+${delta}%</span>`;
              paceTip = ` · +${delta}% ahead of pace`;
            } else if (delta <= -8) {
              paceDeltaHTML = `<span class="warn">${delta}%</span>`;
              paceTip = ` · ${delta}% behind pace`;
            } else {
              paceDeltaHTML = '<span class="idle">on pace</span>';
              paceTip = " · on pace";
            }
          }

          return `<div class="mini" data-tip="${esc(b.name)}${resetTip ? ` · ${esc(resetTip)}` : ""}${esc(paceTip)}">
            <div class="ml"><span>${esc(shortName)}</span><b>${rem}%</b></div>
            <div class="burn-track"><div class="burn-fill" style="width:${rem}%"></div>${paceTickHTML}</div>
            <div class="ms">${resetInline}${paceDeltaHTML}</div>
          </div>`;
        })
        .join("")}</div>`
    : `<div class="sensor-err">${esc(truncate(agy.error || agy.raw_summary || "Awaiting CLI output", 160))}</div>`;

  box.innerHTML = `<div class="sensor-card">
    <div>
      <div class="sn">${esc(agy.label || "Antigravity")} <span class="pill">CLI SENSOR</span>${statusPill}</div>
      <div class="ss">read-only · polled ${esc(obsAgo)} · not routable · <a href="#" id="sn-info">setup</a></div>
    </div>
    ${minisHTML}
    <button class="btn sm${refreshing ? " spinning" : ""}" type="button" id="sn-refresh"><span class="spin">↻</span> ${refreshing ? "Refreshing…" : "Refresh"}</button>
  </div>`;

  $("sn-info")?.addEventListener("click", (e) => {
    e.preventDefault();
    openDialog("agy-sensor-dialog");
  });
  const rb = $("sn-refresh");
  if (rb) {
    lock(rb, ro || refreshing, ro ? "Standby hub is read-only; refresh sensors on the active primary." : "Refresh in progress.");
    rb.addEventListener("click", () => refreshSensors());
  }
}

// ---------------------------------------------------------------- 04 routing policy, explain & capacity oracle

function renderPolicy(policy) {
  const ro = isStandby();
  const active = policy || state.status?.policy || "";
  $$("#policy button").forEach((b) => {
    const isSel = b.dataset.policy === active;
    b.setAttribute("aria-checked", String(isSel));
    b.tabIndex = isSel || (!active && b.dataset.policy === "drain-expiring") ? 0 : -1;
    lock(b, ro, standbyReason());
  });
  $("pol-q").textContent = active || "—";
  $("policy-note").textContent = POLICY_META[active]?.note || "";
}

async function updatePolicy(nextPolicy) {
  if (!nextPolicy || state.status?.policy === nextPolicy) return;
  const previous = state.status?.policy;
  renderPolicy(nextPolicy);
  await mutate(async () => {
    try {
      await api("PUT", "/route/policy", { policy: nextPolicy });
      state.status = { ...(state.status || {}), policy: nextPolicy };
      toast(`Policy: ${POLICY_META[nextPolicy]?.label || nextPolicy}`, "ok");
      renderTelemetry();
      if ($("explain")?.childElementCount) runExplain();
    } catch (err) {
      renderPolicy(previous);
      if (err.status !== 401 && !err.quiet) toast(err.message || "Failed to set policy", "bad");
    }
  });
}

function renderExplainKeys() {
  const sel = $("explain-key");
  if (!sel) return;
  const cur = sel.value;
  sel.innerHTML =
    '<option value="">any client key</option>' +
    state.keys.map((k) => `<option value="${esc(k.name)}">${esc(k.name)}</option>`).join("");
  if (state.keys.some((k) => k.name === cur)) sel.value = cur;
}

function renderExplain(ex, model, clientKey) {
  const box = $("explain");
  if (!box) return;
  if (!ex) {
    box.innerHTML = "";
    return;
  }
  const candidates = [...(ex.candidates || [])].sort((x, y) => {
    const sx = String(x.account_id) === String(ex.selected) ? 1 : 0;
    const sy = String(y.account_id) === String(ex.selected) ? 1 : 0;
    return sy - sx || Number(y.eligible) - Number(x.eligible) || (y.score ?? 0) - (x.score ?? 0);
  });
  const elig = candidates.filter((c) => c.eligible);
  const maxS = Math.max(0.001, ...elig.map((c) => Math.max(0, Number(c.score ?? 0))));
  const selected = candidates.find((c) => String(c.account_id) === String(ex.selected));
  const polLabel = POLICY_META[ex.policy]?.label || ex.policy || "";

  let rankIdx = 0;
  const rowsHTML = candidates
    .map((c) => {
      const isWin = String(c.account_id) === String(ex.selected);
      const rk = c.eligible ? pad2(++rankIdx) : "—";
      const flags = [];
      if (c.pinned_by_affinity) flags.push('<span class="pill ok">affinity</span>');
      if (c.pinned_by_override) flags.push('<span class="pill cu">override</span>');
      const stats = [
        c.capacity_weight != null ? `cap ${capacity(c.capacity_weight)}` : null,
        c.weekly_remaining != null ? `7d ${pct(c.weekly_remaining)}` : null,
        c.pacing_surplus != null ? `pace ${signed(c.pacing_surplus)}` : null,
        c.session_5h_remaining != null ? `5h ${pct(c.session_5h_remaining)}` : null,
      ]
        .filter(Boolean)
        .join(" · ");
      const comp = c.eligible
        ? `${flags.join(" ")}${flags.length && stats ? " " : ""}${esc(stats)}`
        : `<span class="pill ${c.excluded_reason === "paused_override" || c.excluded_reason === "wake_reserve_protected" ? "warn" : "bad"}">${esc(EXCLUSION_LABELS[c.excluded_reason] ?? c.excluded_reason ?? "excluded")}</span>`;
      const barPct = c.eligible ? clamp((Math.max(0, Number(c.score ?? 0)) / maxS) * 100, 6, 100).toFixed(0) : "0";
      return `<li class="cand ${isWin ? "win" : ""} ${c.eligible ? "" : "ex"}">
        <span class="rk">${rk}</span>
        <span class="who" title="${esc(c.rationale || "")}">${esc(c.label || c.account_id)}</span>
        <span class="comp">${comp}</span>
        <span class="bar"><i style="width:${barPct}%"></i></span>
        <span class="sc">${c.eligible ? Number(c.score ?? 0).toFixed(2) : "—"}</span>
      </li>`;
    })
    .join("");

  box.innerHTML = `<div class="ex-sum fadein">
      ${selected || ex.selected ? `<span>→ selected</span><span class="sel">${esc(selected?.label || ex.selected)}</span>` : '<span class="bad mono">no eligible account</span>'}
      <span class="mono" style="font-size:11.5px;color:var(--muted)">${esc(model)}${clientKey ? ` · key ${esc(clientKey)}` : ""} · ${esc(polLabel)}</span>
      ${ex.selection_reason ? `<span class="why">${esc(ex.selection_reason)}</span>` : ""}
    </div>
    <ol class="cands">${rowsHTML}</ol>`;
}

async function runExplain() {
  const model = ($("explain-model")?.value || "").trim();
  const clientKey = ($("explain-key")?.value || "").trim();
  if (!model) return;
  const box = $("explain");
  box.innerHTML = '<p class="empty" style="padding:10px 0">Scoring candidates…</p>';
  const cycle = beginCycle("explain");
  try {
    const params = new URLSearchParams({ provider: inferProviderForModel(model), model });
    if (clientKey) params.set("client", clientKey);
    const ex = await api("GET", `/route/explain?${params}`, undefined, cycle.opts);
    if (cycle.isCurrent()) renderExplain(ex, model, clientKey);
  } catch (err) {
    if (err.quiet || !cycle.isCurrent()) return;
    box.innerHTML = `<p class="empty" style="padding:10px 0">${esc(err.status === 401 ? "Management key required." : err.message)}</p>`;
  } finally {
    cycle.done();
  }
}

function renderOracleRoleTabs() {
  const tabs = $("oracle-roles");
  if (!tabs) return;
  const roles =
    Array.isArray(state.status?.oracle_roles) && state.status.oracle_roles.length
      ? state.status.oracle_roles
      : ["author", "reviewer", "fast"];
  if (!roles.includes(state.oracleRole)) state.oracleRole = roles[0];
  tabs.innerHTML = roles
    .map(
      (r) =>
        `<button type="button" role="tab" aria-selected="${r === state.oracleRole}" data-role="${esc(r)}">${esc(r)}</button>`,
    )
    .join("");
}

function renderOracle() {
  const recBox = $("or-rec");
  const candsBox = $("or-cands");
  const factorsBox = $("or-factors");
  if (!recBox || !candsBox || !factorsBox) return;

  const data = state.oracleData;
  if (!data) {
    recBox.innerHTML =
      '<div class="whyp" style="color:var(--muted)">Querying capacity oracle (<span class="mono">POST /api/v1/recommend</span>)…</div>';
    candsBox.innerHTML = "";
    factorsBox.innerHTML = "";
    return;
  }

  const rec = data.recommended;
  const cands = Array.isArray(data.candidates) ? data.candidates : [];

  if (!rec) {
    recBox.innerHTML = `<div class="whyp" style="color:var(--muted)">No eligible candidate for role <span class="mono">${esc(data.role)}</span>. Connect an account in <b style="color:var(--text-2)">03</b> or enable a CLI sensor to populate the role matrix.</div>`;
  } else {
    const acctLabel = rec.account_id
      ? state.accounts.find((a) => a.id === rec.account_id)?.label || rec.account_id
      : "CLI sensor";
    const remStr = rec.weekly_remaining_pct != null ? `${Math.round(rec.weekly_remaining_pct)}%` : "—";
    recBox.innerHTML = `<div class="fadein">
      <div class="k">recommended · ${esc(data.role)}</div>
      <div class="tuple"><span class="paren">(</span><span class="prov">${esc(rec.provider)}</span><span class="paren">, </span>${esc(rec.model)}<span class="paren">)</span></div>
      <div class="via"><span>via <b>${esc(acctLabel)}</b></span><span>7d left <b>${remStr}</b></span>${data.distinct_provider_from ? `<span>distinct from <b>${esc(data.distinct_provider_from)}</b></span>` : ""}</div>
      <div class="whyp">${esc(rec.rationale || "")}</div>
    </div>`;
  }

  if (!cands.length) {
    candsBox.innerHTML = '<p class="empty" style="padding:10px 0">No candidates configured for this role.</p>';
  } else {
    const elig = cands.filter((c) => c.eligible);
    const maxS = Math.max(1, ...elig.map((c) => Math.max(0, Number(c.score || 0))));
    const minS = Math.min(...elig.map((c) => Math.max(0, Number(c.score || 0))), maxS);
    const scorePct = (s) => {
      if (maxS === minS) return 100;
      return clamp(22 + ((s - minS) / (maxS - minS)) * 78, 12, 100);
    };
    candsBox.innerHTML = cands
      .slice(0, 5)
      .map((c, i) => {
        const isTop = rec && c.eligible && c.provider === rec.provider && c.model === rec.model;
        const acctLabel = c.account_id
          ? state.accounts.find((a) => a.id === c.account_id)?.label || c.account_id
          : c.eligible
            ? "sensor"
            : "unavailable";
        const barW = c.eligible ? scorePct(Number(c.score || 0)).toFixed(0) : "0";
        return `<div class="ocand ${isTop ? "top" : ""} ${c.eligible ? "" : "ex"} fadein" data-tip="${esc(c.rationale || "")}">
          <span class="rk">${c.eligible ? pad2(i + 1) : "—"}</span>
          <span class="who"><b>${esc(c.provider)} · ${esc(c.model)}</b><span>${esc(acctLabel)}${c.weekly_remaining_pct != null ? ` · ${Math.round(c.weekly_remaining_pct)}% 7d` : ""}</span></span>
          <span class="bar"><i style="width:${barW}%"></i></span>
          <span class="sc">${c.eligible ? Number(c.score || 0).toFixed(1) : "—"}</span>
        </div>`;
      })
      .join("");
  }

  const factors = [];
  if (rec) {
    if (rec.weekly_remaining_pct != null) factors.push(["+", `7d left ${Math.round(rec.weekly_remaining_pct)}%`]);
    if (rec.session_5h_remaining_pct != null) factors.push(["+", `5h left ${Math.round(rec.session_5h_remaining_pct)}%`]);
    if (rec.hours_to_reset != null) factors.push(["+", `refill ${duration(rec.hours_to_reset * 3600)}`]);
    if (data.distinct_provider_from) factors.push(["+", `distinct ≠ ${data.distinct_provider_from}`]);
  }
  factorsBox.innerHTML = factors
    .map(([sign, label]) => `<span class="factor ${sign === "+" ? "pos" : "neg"}"><b>${sign}</b> ${esc(label)}</span>`)
    .join("");
}

async function runOracle(role = state.oracleRole) {
  state.oracleRole = role;
  renderOracleRoleTabs();
  const cycle = beginCycle("oracle");
  try {
    const data = await api("POST", "/recommend", { role }, cycle.opts);
    if (cycle.isCurrent()) {
      state.oracleData = data;
      renderOracle();
    }
  } catch (err) {
    if (err.quiet || !cycle.isCurrent()) return;
    const recBox = $("or-rec");
    if (recBox) recBox.innerHTML = `<div class="whyp" style="color:var(--muted)">${esc(err.message || "Oracle unavailable")}</div>`;
  } finally {
    cycle.done();
  }
}

// ---------------------------------------------------------------- 05 HA cluster

function parseSemver(raw) {
  const s = String(raw || "").trim().replace(/^[vV]/, "");
  if (!s) return null;
  const noBuild = s.split("+")[0];
  const dash = noBuild.indexOf("-");
  const core = dash >= 0 ? noBuild.slice(0, dash) : noBuild;
  const preRaw = dash >= 0 ? noBuild.slice(dash + 1) : "";
  const parts = core.split(".");
  if (parts.length < 2 || parts.length > 3) return null;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isFinite(n))) return null;
  const pre = preRaw
    ? preRaw.split(".").map((seg) => (/^\d+$/.test(seg) ? Number(seg) : seg.toLowerCase()))
    : [];
  return { major: nums[0], minor: nums[1], patch: nums[2] ?? 0, pre };
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (const k of ["major", "minor", "patch"]) {
    if (pa[k] !== pb[k]) return pa[k] < pb[k] ? -1 : 1;
  }
  if (!pa.pre.length && !pb.pre.length) return 0;
  if (!pa.pre.length) return 1;
  if (!pb.pre.length) return -1;
  const len = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < len; i++) {
    if (i >= pa.pre.length) return -1;
    if (i >= pb.pre.length) return 1;
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === y) continue;
    const xn = typeof x === "number";
    const yn = typeof y === "number";
    if (xn && yn) return x < y ? -1 : 1;
    if (xn !== yn) return xn ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

function versionPillHTML(v, now) {
  const comp = String(v?.component || "").trim();
  const ver = String(v?.version || "").trim();
  if (!comp || !ver) return "";
  const behind = Boolean(v.behind);
  const seenAgo = v.last_seen ? `${duration(Math.max(0, (now - Date.parse(v.last_seen)) / 1000))} ago` : null;
  const latest = v.latest_in_fleet ? String(v.latest_in_fleet) : null;
  const latestOn = v.latest_on ? String(v.latest_on) : null;
  const tip = behind && latest
    ? `Update available in fleet · ${comp} ${latest}${latestOn ? ` observed on ${latestOn}` : ""} (this key: ${ver}${seenAgo ? ` · seen ${seenAgo}` : ""}). Update via your package manager or dotfiles.`
    : `${comp} ${ver} · matches fleet latest${seenAgo ? ` · seen ${seenAgo}` : ""} (observed passively)`;
  const shortVer = truncate(ver, 18);
  return `<span class="pill ver${behind ? " behind" : ""}" data-tip="${esc(tip)}"><span class="vc">${esc(comp)}</span><span>${esc(shortVer)}</span>${behind ? '<span class="ver-up" aria-hidden="true">↑</span>' : ""}</span>`;
}

function haCardHTML(node, wide = false) {
  const id = String(node.id || "hub");
  const role = String(node.role || "unknown").toLowerCase();
  const reachable = node.reachable !== false;
  const warnings = Array.isArray(state.status?.mirror_warnings) ? state.status.mirror_warnings : [];
  const mode = !reachable ? "offline" : role === "primary" ? "primary" : role === "standalone" ? "standalone" : "standby";
  const self = Boolean(node.isLocal) && clusterNodes().length > 1;
  const genStr = node.generation != null ? `${node.generation}:${node.seq ?? 0}` : "—";
  const now = Date.now();
  const seenAgo = node.last_seen ? `${duration((now - Date.parse(node.last_seen)) / 1000)} ago` : null;
  const swVer = node.software_version || (node.isLocal ? state.status?.version : null) || null;
  const hubLatest = state.peers && !Array.isArray(state.peers) ? state.peers.hub_latest_version : null;
  const hubLatestOn = state.peers && !Array.isArray(state.peers) ? state.peers.hub_latest_on : null;
  const hubBehind = Boolean(swVer && hubLatest && compareSemver(swVer, hubLatest) < 0);

  const rows = [];
  if (swVer) {
    const verVal = hubBehind
      ? `<span class="ver-wrap" data-tip="${esc(`Update available in cluster · hub ${hubLatestOn || "peer"} is running v${hubLatest} (this hub: v${swVer}). Update via your package manager.`)}">v${esc(swVer)}<span class="ver-up" aria-hidden="true">↑</span></span>`
      : `v${esc(swVer)}`;
    rows.push(["version", verVal, hubBehind ? "warn" : ""]);
  }
  rows.push(["gen:seq", esc(genStr), ""]);
  if (mode === "primary") {
    rows.push(["mirror parity", warnings.length ? `⚠ ${warnings.length} warn` : "✓ ok", warnings.length ? "warn" : "ok"]);
    if (state.lastDrillMs != null) rows.push(["last drill", `${state.lastDrillMs}ms`, "ok"]);
  } else if (mode === "standalone") {
    rows.push(["failover", "unavailable", "warn"]);
  } else if (mode === "offline") {
    rows.push(["status", "unreachable", "bad"]);
    if (seenAgo) rows.push(["last seen", esc(seenAgo), ""]);
  } else {
    rows.push(["sync lag", node.sync_lag_ms != null ? `${node.sync_lag_ms}ms` : "0ms", node.sync_lag_ms > 500 ? "warn" : "ok"]);
    if (node.rtt_ms != null) rows.push(["rtt", `${node.rtt_ms}ms`, ""]);
    rows.push(["promote", "ready", "ok"]);
  }

  const kvHTML = rows.map(([k, v, cls]) => `<div class="kv"><span>${k}</span><b class="${cls}">${v}</b></div>`).join("");
  const canPromote = mode === "standby" && reachable;
  const busy = state.busy.has(`transfer:${id}`);
  const actHTML = canPromote
    ? `<div class="act"><button class="btn sm" type="button" data-promote="${esc(id)}" ${busy ? "disabled" : ""}>${busy ? "Transferring…" : "Make Primary"}</button></div>`
    : "";
  const warnHTML =
    mode === "primary" && warnings.length
      ? `<div class="drift-note">⚠ ${esc(warnings[0])}</div>`
      : "";

  return `<div class="hacard ${mode}${self ? " self" : ""}">
    <div class="row1"><span class="role ${mode}">${mode.toUpperCase()}</span>${node.priority != null ? `<span class="prio">prio ${node.priority}</span>` : ""}</div>
    <div class="hn" title="${esc(node.url || id)}">${esc(id)}</div>
    ${wide ? `<div class="kvs">${kvHTML}</div>` : kvHTML}
    ${warnHTML}
    ${actHTML}
  </div>`;
}

function renderCluster() {
  const box = $("cluster");
  const aside = $("ha-aside");
  if (!box) return;
  const nodes = clusterNodes();
  if (!nodes.length) {
    box.innerHTML = '<p class="empty">No cluster data yet.</p>';
    if (aside) aside.innerHTML = "";
    return;
  }

  const n = nodes.length;
  const offlineCnt = nodes.filter((h) => h.reachable === false).length;
  if (aside) {
    aside.innerHTML =
      n === 1
        ? "<span>standalone · <b>no failover</b></span>"
        : n === 2
          ? `<span>Primary / Hot Standby${state.lastDrillMs != null ? ` · drill <b>${state.lastDrillMs}ms</b>` : ""}</span>`
          : `<span>1 primary · <b>${n - 1}</b> standbys${offlineCnt ? ` · <span class="bad">${offlineCnt} offline</span>` : ""}</span>`;
  }

  if (n === 1) {
    box.innerHTML = `<div class="ha solo">
      ${haCardHTML(nodes[0])}
      <div class="addsb">
        <div class="t"><span class="plus">+</span>Add Hot Standby for HA Failover</div>
        <p>A second hub mirrors encrypted credentials and takes over automatically if the primary goes offline.</p>
        <details id="addsb-details">
          <summary>show setup commands</summary>
          <div class="cmds">
            ${cmdHTML("switchgear peer init", "on this hub")}
            ${cmdHTML("switchgear init --role standby --primary-url <url> --psk-stdin", "on standby")}
          </div>
        </details>
      </div>
    </div>`;
  } else if (n === 2) {
    const prim = nodes.find((h) => String(h.role || "").toLowerCase() === "primary") || nodes[0];
    const other = nodes.find((h) => h !== prim) || nodes[1];
    const latStr = other.rtt_ms != null ? `rtt ${other.rtt_ms}ms` : state.lastDrillMs != null ? `drill ${state.lastDrillMs}ms` : "mirrored";
    box.innerHTML = `<div class="ha pair">
      ${haCardHTML(prim)}
      <div class="hajoin">
        <svg viewBox="0 0 22 40" aria-hidden="true"><path d="M3 12h16M15 8l4 4-4 4M19 28H3M7 24l-4 4 4 4" fill="none" stroke="#4a525e" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <span class="lat">${esc(latStr)}</span>
      </div>
      ${haCardHTML(other)}
    </div>`;
  } else {
    const prim = nodes.find((h) => String(h.role || "").toLowerCase() === "primary") || nodes[0];
    const others = nodes.filter((h) => h !== prim);
    box.innerHTML = `<div class="ha fleet">
      ${haCardHTML(prim, true)}
      <div class="sgrid">${others.map((h) => haCardHTML(h)).join("")}</div>
    </div>`;
  }
}

async function transferPrimary(targetHubId) {
  const key = `transfer:${targetHubId}`;
  if (state.busy.has(key)) return;
  if (!confirm(`Transfer primary role to "${targetHubId}"? Traffic will reroute to it immediately.`)) return;
  state.busy.add(key);
  renderCluster();
  try {
    await mutate(async () => {
      try {
        const res = await api("POST", "/cluster/transfer", { target_hub_id: targetHubId });
        const msg = res?.message || `Primary transferred to ${targetHubId}`;
        toast(msg, "ok");
        pushClusterLog(msg, "copper");
      } catch (err) {
        if (err.status !== 401 && !err.quiet) toast(err.message || "Primary transfer failed", "bad");
      } finally {
        state.busy.delete(key);
      }
    });
  } finally {
    renderCluster();
  }
}

// ---------------------------------------------------------------- 06 client keys · breakers & wake-reserve dial

function renderWake() {
  const dial = $("wake-dial");
  const wrap = $("wake");
  if (!dial || !wrap) return;

  const r = state.status?.reserve || null;
  const enabled = Boolean(r?.enabled ?? state.status?.reserve_enabled);
  const wakeHour = Number.isFinite(Number(r?.active_start_hour)) ? Number(r.active_start_hour) : 8;
  const sleepHour = Number.isFinite(Number(r?.active_end_hour)) ? Number(r.active_end_hour) : 22;
  const floorPct = Math.round(clamp(Number(r?.wake_reserve_floor ?? 0.25), 0, 1) * 100);
  const tz = r?.timezone || "UTC";

  const cx = 20;
  const cy = 20;
  const rad = 15;
  const P = (h) => {
    const a = (h / 24) * 2 * Math.PI - Math.PI / 2;
    return [cx + rad * Math.cos(a), cy + rad * Math.sin(a)];
  };
  const arc = (h0, h1) => {
    const [x0, y0] = P(h0);
    const [x1, y1] = P(h1);
    let span = h1 - h0;
    if (span < 0) span += 24;
    return `M${x0.toFixed(2)} ${y0.toFixed(2)} A${rad} ${rad} 0 ${span > 12 ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
  };

  const now = new Date();
  const hn = now.getHours() + now.getMinutes() / 60;
  let hrsToWake = wakeHour - hn;
  if (hrsToWake <= 0) hrsToWake += 24;

  const [nx, ny] = P(hn);
  const wa = (wakeHour / 24) * 2 * Math.PI - Math.PI / 2;
  const wx0 = cx + (rad - 5) * Math.cos(wa);
  const wy0 = cy + (rad - 5) * Math.sin(wa);
  const [wx1, wy1] = P(wakeHour);

  const on = enabled && state.accounts.length > 0;
  dial.innerHTML = `<circle cx="${cx}" cy="${cy}" r="${rad}" fill="#0b0e12" stroke="#1d232c" stroke-width="4"/>
    ${
      on
        ? `<path d="${arc(wakeHour, sleepHour)}" fill="none" stroke="rgba(79,209,139,.45)" stroke-width="4"/>
           <path d="${arc(sleepHour, wakeHour)}" fill="none" stroke="#d9844b" stroke-width="4" opacity=".85"/>`
        : `<circle cx="${cx}" cy="${cy}" r="${rad}" fill="none" stroke="#2a313c" stroke-width="1" stroke-dasharray="2 3"/>`
    }
    <line x1="${wx0.toFixed(1)}" y1="${wy0.toFixed(1)}" x2="${wx1.toFixed(1)}" y2="${wy1.toFixed(1)}" stroke="#fff" stroke-width="1.4" stroke-linecap="round" opacity="${on ? 0.9 : 0.3}"/>
    <circle cx="${nx.toFixed(1)}" cy="${ny.toFixed(1)}" r="2.6" fill="${on ? "#e6e8eb" : "#565d68"}"/>
    <text x="${cx}" y="${cy + 3}" text-anchor="middle" font-family="Commit Mono, ui-monospace, monospace" font-size="8" fill="${on ? "#b3b9c2" : "#565d68"}">${pad2(now.getHours())}</text>`;

  wrap.classList.toggle("off", !on);
  wrap.dataset.tip = enabled
    ? `Wake-time reserve (${tz}): background keys keep ${floorPct}% weekly floor before ${pad2(wakeHour)}:00 unless the window resets sooner.`
    : "Wake-time reserve is off. Enable [routing.reserve] in config.toml so background keys preserve morning headroom.";
  $("wake-a").textContent = `${pad2(wakeHour)}:00`;
  $("wake-b").textContent = on ? `${floorPct}% floor` : enabled ? "idle" : "reserve off";
  $("wake-c").textContent = on ? `${duration(hrsToWake * 3600)} to wake` : enabled ? "no accounts yet" : "[routing.reserve]";
}

async function toggleKeyPause(entry) {
  const name = String(entry?.name || "");
  if (!name) return;
  const busyKey = `key-pause:${name}`;
  if (state.busy.has(busyKey)) return;
  const nextPaused = !(entry.paused ?? entry.scope?.paused ?? false);
  state.busy.add(busyKey);
  renderKeys();
  try {
    await mutate(async () => {
      try {
        await api("PATCH", `/keys/${encodeURIComponent(name)}`, { paused: nextPaused });
        toast(`${nextPaused ? "Paused" : "Unpaused"} client key ${name}`, nextPaused ? "warn" : "ok");
        pushClusterLog(nextPaused ? `breaker open · ${name} paused (429)` : `breaker closed · ${name} live`, nextPaused ? "red" : "");
      } catch (err) {
        if (err.status !== 401 && !err.quiet) toast(err.message || `Failed to update ${name}`, "bad");
      } finally {
        state.busy.delete(busyKey);
      }
    });
  } finally {
    renderKeys();
  }
}

function renderKeys() {
  const box = $("keys-list");
  const bar = $("keybar");
  if (!box || !bar) return;
  const keys = Array.isArray(state.keys) ? state.keys : [];
  renderExplainKeys();

  if (!keys.length) {
    bar.hidden = true;
    box.innerHTML = `<div class="empty">No client keys minted yet. Give each machine its own key to scope accounts, cap hourly usage, or trip its breaker.<div class="cmds">${cmdHTML("switchgear keys mint <machine-name>")}${cmdHTML("switchgear keys mint work-laptop --allow-tags work", "scoped")}</div></div>`;
    return;
  }

  const ro = isStandby();
  const now = Date.now();
  const isAct = (k) => Number(k.requests_1h ?? 0) > 0 || state.liveClients.has(String(k.name));
  const actCount = keys.filter(isAct).length;
  const idleCount = keys.length - actCount;
  const openCount = keys.filter((k) => Boolean(k.paused ?? k.scope?.paused)).length;
  const driftCount = keys.reduce(
    (sum, k) => sum + (Array.isArray(k.versions) ? k.versions.filter((v) => v?.behind).length : 0),
    0,
  );

  bar.hidden = false;
  bar.innerHTML = `<span><b>${actCount}</b> active · <b>${idleCount}</b> idle · <b class="${openCount ? "bad" : ""}">${openCount}</b> breaker${openCount === 1 ? "" : "s"} open${driftCount ? ` · <b class="warn" data-tip="Passive fleet-relative version drift across observed edges and coding CLIs. Hover any ↑ pill for details.">${driftCount}</b> behind` : ""}</span>
    ${idleCount ? `<button class="btn sm ghost" type="button" id="idle-toggle">${state.hideIdleKeys ? `Show all (${keys.length})` : `Hide idle (${idleCount})`}</button>` : ""}`;
  $("idle-toggle")?.addEventListener("click", () => {
    state.hideIdleKeys = !state.hideIdleKeys;
    renderKeys();
  });

  const sorted = [...keys].sort((a, b) => {
    const aa = isAct(a) ? 1 : 0;
    const ba = isAct(b) ? 1 : 0;
    return ba - aa || Number(b.requests_1h ?? 0) - Number(a.requests_1h ?? 0) || String(a.name).localeCompare(String(b.name));
  });
  const visible = state.hideIdleKeys ? sorted.filter(isAct) : sorted;

  box.innerHTML = visible
    .map((entry) => {
      const name = String(entry.name || "");
      const scope = entry.scope || null;
      const paused = Boolean(entry.paused ?? scope?.paused);
      const background = Boolean(entry.background ?? scope?.background);
      const maxReq = entry.max_requests_per_hour ?? scope?.max_requests_per_hour ?? null;
      const maxTok = entry.max_tokens_per_hour ?? scope?.max_tokens_per_hour ?? null;
      const req1h = Number(entry.requests_1h ?? 0);
      const tok1h = Number(entry.tokens_1h ?? 0);
      const tripped = typeof entry.tripped === "string" && entry.tripped.trim() ? entry.tripped.trim() : null;
      const active = isAct(entry);
      const busy = state.busy.has(`key-pause:${name}`);

      const scopeBadge = compactScopeBadge(scope);
      const bgTip = [
        "Background key: obeys wake-time reserve floors",
        maxReq != null ? `${maxReq} req/h cap` : null,
        maxTok != null ? `${compactNum(maxTok)} tok/h cap` : null,
      ]
        .filter(Boolean)
        .join(" · ");

      const reqText = maxReq != null ? `${fmt(req1h)}/${fmt(maxReq)}` : fmt(req1h);
      const tokText = maxTok != null ? `${compactNum(tok1h)}/${compactNum(maxTok)}` : compactNum(tok1h);
      const counters =
        req1h > 0 || tok1h > 0
          ? `<b>${reqText}</b> req · <b>${tokText}</b> tok <span style="color:var(--faint)">/1h</span>`
          : '<span style="color:var(--faint)">idle</span>';

      const lampTone = paused ? "red" : tripped ? "amber" : active ? "emerald" : "";
      const rowCls = paused ? "paused" : active ? "" : "idle";
      const verPills = Array.isArray(entry.versions)
        ? entry.versions.map((v) => versionPillHTML(v, now)).filter(Boolean).join("")
        : "";

      return `<div class="krow ${rowCls}" data-key="${esc(name)}">
        <span class="lamp ${lampTone}"></span>
        <div class="kl">
          <span class="kn">${esc(name)}</span>
          <span class="pill ${scopeBadge.cls}" data-tip="${esc(scopeBadge.tip)}">${esc(scopeBadge.label)}</span>
          ${background ? `<span class="pill warn" data-tip="${esc(bgTip)}">BG</span>` : ""}
          ${tripped && !paused ? `<span class="pill warn" data-tip="${esc(tripped)}">TRIPPED</span>` : ""}
          ${verPills}
        </div>
        <span class="kc">${counters}</span>
        <button class="breaker" type="button" aria-pressed="${!paused}" aria-label="Circuit breaker for ${esc(name)}" data-key-btn="${esc(name)}" ${busy ? "disabled" : ""} data-tip="${paused ? "Breaker open: key paused (429). Click to unpause." : "Breaker closed: routing live. Click to pause immediately."}">
          <span class="lever"></span>
        </button>
      </div>`;
    })
    .join("");

  box.querySelectorAll(".breaker").forEach((b) =>
    lock(b, ro, "Standby hub is read-only; pause or unpause client keys on the active primary."),
  );
}

// ---------------------------------------------------------------- 07 live routing decisions & inline explain inspector

function decisionKey(ev) {
  return `${ev.timestamp}|${ev.selected || ev.account_id || ""}|${ev.model || ""}|${ev.client_name || ""}`;
}

function decisionRowHTML(ev, fresh = false) {
  const k = ev._key;
  const sel = state.selectedDecisionKey === k;
  const acct = ev.label || ev.account_label || String(ev.selected || ev.account_id || "—");
  const routeText = ev.client_name
    ? `<span>${esc(ev.client_name)}</span><span class="arr">→</span><span class="dst">${esc(acct)}</span>`
    : `<span class="dst">${esc(acct)}</span>`;
  const modePill = ev.cache_bust
    ? '<span class="warn">bust</span>'
    : ev.via_override
      ? '<span style="color:var(--copper)">override</span>'
      : ev.via_affinity
        ? '<span class="ok">affinity</span>'
        : ev.cache_hit_rate != null
          ? `<span class="${ev.cache_hit_rate >= 0.5 ? "ok" : ""}">${Math.round(clamp(Number(ev.cache_hit_rate), 0, 1) * 100)}%</span>`
          : '<span style="color:var(--muted)">scored</span>';
  const ttftStr = ev.ttft_ms != null ? formatTtftStr(ev.ttft_ms) : "—";
  const polStr = POLICY_META[ev.policy]?.label || ev.policy || "—";

  return `<button class="frow${fresh ? " in" : ""}${sel ? " sel" : ""}" type="button" data-ev-key="${esc(k)}">
    <span class="t">${clock(ev.timestamp)}</span>
    <span class="rt">${routeText}</span>
    <span class="md" title="${esc(ev.model || "")}">${esc(ev.model || "—")}</span>
    <span class="r">${modePill}</span>
    <span class="r">${esc(ttftStr)}</span>
    <span class="r hb" style="color:var(--muted)">${esc(polStr)}</span>
    <span class="cv">›</span>
  </button>`;
}

function renderFeed(freshKeys = new Set()) {
  const feed = $("feed");
  if (!feed) return;
  if (state.feedHolding) return;
  if (!state.events.length) {
    feed.innerHTML =
      '<div class="frow sys empty-row" style="padding:16px">No routing decisions yet. Send a request through this hub and decisions will stream in here.</div>';
    return;
  }
  feed.innerHTML = state.events.slice(0, 40).map((ev) => decisionRowHTML(ev, freshKeys.has(ev._key))).join("");
}

function closeFeedInspector() {
  state.selectedDecisionKey = null;
  state.feedHolding = false;
  $("feed-panel")?.classList.remove("holding");
  $("hold-n").textContent = "0";
  if (state.feedQueue.length) {
    const queued = state.feedQueue.splice(0);
    for (const ev of queued) {
      if (!state.seenEvents.has(ev._key)) {
        state.seenEvents.add(ev._key);
        state.events.unshift(ev);
      }
    }
    state.events.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
    state.events = state.events.slice(0, MAX_EVENTS);
  }
  renderFeed();
}

async function openFeedInspector(rowEl, ev) {
  const feed = $("feed");
  feed.querySelectorAll(".insp").forEach((x) => x.remove());
  feed.querySelectorAll(".frow.sel").forEach((x) => x.classList.remove("sel"));

  state.selectedDecisionKey = ev._key;
  state.feedHolding = true;
  $("feed-panel")?.classList.add("holding");
  rowEl.classList.add("sel");

  const box = document.createElement("div");
  box.className = "insp";
  box.innerHTML = `<div class="insp-h"><span class="tagx">ROUTE EXPLAIN</span><span>${clock(ev.timestamp)} · ${esc(ev.model || "—")}</span><button class="btn sm ghost x" type="button">Close ✕</button></div>
    <div class="insp-g" style="grid-template-columns:1fr"><p class="empty" style="padding:6px 0">Querying live candidate breakdown…</p></div>`;
  rowEl.after(box);

  const cycle = beginCycle("inspect");
  try {
    const params = new URLSearchParams({
      provider: inferProviderForModel(ev.model),
      model: ev.model || "claude-opus-5-5",
    });
    if (ev.client_name) params.set("client", ev.client_name);
    const ex = await api("GET", `/route/explain?${params}`, undefined, cycle.opts);
    if (!cycle.isCurrent() || state.selectedDecisionKey !== ev._key) return;

    const cands = [...(ex.candidates || [])].sort((x, y) => Number(y.eligible) - Number(x.eligible) || (y.score ?? 0) - (x.score ?? 0));
    const elig = cands.filter((c) => c.eligible);
    const maxS = Math.max(0.001, ...elig.map((c) => Math.max(0, Number(c.score ?? 0))));
    const chosenId = String(ev.selected || ev.account_id || ex.selected || "");

    const tbl = `<table class="ct"><thead><tr><th>Account</th><th>7d left</th><th>5h left</th><th>Pace</th><th>Score</th></tr></thead><tbody>${cands
      .map((c) => {
        const isWin = String(c.account_id) === chosenId;
        if (!c.eligible) {
          return `<tr class="ex"><td>${esc(c.label || c.account_id)}</td><td class="exr" colspan="4">excluded · ${esc(EXCLUSION_LABELS[c.excluded_reason] ?? c.excluded_reason ?? "excluded")}</td></tr>`;
        }
        const barW = clamp((Math.max(0, Number(c.score ?? 0)) / maxS) * 100, 6, 100).toFixed(0);
        return `<tr class="${isWin ? "win" : ""}"><td>${esc(c.label || c.account_id)}</td><td>${c.weekly_remaining != null ? pct(c.weekly_remaining) : "—"}</td><td>${c.session_5h_remaining != null ? pct(c.session_5h_remaining) : "—"}</td><td>${c.pacing_surplus != null ? signed(c.pacing_surplus) : "—"}</td><td><span class="sbar"><i style="width:${barW}%"></i></span>${Number(c.score ?? 0).toFixed(2)}</td></tr>`;
      })
      .join("")}</tbody></table>`;

    const chosenLabel = ev.label || ev.account_label || chosenId;
    const bullets = [];
    if (ev.via_override) bullets.push('<li class="a"><span>Routed via active <b>operator override</b>.</span></li>');
    if (ev.via_affinity) bullets.push('<li class="e"><span>Preserved warm prompt-cache via <b>session affinity</b>.</span></li>');
    if (ev.cache_bust) bullets.push('<li class="a"><span>Mid-TTL account switch triggered a <b>cache bust</b>.</span></li>');
    if (ev.reason) bullets.push(`<li><span>Recorded reason: ${esc(ev.reason)}</span></li>`);
    if (ex.selection_reason) bullets.push(`<li><span>Current hub explanation: ${esc(ex.selection_reason)}</span></li>`);
    if (!bullets.length) bullets.push("<li><span>Selected by active routing policy scoring.</span></li>");

    const trace = `› model=${ev.model || "—"}${ev.client_name ? `  key=${ev.client_name}` : ""}  policy=${ev.policy || ex.policy || "—"}\n› selected=${chosenLabel}${ev.ttft_ms != null ? `  ttft=${formatTtftStr(ev.ttft_ms)}` : ""}`;

    box.innerHTML = `<div class="insp-h"><span class="tagx">ROUTE EXPLAIN</span><span>${clock(ev.timestamp)} · ${esc(ev.model || "—")}${ev.ttft_ms != null ? ` · TTFT ${esc(formatTtftStr(ev.ttft_ms))}` : ""}</span><button class="btn sm ghost x" type="button">Close ✕</button></div>
      <div class="insp-g"><div>${tbl}</div><div class="whyl"><h4>Why <span>${esc(chosenLabel)}</span> was selected</h4><ul>${bullets.join("")}</ul><div class="trace">${esc(trace)}</div></div></div>`;
  } catch (err) {
    if (err.quiet || !cycle.isCurrent()) return;
    box.innerHTML = `<div class="insp-h"><span class="tagx">DECISION</span><span>${clock(ev.timestamp)}</span><button class="btn sm ghost x" type="button">Close ✕</button></div>
      <div class="insp-g" style="grid-template-columns:1fr"><div class="whyl"><ul><li><span>${esc(ev.reason || err.message || "Could not load candidate breakdown")}</span></li></ul></div></div>`;
  } finally {
    cycle.done();
  }
}

// ---------------------------------------------------------------- SSE live stream (/api/v1/stream)

let streamController = null;
let streamReconnectTimer = null;
let streamBackoffMs = STREAM_MIN_BACKOFF_MS;
let streamDisabledEpoch = -1;

function setStreamState(next) {
  if (state.streamState === next) return;
  state.streamState = next;
  updateConnLabel();
}

function stopStream() {
  clearTimeout(streamReconnectTimer);
  streamReconnectTimer = null;
  if (streamController) {
    streamController.abort();
    streamController = null;
  }
  streamBackoffMs = STREAM_MIN_BACKOFF_MS;
  setStreamState("idle");
}

function scheduleStreamReconnect(epoch) {
  if (epoch !== authEpoch || streamDisabledEpoch === epoch) return;
  clearTimeout(streamReconnectTimer);
  setStreamState("reconnecting");
  const jitter = Math.round(streamBackoffMs * (0.85 + Math.random() * 0.3));
  streamBackoffMs = Math.min(STREAM_MAX_BACKOFF_MS, streamBackoffMs * 2);
  streamReconnectTimer = setTimeout(() => {
    streamReconnectTimer = null;
    if (epoch === authEpoch && !document.hidden) startStream();
  }, jitter);
}

function handleLiveFlowEvent(ev) {
  if (!ev || typeof ev !== "object") return;
  if (ev.type === "request_flow") {
    state.arrivals.push(performance.now());
    const clientName = String(ev.client_name || "");
    const needRebuild = clientName && !NODES.c[clientName] && !NODES.c.__idle;
    if (clientName) {
      const prev = state.liveClients.get(clientName);
      state.liveClients.set(clientName, {
        client_name: clientName,
        restricted: Boolean(ev.scope_restricted || prev?.restricted),
        scope_summary: prev?.scope_summary || (ev.scope_restricted ? "scoped" : "all"),
        last_seen: ev.timestamp || new Date().toISOString(),
        last_model: ev.model || prev?.last_model || null,
        last_account: ev.account_id ? String(ev.account_id) : prev?.last_account || null,
        requests_total: (prev?.requests_total || 0) + 1,
      });
    }
    state.lastFlow = ev;
    if (ev.request_id && ev.streaming) {
      state.inFlight.set(String(ev.request_id), {
        ev,
        clientName,
        accountId: String(ev.account_id || ""),
        startedAt: performance.now(),
        lastPulseAt: performance.now(),
      });
    }
    if (needRebuild) buildFlow(true);
    else renderBuses();
    spawnFlowPulse(ev, { wave: true });

    // Update footer live flow note with one-click replay
    const note = $("ff-note");
    if (note) {
      const acctLbl = ev.account_label || ev.account_id || "account";
      const ttft = ev.ttft_ms != null ? ` · ${formatTtftStr(ev.ttft_ms)}` : "";
      note.innerHTML = `<button class="replay-btn" type="button" id="ff-replay" data-tip="Replay this request's signal flow pulse"><span>${esc(ev.client_name || "client")} → ${esc(acctLbl)} · ${esc(shortModel(ev.model))}${esc(ttft)}</span><span style="color:var(--copper)">↻</span></button>`;
      $("ff-replay")?.addEventListener("click", () => {
        if (state.lastFlow) spawnFlowPulse(state.lastFlow, { wave: true });
      });
    }

    // Feed live decision
    if (!state.eventsPaused) {
      const item = {
        timestamp: ev.timestamp || new Date().toISOString(),
        selected: ev.account_id,
        label: ev.account_label || ev.account_id,
        client_name: ev.client_name,
        model: ev.model,
        policy: ev.policy,
        via_affinity: ev.via_affinity,
        cache_bust: ev.cache_bust,
        ttft_ms: ev.ttft_ms,
        cache_hit_rate: ev.cache_hit_rate,
        reason: ev.cache_bust ? "mid-TTL cache bust" : ev.via_affinity ? "session affinity" : "live stream",
      };
      item._key = decisionKey(item);
      if (state.feedHolding) {
        state.feedQueue.push(item);
        if (state.feedQueue.length > 40) state.feedQueue.shift();
        $("hold-n").textContent = String(state.feedQueue.length);
      } else if (!state.seenEvents.has(item._key)) {
        state.seenEvents.add(item._key);
        state.events.unshift(item);
        state.events = state.events.slice(0, MAX_EVENTS);
        renderFeed(new Set([item._key]));
      }
    }
  } else if (ev.type === "request_end") {
    if (ev.request_id && state.inFlight.delete(String(ev.request_id))) {
      renderBuses();
    }
  } else if (ev.type === "topology_changed") {
    const label = ev.active_primary ? `${ev.active_primary} is now primary` : "Cluster topology changed";
    const gen = ev.generation != null ? ` (g${ev.generation}:${ev.seq ?? 0})` : "";
    toast(`${label}${gen}`, "ok");
    pushClusterLog(`${label}${gen}`, "copper");
    if (ev.active_primary) showPromo(ev.active_primary, "PROMOTED");
    if (state.mutations === 0) refreshCore();
  } else if (ev.type === "drill_result") {
    const ms = ev.elapsed_ms != null ? Number(ev.elapsed_ms) : null;
    if (ms != null) state.lastDrillMs = ms;
    const msg =
      ev.ok === false
        ? `Failover drill failed (${ms ?? "—"}ms): ${ev.detail || "see hub logs"}`
        : `Failover drill verified in ${ms ?? "—"}ms`;
    toast(msg, ev.ok === false ? "bad" : "ok");
    pushClusterLog(msg, ev.ok === false ? "red" : "emerald");
    if (ev.ok !== false && ev.to_hub && ms != null) showPromo(ev.to_hub, `DRILL · ${ms}ms`);
    if (state.mutations === 0) refreshCore();
  }
}

async function startStream() {
  if (streamController) return;
  const epoch = authEpoch;
  if (streamDisabledEpoch === epoch) return;

  const controller = new AbortController();
  streamController = controller;
  const headers = { Accept: "text/event-stream" };
  if (state.key) headers.Authorization = `Bearer ${state.key}`;

  try {
    const res = await fetch(`${API}/stream`, {
      method: "GET",
      headers,
      cache: "no-store",
      credentials: "same-origin",
      signal: controller.signal,
    });
    if (epoch !== authEpoch || controller.signal.aborted) return;

    if (res.status === 401 || res.status === 404 || res.status === 405 || res.status === 501) {
      streamController = null;
      streamDisabledEpoch = epoch;
      setStreamState("idle");
      return;
    }
    if (!res.ok || !res.body) {
      streamController = null;
      scheduleStreamReconnect(epoch);
      return;
    }

    streamBackoffMs = STREAM_MIN_BACKOFF_MS;
    setStreamState("live");

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (epoch !== authEpoch || controller.signal.aborted) {
        try {
          reader.cancel();
        } catch {
          /* ignore */
        }
        return;
      }
      if (done) break;
      buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
      let sep;
      while ((sep = buffer.indexOf("\n\n")) !== -1) {
        const block = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        const dataLines = [];
        for (const line of block.split("\n")) {
          if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
        }
        if (dataLines.length) {
          try {
            handleLiveFlowEvent(JSON.parse(dataLines.join("\n")));
          } catch {
            /* ignore malformed frame */
          }
        }
      }
    }
    if (streamController === controller) streamController = null;
    scheduleStreamReconnect(epoch);
  } catch (err) {
    if (streamController === controller) streamController = null;
    if (isAbort(err, controller.signal) || epoch !== authEpoch) return;
    scheduleStreamReconnect(epoch);
  }
}

function ensureStream() {
  if (document.hidden || streamController || streamReconnectTimer) return;
  if (streamDisabledEpoch === authEpoch) return;
  startStream();
}

// ---------------------------------------------------------------- dialogs

function openDialog(id) {
  const d = $(id);
  if (d && !d.open) d.showModal();
}

function applyApiKeyProviderHints(provider) {
  const meta = PROVIDER_META[provider] ?? PROVIDER_META.anthropic;
  $("api-key-secret").placeholder = meta.keyPlaceholder || "sk-…";
  $("api-key-base-url").placeholder = meta.baseUrlPlaceholder || "https://api.openai.com";
  $("api-key-label").placeholder = meta.labelPlaceholder || "e.g. provider-work";
}

function openApiKeyDialog(defaultProvider = "anthropic") {
  const dialog = $("api-key-dialog");
  if (!dialog) return;
  const errEl = $("api-key-error");
  errEl.textContent = "";
  errEl.hidden = true;
  const provider = PROVIDER_META[defaultProvider] ? defaultProvider : "anthropic";
  $("api-key-provider").value = provider;
  applyApiKeyProviderHints(provider);
  $("api-key-label").value = "";
  $("api-key-secret").value = "";
  $("api-key-base-url").value = "";
  $("api-key-capacity").value = "1";
  $("api-key-tags").value = "";
  $("api-key-overage-guard").checked = true;
  $("api-key-submit").disabled = false;
  if (!dialog.open) dialog.showModal();
  $("api-key-label").focus();
}

let openLoginClaudeDialog = () => {};

function wireDialogs() {
  // Close on backdrop click
  $$("dialog").forEach((d) =>
    d.addEventListener("click", (e) => {
      if (e.target === d) d.close();
    }),
  );

  // Management key dialog
  const keyDlg = $("key-dialog");
  $("key-button").addEventListener("click", () => openKeyDialog());
  $("key-cancel").addEventListener("click", () => keyDlg.close());
  $("key-clear").addEventListener("click", () => {
    setKey("");
    keyDlg.close();
    toast("Key forgotten for this tab", "ok");
  });
  $("key-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const val = $("key-input").value.trim();
    if (!val) {
      toast("Paste a management key first", "warn");
      return;
    }
    setKey(val);
    keyDlg.close();
    refreshAll();
  });

  // Add API Key dialog
  const apiDlg = $("api-key-dialog");
  const clearSecret = () => {
    const el = $("api-key-secret");
    if (el) el.value = "";
  };
  $("add-api-key-btn").addEventListener("click", () => openApiKeyDialog("anthropic"));
  $("api-key-provider").addEventListener("change", (e) => applyApiKeyProviderHints(e.target.value));
  $("api-key-cancel").addEventListener("click", () => {
    clearSecret();
    apiDlg.close();
  });
  apiDlg.addEventListener("close", clearSecret);
  $("api-key-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("api-key-error");
    const submitBtn = $("api-key-submit");
    const showErr = (msg) => {
      errEl.textContent = msg;
      errEl.hidden = false;
    };
    const provider = $("api-key-provider").value.trim() || "anthropic";
    const label = $("api-key-label").value.trim();
    const apiKey = $("api-key-secret").value.trim();
    const baseUrl = ($("api-key-base-url").value || "").trim();
    const capacityRaw = Number($("api-key-capacity").value);
    const rawTags = $("api-key-tags").value;
    const allowOverage = !$("api-key-overage-guard").checked;

    if (!label) return showErr("Account label is required.");
    if (!apiKey) return showErr("API key is required.");
    if (baseUrl && !/^https?:\/\//i.test(baseUrl)) return showErr("Base URL must start with http:// or https://.");
    if (!Number.isFinite(capacityRaw) || capacityRaw <= 0) return showErr("Capacity weight must be a positive number.");

    const tags = rawTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    const payload = {
      provider,
      label,
      api_key: apiKey,
      capacity_weight: capacityRaw,
      allow_overage: allowOverage,
      tags,
    };
    if (baseUrl) payload.base_url = baseUrl;

    errEl.hidden = true;
    submitBtn.disabled = true;
    clearSecret();
    try {
      await mutate(async () => {
        const created = await api("POST", "/accounts/api-key", payload);
        const shownLabel = created?.config?.label || label;
        toast(`Added API key account ${shownLabel}`, "ok");
        pushClusterLog(`account added · ${shownLabel} (${provider})`, "emerald");
      });
      apiDlg.close();
    } catch (err) {
      if (err.status === 401) apiDlg.close();
      else if (!err.quiet) showErr(err.message || "Could not add API key account.");
    } finally {
      clearSecret();
      submitBtn.disabled = false;
    }
  });

  // Login Claude PKCE dialog
  const loginDlg = $("login-claude-dialog");
  let pendingLoginId = null;
  let pendingAuthUrl = "";
  const errEl = $("login-claude-error");
  const startWrap = $("login-claude-step-start");
  const finishWrap = $("login-claude-step-finish");
  const startBtn = $("login-claude-start-btn");
  const openLink = $("login-claude-open-link");
  const urlBox = $("login-claude-url");
  const copyBtn = $("login-claude-copy-btn");
  const codeInput = $("login-claude-code");
  const submitBtn = $("login-claude-submit");

  const showLoginErr = (msg) => {
    errEl.textContent = msg;
    errEl.hidden = false;
  };
  const resetLogin = () => {
    pendingLoginId = null;
    pendingAuthUrl = "";
    errEl.hidden = true;
    errEl.textContent = "";
    codeInput.value = "";
    urlBox.textContent = "";
    startWrap.hidden = false;
    finishWrap.hidden = true;
    startBtn.disabled = false;
    submitBtn.disabled = true;
    openLink.setAttribute("href", "#");
  };
  openLoginClaudeDialog = () => {
    resetLogin();
    $("login-claude-label").value = "";
    $("login-claude-capacity").value = "6.5";
    $("login-claude-tags").value = "";
    if (!loginDlg.open) loginDlg.showModal();
    $("login-claude-label").focus();
  };
  $("login-claude-btn").addEventListener("click", () => openLoginClaudeDialog());
  $("login-claude-cancel").addEventListener("click", () => {
    resetLogin();
    loginDlg.close();
  });
  loginDlg.addEventListener("close", resetLogin);
  startBtn.addEventListener("click", async () => {
    errEl.hidden = true;
    startBtn.disabled = true;
    try {
      const data = await api("POST", "/login/claude/start", {});
      const safeUrl = safeHttpUrl(data?.authorize_url);
      if (!data?.login_id || !safeUrl) throw new Error("Hub did not return a valid login URL.");
      pendingLoginId = String(data.login_id);
      pendingAuthUrl = safeUrl;
      openLink.setAttribute("href", pendingAuthUrl);
      urlBox.textContent = pendingAuthUrl;
      startWrap.hidden = true;
      finishWrap.hidden = false;
      submitBtn.disabled = false;
      codeInput.focus();
    } catch (err) {
      if (err.status === 401) loginDlg.close();
      else if (!err.quiet) showLoginErr(err.message || "Could not start Claude login.");
      startBtn.disabled = false;
    }
  });
  copyBtn.addEventListener("click", async () => {
    if (!pendingAuthUrl) return;
    try {
      await navigator.clipboard.writeText(pendingAuthUrl);
      toast("Sign-in URL copied", "ok");
    } catch {
      toast("Copy failed — use Open Anthropic sign-in", "bad");
    }
  });
  $("login-claude-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const label = $("login-claude-label").value.trim();
    const capacityRaw = Number($("login-claude-capacity").value);
    const rawTags = $("login-claude-tags").value;
    const code = codeInput.value.trim();
    if (!pendingLoginId) return showLoginErr("Generate a sign-in link first.");
    if (!label) return showLoginErr("Account label is required.");
    if (!Number.isFinite(capacityRaw) || capacityRaw <= 0) return showLoginErr("Capacity weight must be a positive number.");
    if (!code) return showLoginErr("Paste the code#state string returned by Anthropic.");
    const tags = rawTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);

    errEl.hidden = true;
    submitBtn.disabled = true;
    codeInput.value = "";
    try {
      await mutate(async () => {
        const created = await api("POST", "/login/claude/finish", {
          login_id: pendingLoginId,
          code,
          label,
          capacity: capacityRaw,
          tags: tags.length ? tags : undefined,
        });
        const shownLabel = created?.config?.label || label;
        toast(`Signed in Claude account ${shownLabel}`, "ok");
        pushClusterLog(`claude account signed in · ${shownLabel}`, "emerald");
      });
      loginDlg.close();
    } catch (err) {
      if (err.status === 401) loginDlg.close();
      else if (!err.quiet) {
        showLoginErr(err.message || "Could not complete Claude login.");
        submitBtn.disabled = false;
      }
    }
  });

  // Antigravity setup dialog
  $("agy-sensor-close")?.addEventListener("click", () => $("agy-sensor-dialog")?.close());
}

// ---------------------------------------------------------------- interaction wiring

function wireInteractions() {
  // Provider strip clicks
  $("provider-strip")?.addEventListener("click", (e) => {
    const b = e.target.closest?.(".pchip");
    if (!b) return;
    if (b.id === "chip-agy") {
      openDialog("agy-sensor-dialog");
      return;
    }
    if (b.dataset.add) {
      openApiKeyDialog(b.dataset.prov);
      return;
    }
    state.providerFilter = state.providerFilter === b.dataset.prov ? null : b.dataset.prov;
    renderBoard();
  });

  // Account board clicks (override clear pill + ⋯ menu)
  $("board")?.addEventListener("click", (e) => {
    const clr = e.target.closest?.("[data-clear]");
    if (clr) {
      const id = clr.dataset.clear;
      const acct = state.accounts.find((x) => x.id === id);
      if (acct) {
        act(`clear:${id}`, () => api("DELETE", `/route/override/${encodeURIComponent(id)}`), `Cleared override on ${acct.label}`);
      }
      return;
    }
    const mb = e.target.closest?.("[data-menu]");
    if (mb) openAccountMenu(mb);
  });

  // Routing policy segmented control
  const polGroup = $("policy");
  polGroup?.addEventListener("click", (e) => {
    const btn = e.target.closest?.("button[data-policy]");
    if (!btn || btn.getAttribute("aria-checked") === "true") return;
    updatePolicy(btn.dataset.policy);
  });
  polGroup?.addEventListener("keydown", (e) => {
    if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
    const buttons = [...polGroup.querySelectorAll("button")];
    const i = buttons.indexOf(document.activeElement);
    if (i < 0) return;
    e.preventDefault();
    buttons[(i + (e.key === "ArrowRight" ? 1 : buttons.length - 1)) % buttons.length].focus();
  });

  // Route explain form
  $("explain-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    runExplain();
  });

  // Capacity oracle tabs
  $("oracle-roles")?.addEventListener("click", (e) => {
    const btn = e.target.closest?.("button[data-role]");
    if (!btn) return;
    runOracle(btn.dataset.role);
  });

  // Cluster actions (Make Primary, Failover Drill, Planned Failback, Standby banner promote)
  $("cluster")?.addEventListener("click", (e) => {
    const p = e.target.closest?.("[data-promote]");
    if (p) transferPrimary(p.dataset.promote);
  });
  $("ro-promote")?.addEventListener("click", () => {
    const selfId = state.status?.node_id;
    if (selfId) transferPrimary(selfId);
  });
  $("failover-drill")?.addEventListener("click", async () => {
    if (state.busy.has("drill")) return;
    if (!confirm("Run a live failover drill? The cluster will test standby promotion and report measured latency.")) return;
    state.busy.add("drill");
    $("drill-led")?.classList.add("blink");
    renderStatus();
    try {
      await mutate(async () => {
        try {
          const res = await api("POST", "/cluster/drill", {});
          if (res?.elapsed_ms != null) {
            state.lastDrillMs = Number(res.elapsed_ms);
            const msg =
              res.ok === false
                ? `Failover drill failed (${res.elapsed_ms}ms): ${res.detail || "see hub logs"}`
                : `Failover drill verified in ${res.elapsed_ms}ms`;
            toast(msg, res.ok === false ? "bad" : "ok");
            pushClusterLog(msg, res.ok === false ? "red" : "emerald");
          } else {
            toast(res?.message || "Failover drill complete", "ok");
          }
        } catch (err) {
          if (err.status !== 401 && !err.quiet) toast(err.message || "Failover drill failed", "bad");
        } finally {
          state.busy.delete("drill");
          $("drill-led")?.classList.remove("blink");
        }
      });
    } finally {
      renderStatus();
    }
  });
  $("failback")?.addEventListener("click", async () => {
    if (state.busy.has("failback")) return;
    if (!confirm("Start a planned failback? The preferred hub takes the primary role back once in sync.")) return;
    state.busy.add("failback");
    renderStatus();
    try {
      await mutate(async () => {
        try {
          const res = await api("POST", "/cluster/failback");
          const msg = res?.message || "Planned failback started";
          toast(msg, "ok");
          pushClusterLog(msg, "copper");
        } catch (err) {
          if (err.status !== 401 && !err.quiet) toast(err.message || "Planned failback failed", "bad");
        } finally {
          state.busy.delete("failback");
        }
      });
    } finally {
      renderStatus();
    }
  });

  // Client key circuit breaker switches
  $("keys-list")?.addEventListener("click", (e) => {
    const b = e.target.closest?.("[data-key-btn]");
    if (!b) return;
    const entry = state.keys.find((k) => String(k.name) === b.dataset.keyBtn);
    if (entry) toggleKeyPause(entry);
  });

  // Decision feed interactions
  $("feed")?.addEventListener("click", (e) => {
    if (e.target.closest?.(".insp .x")) {
      closeFeedInspector();
      return;
    }
    const row = e.target.closest?.(".frow[data-ev-key]");
    if (!row) return;
    const key = row.dataset.evKey;
    if (state.selectedDecisionKey === key) {
      closeFeedInspector();
      return;
    }
    const ev = state.events.find((x) => x._key === key);
    if (ev) openFeedInspector(row, ev);
  });
  $("feed-resume")?.addEventListener("click", () => closeFeedInspector());
  $("feed-toggle")?.addEventListener("click", () => {
    state.eventsPaused = !state.eventsPaused;
    const btn = $("feed-toggle");
    btn.setAttribute("aria-pressed", String(!state.eventsPaused));
    $("feed-toggle-text").textContent = state.eventsPaused ? "Paused" : "Live · 5s";
    $("feed-led").className = `led ${state.eventsPaused ? "" : "emerald"}`;
    $("feed-note").textContent = state.eventsPaused ? "paused · new decisions not shown" : "click a row to explain";
    if (!state.eventsPaused) refreshEvents();
  });
}

// ---------------------------------------------------------------- polling & boot

function renderAllViews() {
  renderStatus();
  renderTelemetry();
  renderBoard();
  renderSensors();
  renderKeys();
  renderCluster();
  buildFlow();
}

async function refreshCore() {
  const cycle = beginCycle("core");
  const results = await Promise.allSettled([
    api("GET", "/status", undefined, cycle.opts),
    api("GET", "/accounts", undefined, cycle.opts),
    api("GET", "/cluster/peers", undefined, cycle.opts),
    api("GET", "/forecast", undefined, cycle.opts),
    api("GET", "/telemetry", undefined, cycle.opts),
    api("GET", "/keys", undefined, cycle.opts),
    api("GET", "/sensors", undefined, cycle.opts),
  ]);
  cycle.done();
  if (!cycle.isCurrent()) return;

  const [status, accounts, peers, forecast, telemetry, keys, sensors] = results;
  if (status.status === "fulfilled") state.status = status.value;
  if (accounts.status === "fulfilled") state.accounts = listOf(accounts.value, "accounts").map(normalizeAccount);
  if (peers.status === "fulfilled") state.peers = peers.value;
  if (forecast.status === "fulfilled" && forecast.value && typeof forecast.value === "object") {
    state.forecast = forecast.value;
    state.forecastFetchedAt = Date.now();
  }
  if (telemetry.status === "fulfilled" && telemetry.value && typeof telemetry.value === "object") {
    state.telemetry = telemetry.value;
  }
  if (keys.status === "fulfilled" && keys.value) {
    const entries = listOf(keys.value, "entries");
    state.keys = entries.length ? entries : listOf(keys.value, "keys").map((name) => ({ name: String(name), scope: null }));
  }
  if (sensors.status === "fulfilled") {
    state.sensors = listOf(sensors.value, "sensors");
  }

  const connected = results.some((r) => r.status === "fulfilled");
  if (connected) {
    state.authPrompted = false;
    ensureStream();
  }

  renderAllViews();

  const sig = state.accounts
    .map((a) => `${a.id}:${a.enabled}:${a.observedAt ?? ""}:${a.override?.kind ?? ""}`)
    .join("|");
  if (connected && (!state.explainedOnce || sig !== state.lastAccountsSig)) {
    state.explainedOnce = true;
    state.lastAccountsSig = sig;
    if (state.accounts.length) runExplain();
    runOracle(state.oracleRole);
  } else if (connected && !state.oracleLoadedOnce) {
    state.oracleLoadedOnce = true;
    runOracle(state.oracleRole);
  }
}

async function refreshEvents() {
  const cycle = beginCycle("events");
  try {
    const data = await api("GET", "/events", undefined, cycle.opts);
    if (!cycle.isCurrent()) return;
    const incoming = listOf(data, "events")
      .map((ev) => ({ ...ev, _key: decisionKey(ev) }))
      .sort((x, y) => Date.parse(y.timestamp) - Date.parse(x.timestamp))
      .slice(0, MAX_EVENTS);

    const first = state.seenEvents.size === 0;
    const fresh = new Set(first ? [] : incoming.filter((e) => !state.seenEvents.has(e._key)).map((e) => e._key));
    for (const ev of incoming) state.seenEvents.add(ev._key);

    if (state.feedHolding) {
      for (const ev of incoming) {
        if (fresh.has(ev._key)) state.feedQueue.push(ev);
      }
      if (state.feedQueue.length > 40) state.feedQueue = state.feedQueue.slice(-40);
      $("hold-n").textContent = String(state.feedQueue.length);
      return;
    }

    // Merge with any live SSE events that haven't been flushed out
    const byKey = new Map();
    for (const ev of state.events) byKey.set(ev._key, ev);
    for (const ev of incoming) {
      const existing = byKey.get(ev._key);
      byKey.set(ev._key, existing ? { ...existing, ...ev } : ev);
    }
    state.events = [...byKey.values()]
      .sort((x, y) => Date.parse(y.timestamp) - Date.parse(x.timestamp))
      .slice(0, MAX_EVENTS);
    renderFeed(fresh);
  } catch {
    /* aborted, stale, or reflected in connection state */
  } finally {
    cycle.done();
  }
}

async function refreshAll() {
  await Promise.all([refreshCore(), state.eventsPaused ? null : refreshEvents()]);
}

function startTimers() {
  const tickClock = () => {
    const el = $("clock");
    if (el) el.textContent = clock(new Date());
  };
  tickClock();
  setInterval(tickClock, 1000);

  setInterval(() => {
    const now = performance.now();
    state.arrivals = state.arrivals.filter((t) => now - t < 60_000);
    // Prune any stale in-flight entries (>3m safety cap) and emit live stream ripples while active
    let changed = false;
    for (const [reqId, item] of state.inFlight.entries()) {
      if (now - item.startedAt > 180_000) {
        state.inFlight.delete(reqId);
        changed = true;
      } else if (now - item.lastPulseAt >= 850) {
        item.lastPulseAt = now;
        spawnFlowPulse(item.ev);
      }
    }
    if (changed) renderBuses();
    const rpmEl = $("ff-rpm");
    const flEl = $("ff-flight");
    if (rpmEl) rpmEl.textContent = String(state.arrivals.length);
    if (flEl) flEl.textContent = String(Math.max(state.inFlight.size, pulses.length));
  }, 400);

  setInterval(() => {
    if (!document.hidden && state.mutations === 0) refreshCore();
  }, CORE_POLL_MS);

  setInterval(() => {
    if (!document.hidden && !state.eventsPaused) refreshEvents();
  }, EVENTS_POLL_MS);

  setInterval(() => {
    if (!document.hidden) {
      renderTelemetry();
      renderBoard();
      renderSensors();
      renderWake();
      renderFlowNodes();
    }
  }, TICK_MS);

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      if (state.conn === "online") ensureStream();
      if (state.mutations === 0) refreshAll();
    }
  });

  let rzTimer;
  window.addEventListener("resize", () => {
    clearTimeout(rzTimer);
    rzTimer = setTimeout(() => {
      if (flowWidth() !== FW) buildFlow(true);
    }, 150);
  });
}

// Boot
wireDialogs();
wireInteractions();
updateKeyButton();
renderAllViews();
refreshAll();
startTimers();
requestAnimationFrame(animatePulses);
