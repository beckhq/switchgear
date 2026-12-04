// switchgear management console — dependency-free ES module, served from web/dist by rust-embed.
//
// Native API (all under /api/v1, management key as `Authorization: Bearer …`):
//   GET    status                     { role, node_id?, policy?, generation?, seq?, overrides?, overage_guard_pct?, passthrough? }
//   GET    accounts                   AccountRecord[] | { accounts: AccountRecord[] }  (+ optional `override`)
//   POST   accounts/api-key           { provider?, label, api_key, capacity_weight?, allow_overage?, tags?, base_url? }
//   POST   accounts/:id/toggle        { enabled }
//   POST   accounts/:id/tags          { tags }   (AccountRecord.config.tags, shown as pills)
//   GET    route/explain?provider=&model=[&client=<key name>]   RouteExplanation
//   PUT    route/policy               { policy }
//   POST   route/override             { account_id, kind, duration_secs }
//   DELETE route/override/:account_id
//   GET    events                     RoutingEvent[] | { events: RoutingEvent[] }
//   GET    cluster/peers              PeerStatus[] | { local?, peers: PeerStatus[] }
//   POST   cluster/failback
//   POST   cluster/transfer           { target_hub_id }
//   POST   cluster/drill              {}
//   GET    telemetry                  TelemetrySnapshot
//   GET    forecast                   PoolForecast
//   GET    sensors                    { sensors: ExternalSensorReading[] }
//   POST   sensors/refresh            { sensors: ExternalSensorReading[] }
//   GET    keys                       { keys: string[], entries: { name, scope, paused, background, max_requests_per_hour, max_tokens_per_hour, requests_1h, tokens_1h, tripped }[] }
//   PATCH  keys/:name                 { paused?, background?, max_requests_per_hour?, max_tokens_per_hour?, allowed_accounts?, allowed_tags? }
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

const POLICY_LABELS = {
  "drain-expiring": "Drain expiring",
  "paced-balance": "Paced balance",
  "fill-first": "Fill first",
};

const PROVIDER_META = {
  anthropic: {
    name: "Anthropic",
    compat: "claude",
    keyPlaceholder: "sk-ant-…",
    baseUrlPlaceholder: "https://api.anthropic.com",
    labelPlaceholder: "e.g. anthropic-work",
  },
  openai: {
    name: "OpenAI / Codex",
    compat: "codex",
    keyPlaceholder: "sk-…",
    baseUrlPlaceholder: "https://api.openai.com",
    labelPlaceholder: "e.g. openai-prod",
  },
  gemini: {
    name: "Google Gemini",
    compat: "gemini",
    keyPlaceholder: "AIza…",
    baseUrlPlaceholder: "https://generativelanguage.googleapis.com",
    labelPlaceholder: "e.g. gemini-dev",
  },
  xai: {
    name: "xAI / Grok",
    compat: "grok",
    keyPlaceholder: "xai-…",
    baseUrlPlaceholder: "https://api.x.ai",
    labelPlaceholder: "e.g. xai-grok",
  },
  openrouter: {
    name: "OpenRouter",
    compat: "openrouter",
    keyPlaceholder: "sk-or-…",
    baseUrlPlaceholder: "https://openrouter.ai/api",
    labelPlaceholder: "e.g. openrouter-main",
  },
  vercel: {
    name: "Vercel AI Gateway",
    compat: "vercel",
    keyPlaceholder: "vck_…",
    baseUrlPlaceholder: "https://ai-gateway.vercel.sh",
    labelPlaceholder: "e.g. vercel-gateway",
  },
  typesafe: {
    name: "TypeSafe Jev",
    compat: "jev",
    keyPlaceholder: "jv_live_…",
    baseUrlPlaceholder: "https://api.typesafe.ai",
    labelPlaceholder: "e.g. typesafe-jev",
  },
  "openai-compat": {
    name: "OpenAI-Compat",
    compat: "openai-compat",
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
  liveClients: new Map(),
  lastFlow: null,
  selectedClient: null,
  hoveredClient: null,
  streamState: "idle",
  seenEvents: new Set(),
  eventsPaused: false,
  authPrompted: false,
  explainedOnce: false,
  busy: new Set(),
  mutations: 0, // in-flight mutations; periodic polls wait for them
};

// ---------------------------------------------------------------- request ordering
//
// Every refresh cycle takes a number from the monotonic `requestGen` and records it as its
// kind's current generation; starting a newer cycle (or a mutation) aborts the old one and
// supersedes its generation. `authEpoch` changes whenever the management key is set or
// cleared. A response is applied only while both still match, so a slow poll that started
// before a toggle/pin/pause can't overwrite its result, and an old key's 401 can't reopen
// the key prompt after a newer key worked.

let requestGen = 0;
let authEpoch = 0;
const currentGen = { core: 0, events: 0, explain: 0 };
const inflight = { core: null, events: null, explain: null };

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

/** Aborts and supersedes any in-flight cycle of `kind` without starting a new one. */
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

// ---------------------------------------------------------------- storage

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
    /* private mode or blocked storage: the key lives in memory for this page */
  }
}

// ---------------------------------------------------------------- DOM helper

/** h("div", { class: "x", data: { a: 1 }, style: { "--pct": "4%" }, onclick }, ...children) */
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "data") for (const [dk, dv] of Object.entries(v)) el.dataset[dk] = dv;
    else if (k === "style") for (const [sk, sv] of Object.entries(v)) el.style.setProperty(sk, sv);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

const pill = (text, tone = "", title) => h("span", { class: `pill ${tone}`.trim(), title }, text);
const lamp = (tone) => h("span", { class: `lamp ${tone}`, "aria-hidden": "true" });

/** Creates an SVG element safely via createElementNS + textContent/createTextNode. */
function svgEl(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "data") for (const [dk, dv] of Object.entries(v)) el.dataset[dk] = String(dv);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

// ---------------------------------------------------------------- formatting

const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));
const pct = (fraction, digits = 0) => `${(fraction * 100).toFixed(digits)}%`;

function duration(secs) {
  if (secs == null || !Number.isFinite(secs)) return "—";
  secs = Math.max(0, Math.round(secs));
  const d = Math.floor(secs / 86400);
  const hr = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${hr}h`;
  if (hr > 0) return `${hr}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${secs}s`;
}

function capacity(weight) {
  const w = Number(weight) || 1;
  return `${Number.isInteger(w) ? w : w.toFixed(1)}×`;
}

function clock(ts) {
  const d = new Date(ts);
  return Number.isNaN(d.getTime())
    ? "—"
    : d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function signed(fraction) {
  const v = Math.round(fraction * 100);
  return `${v >= 0 ? "+" : "−"}${Math.abs(v)}%`;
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
  if (hours == null || !Number.isFinite(Number(hours))) return "Idle";
  const hVal = Math.max(0, Number(hours));
  if (hVal >= 24) return `${(hVal / 24).toFixed(1)}d runway`;
  if (hVal >= 1) return `${hVal.toFixed(1)}h runway`;
  return `${Math.max(1, Math.round(hVal * 60))}m runway`;
}

function formatTtft(ms) {
  if (ms == null || !Number.isFinite(Number(ms))) return "—";
  const n = Math.max(0, Number(ms));
  if (n >= 10_000) return `${(n / 1000).toFixed(2)}s`;
  return `${Math.round(n)}ms`;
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
    const u = new URL(rawUrl);
    return u.host || String(rawUrl);
  } catch {
    return String(rawUrl).replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
  }
}

// ---------------------------------------------------------------- API

class ApiError extends Error {
  constructor(status, message, { aborted = false, stale = false } = {}) {
    super(message);
    this.status = status;
    this.aborted = aborted; // cancelled by a newer cycle: never shown
    this.stale = stale; // sent under a key that has since changed: never shown
  }
  get quiet() {
    return this.aborted || this.stale;
  }
}

const isAbort = (err, signal) => err?.name === "AbortError" || Boolean(signal?.aborted);

/**
 * Calls the hub. `epoch` is the `authEpoch` the request belongs to (the current one by
 * default): once the key changes, its connection and auth outcomes no longer touch the UI.
 */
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

// ---------------------------------------------------------------- connection & auth

function setConn(next) {
  if (state.conn === next) return;
  state.conn = next;
  const el = $("conn");
  el.dataset.state = next;
  el.querySelector(".conn-text").textContent =
    { online: "online", offline: "offline", auth: "key required", connecting: "connecting" }[next] ?? next;
  document.querySelector(".console").classList.toggle("is-stale", next === "offline");
  renderBanner();
}

function renderBanner() {
  const banner = $("banner");
  banner.replaceChildren();
  if (state.conn === "offline") {
    banner.dataset.tone = "bad";
    banner.append("Hub unreachable. Showing the last known state; retrying every 10s.");
    banner.append(h("button", { class: "btn btn-small", type: "button", onclick: () => refreshAll() }, "Retry now"));
    banner.hidden = false;
  } else if (state.conn === "auth") {
    banner.dataset.tone = "warn";
    banner.append("This console needs the hub's management key.");
    banner.append(h("button", { class: "btn btn-small btn-copper", type: "button", onclick: () => openKeyDialog() }, "Enter key"));
    banner.hidden = false;
  } else {
    banner.hidden = true;
  }
}

function requestKey(reason) {
  if (state.authPrompted) return; // once per failure streak; the banner keeps offering it
  state.authPrompted = true;
  openKeyDialog(reason);
}

function openKeyDialog(reason) {
  const dialog = $("key-dialog");
  const reasonEl = $("key-reason");
  reasonEl.textContent = reason || "";
  reasonEl.hidden = !reason;
  $("key-input").value = "";
  if (!dialog.open) dialog.showModal();
  $("key-input").focus();
}

function updateKeyButton() {
  $("key-button-text").textContent = state.key ? "Key ✓" : "Key";
  $("key-button").title = state.key ? "Management key set for this tab" : "Set the management key";
}

function wireKeyDialog() {
  const dialog = $("key-dialog");
  $("key-button").addEventListener("click", () => openKeyDialog());
  $("key-cancel").addEventListener("click", () => dialog.close());
  $("key-clear").addEventListener("click", () => {
    setKey("");
    dialog.close();
    toast("Key forgotten for this tab");
  });
  $("key-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const value = $("key-input").value.trim();
    if (!value) return;
    setKey(value);
    dialog.close();
    refreshAll();
  });
}

function applyApiKeyProviderHints(provider) {
  const meta = PROVIDER_META[provider] ?? PROVIDER_META.anthropic;
  const secretInput = $("api-key-secret");
  const baseUrlInput = $("api-key-base-url");
  const labelInput = $("api-key-label");
  if (secretInput) secretInput.placeholder = meta.keyPlaceholder || "sk-…";
  if (baseUrlInput) baseUrlInput.placeholder = meta.baseUrlPlaceholder || "https://api.openai.com";
  if (labelInput) labelInput.placeholder = meta.labelPlaceholder || "e.g. provider-work";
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
  const baseUrlInput = $("api-key-base-url");
  if (baseUrlInput) baseUrlInput.value = "";
  $("api-key-capacity").value = "1";
  $("api-key-tags").value = "";
  $("api-key-overage-guard").checked = true;
  $("api-key-submit").disabled = false;
  if (!dialog.open) dialog.showModal();
  $("api-key-label").focus();
}

function wireApiKeyDialog() {
  const dialog = $("api-key-dialog");
  const openBtn = $("add-api-key-btn");
  if (!dialog || !openBtn) return;

  const clearSecret = () => {
    const input = $("api-key-secret");
    if (input) input.value = "";
  };

  openBtn.addEventListener("click", () => openApiKeyDialog());
  $("api-key-provider")?.addEventListener("change", (e) => {
    applyApiKeyProviderHints(e.target.value);
  });
  $("api-key-cancel").addEventListener("click", () => {
    clearSecret();
    dialog.close();
  });
  dialog.addEventListener("close", clearSecret);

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
    const baseUrl = ($("api-key-base-url")?.value || "").trim();
    const capacityRaw = Number($("api-key-capacity").value);
    const rawTags = $("api-key-tags").value;
    const allowOverage = !$("api-key-overage-guard").checked;

    if (!label) {
      showErr("Account label is required.");
      return;
    }
    if (!apiKey) {
      showErr("API key is required.");
      return;
    }
    if (baseUrl && !/^https?:\/\//i.test(baseUrl)) {
      showErr("Base URL must start with http:// or https://.");
      return;
    }
    if (!Number.isFinite(capacityRaw) || capacityRaw <= 0) {
      showErr("Capacity weight must be a positive number.");
      return;
    }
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
      });
      dialog.close();
    } catch (err) {
      if (err.status === 401) {
        dialog.close();
      } else if (!err.quiet) {
        showErr(err.message || "Could not add API key account.");
      }
    } finally {
      clearSecret();
      submitBtn.disabled = false;
    }
  });
}

function wireLoginClaudeDialog() {
  const dialog = $("login-claude-dialog");
  const openBtn = $("login-claude-btn");
  if (!dialog || !openBtn) return;

  let pendingLoginId = null;
  let pendingAuthorizeUrl = "";

  const errEl = $("login-claude-error");
  const startWrap = $("login-claude-step-start");
  const finishWrap = $("login-claude-step-finish");
  const startBtn = $("login-claude-start-btn");
  const openLink = $("login-claude-open-link");
  const copyBtn = $("login-claude-copy-btn");
  const codeInput = $("login-claude-code");
  const submitBtn = $("login-claude-submit");

  const showErr = (msg) => {
    errEl.textContent = msg;
    errEl.hidden = false;
  };
  const reset = () => {
    pendingLoginId = null;
    pendingAuthorizeUrl = "";
    errEl.hidden = true;
    errEl.textContent = "";
    if (codeInput) codeInput.value = "";
    startWrap.hidden = false;
    finishWrap.hidden = true;
    startBtn.disabled = false;
    submitBtn.disabled = true;
    openLink.setAttribute("href", "#");
  };

  openBtn.addEventListener("click", () => {
    reset();
    $("login-claude-label").value = "";
    $("login-claude-capacity").value = "6.5";
    $("login-claude-tags").value = "";
    dialog.showModal();
    $("login-claude-label").focus();
  });

  $("login-claude-cancel").addEventListener("click", () => {
    reset();
    dialog.close();
  });
  dialog.addEventListener("close", reset);

  startBtn.addEventListener("click", async () => {
    errEl.hidden = true;
    startBtn.disabled = true;
    try {
      const data = await api("POST", "/login/claude/start", {});
      if (!data?.login_id || !data?.authorize_url) {
        throw new Error("Hub did not return a login URL.");
      }
      pendingLoginId = String(data.login_id);
      pendingAuthorizeUrl = String(data.authorize_url);
      openLink.setAttribute("href", pendingAuthorizeUrl);
      startWrap.hidden = true;
      finishWrap.hidden = false;
      submitBtn.disabled = false;
      codeInput.focus();
    } catch (err) {
      if (err.status === 401) {
        dialog.close();
      } else if (!err.quiet) {
        showErr(err.message || "Could not start Claude login.");
      }
      startBtn.disabled = false;
    }
  });

  copyBtn.addEventListener("click", async () => {
    if (!pendingAuthorizeUrl) return;
    try {
      await navigator.clipboard.writeText(pendingAuthorizeUrl);
      toast("Sign-in URL copied", "ok");
    } catch {
      toast("Copy failed — use the Open Anthropic sign-in button", "bad");
    }
  });

  $("login-claude-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const label = $("login-claude-label").value.trim();
    const capacityRaw = Number($("login-claude-capacity").value);
    const rawTags = $("login-claude-tags").value;
    const code = codeInput.value.trim();

    if (!pendingLoginId) {
      showErr("Generate a sign-in link first.");
      return;
    }
    if (!label) {
      showErr("Account label is required.");
      return;
    }
    if (!Number.isFinite(capacityRaw) || capacityRaw <= 0) {
      showErr("Capacity weight must be a positive number.");
      return;
    }
    if (!code) {
      showErr("Paste the code#state string returned by Anthropic.");
      return;
    }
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
      });
      dialog.close();
    } catch (err) {
      if (err.status === 401) {
        dialog.close();
      } else if (!err.quiet) {
        showErr(err.message || "Could not complete Claude login.");
        submitBtn.disabled = false;
      }
    }
  });
}

// ---------------------------------------------------------------- toast

let toastTimer;
function toast(message, tone = "") {
  const el = $("toast");
  el.textContent = message;
  el.dataset.tone = tone;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 3200);
}

/**
 * Runs a mutation. Polls already in flight are cancelled and superseded (they may carry
 * pre-mutation state), periodic polls wait until it settles, and one fresh refresh follows.
 */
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
  renderBoard();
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
    renderBoard();
  }
}

// ---------------------------------------------------------------- model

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
    priority: c.priority,
    enabled: c.enabled !== false,
    allowOverage: Boolean(c.allow_overage),
    hasSessionLimit: c.has_session_limit,
    tags: Array.isArray(c.tags) ? c.tags.map(String).filter(Boolean) : [],
    baseUrl: c.base_url ? String(c.base_url).trim() : null,
    authType: String(raw.auth_type ?? c.auth_type ?? "").toLowerCase() || null,
    observedAt: raw.quota?.observed_at ?? null,
    session: raw.quota?.session_5h ?? null,
    weekly: raw.quota?.weekly_7d ?? null,
    overage: raw.quota?.overage ?? null,
    cooldownUntil: raw.health?.cooldown_until ?? null,
    cooldownReason: raw.health?.cooldown_reason ?? null,
    override,
    guardPct: raw.overage_guard_pct ?? state.status?.overage_guard_pct ?? DEFAULT_GUARD_PCT,
  };
}

/** Utilization, remaining burndown, reset countdown and linear pace for one quota window at `now` (ms). */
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
    surplus: elapsed != null ? elapsed - used : null, // > 0: more fuel left than time left
    rejected: w.status === "rejected" && !elapsedReset,
  };
}

function level(info) {
  if (!info) return "off";
  if (info.rejected || info.used >= 0.95) return "bad";
  if (info.used >= 0.8) return "warn";
  return "ok";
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

/** Capacity-weighted aggregate across enabled accounts that have the window. */
function aggregate(accounts, pick, now) {
  let weight = 0;
  let used = 0;
  let elapsed = 0;
  let paced = 0;
  let count = 0;
  for (const a of accounts) {
    if (!a.enabled) continue;
    const info = windowInfo(pick(a), now);
    if (!info) continue;
    count += 1;
    weight += a.capacity;
    used += info.used * a.capacity;
    if (info.elapsed != null) {
      elapsed += info.elapsed * a.capacity;
      paced += a.capacity;
    }
  }
  if (!count) return null;
  const avgUsed = used / weight;
  const avgElapsed = paced ? elapsed / paced : null;
  return {
    used: avgUsed,
    remaining: clamp(1 - avgUsed, 0, 1),
    elapsed: avgElapsed,
    expectedRemaining: avgElapsed != null ? clamp(1 - avgElapsed, 0, 1) : null,
    count,
    capacity: weight,
  };
}

// ---------------------------------------------------------------- rendering: header

function renderStatus() {
  const s = state.status || {};
  const role = String(s.role || s.cluster_role || "unknown").toLowerCase();
  const badge = $("role-badge");
  badge.dataset.role = role;
  badge.textContent = role === "unknown" ? "—" : role.toUpperCase();
  const passthroughBadge = $("passthrough-badge");
  if (passthroughBadge) passthroughBadge.hidden = !s.passthrough;
  const loginClaudeBtn = $("login-claude-btn");
  if (loginClaudeBtn) {
    loginClaudeBtn.hidden = !s.oauth_login_enabled;
    loginClaudeBtn.disabled = role === "standby";
  }
  const addKeyBtn = $("add-api-key-btn");
  if (addKeyBtn) {
    const isStandby = role === "standby";
    addKeyBtn.disabled = isStandby;
    addKeyBtn.title = isStandby
      ? "Standby hub is read-only; add API keys on the active primary"
      : "Add an official provider API key to this hub's encrypted vault";
  }
  const node = s.node_id ?? s.node?.id ?? "";
  const version = s.version ? ` · v${s.version}` : "";
  $("node-id").textContent = node ? `${node}${version}` : version.replace(" · ", "");
  renderPolicy(s.policy);
  const canCluster = role === "primary" || role === "standby";
  const failback = $("failback");
  failback.disabled = !canCluster || state.busy.has("failback");
  failback.title = canCluster ? "Hand the primary role back to the preferred hub" : "Only hubs in a cluster can fail back";
  const drill = $("failover-drill");
  if (drill) {
    drill.disabled = !canCluster || state.busy.has("drill");
    drill.title = canCluster
      ? "Run a live failover drill and measure standby promotion latency"
      : "Only hubs in a cluster can run a failover drill";
  }
  renderSensors();
}

function renderPolicy(policy) {
  for (const btn of document.querySelectorAll("#policy button")) {
    btn.setAttribute("aria-checked", String(btn.dataset.policy === policy));
    btn.tabIndex = btn.dataset.policy === policy || (!policy && btn.dataset.policy === "drain-expiring") ? 0 : -1;
  }
}

// ---------------------------------------------------------------- rendering: pool telemetry & fuel gauge

const RUNWAY_STATUS_META = {
  healthy: { label: "Healthy", pillTone: "ok", meterLevel: "ok", etaTone: "ok" },
  tight: { label: "Tight", pillTone: "warn", meterLevel: "warn", etaTone: "warn" },
  will_run_dry: { label: "Will Run Dry", pillTone: "bad", meterLevel: "bad", etaTone: "bad" },
};

function telemetryAccountById(id) {
  const list = state.telemetry?.accounts;
  if (!Array.isArray(list)) return null;
  return list.find((a) => String(a.account_id) === String(id)) ?? null;
}

function renderTelemetry() {
  const strip = $("telemetry-strip");
  const wasteBanner = $("waste-banner");
  const note = $("telemetry-note");
  const f = state.forecast;
  const t = state.telemetry;
  const now = Date.now();

  // Expiry waste alert banner (only shown when any account has expiry_waste_warning: true)
  const wasteAccounts = Array.isArray(f?.accounts) ? f.accounts.filter((a) => a.expiry_waste_warning) : [];
  if (wasteAccounts.length) {
    const items = wasteAccounts.map((a) => {
      const unused = a.projected_unused_at_reset_pct != null ? `${Math.round(a.projected_unused_at_reset_pct)}% unused` : "unused quota";
      const hrs = a.hours_until_reset != null ? ` · ↻ ${duration(a.hours_until_reset * 3600)}` : "";
      return pill(`${a.label || a.account_id} (${unused}${hrs})`, "warn", "Projected unused weekly quota at reset");
    });
    wasteBanner.replaceChildren(
      h("strong", {}, "Expiry waste alert"),
      h("span", {}, "Projected unused weekly quota at reset:"),
      h("div", { class: "waste-items" }, items),
    );
    wasteBanner.hidden = false;
  } else {
    wasteBanner.replaceChildren();
    wasteBanner.hidden = true;
  }

  if (!f && !t) {
    strip.replaceChildren(
      h("p", { class: "empty" }, state.conn === "online" ? "No telemetry or forecast data reported by this hub yet." : "Waiting for pool telemetry…"),
    );
    note.textContent = "";
    renderSensors();
    return;
  }

  // Card 1: Pool Runway / Fuel Gauge
  const statusKey = String(f?.status || "healthy").toLowerCase();
  const sm = f ? (RUNWAY_STATUS_META[statusKey] ?? RUNWAY_STATUS_META.healthy) : { label: "No data", pillTone: "muted", meterLevel: "off", etaTone: "muted" };
  const remPct = f?.overall_remaining_pct != null ? clamp(Number(f.overall_remaining_pct), 0, 100) : null;
  const fuelLevel = remPct == null ? "off" : sm.meterLevel !== "ok" ? sm.meterLevel : remPct <= 15 ? "bad" : remPct <= 30 ? "warn" : "ok";
  const fuelMeter = h(
    "div",
    {
      class: "meter meter-tall",
      data: { level: fuelLevel },
      role: "meter",
      "aria-label": "Pool weekly quota remaining",
      "aria-valuemin": "0",
      "aria-valuemax": "100",
      "aria-valuenow": remPct != null ? String(Math.round(remPct)) : "0",
    },
    h("span", { class: "meter-fill", style: { "--pct": `${remPct != null ? remPct.toFixed(1) : 0}%` } }),
  );

  const etaText = f ? formatRunway(f.runway_hours) : "—";
  const etaTone = !f || f.runway_hours == null ? "muted" : sm.etaTone;

  const elapsedSinceFetch = state.forecastFetchedAt ? Math.max(0, (now - state.forecastFetchedAt) / 1000) : 0;
  const refillSecs = f?.next_refill_in_secs != null ? Math.max(0, Number(f.next_refill_in_secs) - elapsedSinceFetch) : null;
  const refillGain = f?.next_refill_gain_pct != null ? `+${Math.round(Number(f.next_refill_gain_pct))}%` : "";
  const refillTarget = f?.next_refill_label || f?.next_refill_account || "";
  const refillText =
    refillSecs != null
      ? `↻ ${refillGain ? `${refillGain} ` : ""}in ${duration(refillSecs)}${refillTarget ? ` · ${refillTarget}` : ""}`
      : "No upcoming refill scheduled";

  const burnRate = f && Number(f.pool_burn_pct_per_hour) > 0 ? `${Number(f.pool_burn_pct_per_hour).toFixed(2)}%/h burn` : "0%/h burn";

  const fuelCard = h(
    "div",
    { class: "telem-card fuel-card" },
    h("div", { class: "telem-head" }, h("span", { class: "telem-title" }, "Pool runway · fuel gauge"), pill(sm.label, sm.pillTone)),
    h(
      "div",
      { class: "fuel-hero" },
      h(
        "span",
        { class: "fuel-pct" },
        remPct != null ? `${Math.round(remPct)}%` : "—",
        h("small", {}, f?.total_capacity > 0 ? `remaining · ${capacity(f.total_capacity)} pool` : "weekly remaining"),
      ),
      h("span", { class: "fuel-eta", data: { tone: etaTone } }, etaText),
    ),
    fuelMeter,
    h(
      "div",
      { class: "fuel-meta" },
      h("span", { class: "fuel-refill", title: "Next weekly quota refill" }, refillText),
      h("span", { class: "fuel-burn" }, burnRate),
    ),
    f?.summary ? h("p", { class: "fuel-summary" }, f.summary) : null,
  );

  // Card 2: Prompt Cache Efficiency
  const totals = t?.totals ?? null;
  const hitRate = t?.cache_hit_rate ?? null;
  const busts = Number(totals?.cache_busts ?? 0);
  const hitText = hitRate != null ? pct(clamp(Number(hitRate), 0, 1), 1) : "—";
  const hitClass = hitRate == null ? "" : hitRate >= 0.8 ? "ok" : hitRate >= 0.5 ? "info" : "warn";
  const savingsText = totals ? formatUsd(totals.estimated_cache_savings_usd) : "—";
  const spendText = totals ? formatUsd(totals.estimated_api_cost_usd) : "—";
  const bustsLabel = `${busts} ${busts === 1 ? "bust" : "busts"}`;
  const ttftText = formatTtft(totals?.ttft_ms_ewma);
  const totalTokens = totals
    ? Number(totals.input_tokens || 0) +
      Number(totals.output_tokens || 0) +
      Number(totals.cache_creation_input_tokens || 0) +
      Number(totals.cache_read_input_tokens || 0)
    : 0;
  const modelCount = t?.by_model && typeof t.by_model === "object" ? Object.keys(t.by_model).length : 0;

  const cacheHeadPill = !t
    ? pill("No data", "muted")
    : busts > 0
      ? pill(bustsLabel, "warn", "Sessions forced to switch accounts mid-TTL")
      : pill("0 busts", "ok", "Zero mid-TTL session account switches");

  const metricBox = (label, value, { tone = "", valClass = "", sub = "", title = "" } = {}) =>
    h(
      "div",
      { class: "metric-box", data: tone ? { tone } : undefined, title },
      h("span", { class: "metric-label" }, label),
      h("span", { class: `metric-val ${valClass}`.trim() }, value),
      sub ? h("span", { class: "metric-sub" }, sub) : null,
    );

  const cacheCard = h(
    "div",
    { class: "telem-card cache-card" },
    h("div", { class: "telem-head" }, h("span", { class: "telem-title" }, "Prompt cache efficiency"), cacheHeadPill),
    h(
      "div",
      { class: "cache-metrics" },
      metricBox("Cache hit", hitText, {
        valClass: hitClass,
        sub: totals?.cache_read_input_tokens ? `${compactNum(totals.cache_read_input_tokens)} read` : "prompt input",
        title: "cache_read_input_tokens / total prompt input tokens",
      }),
      metricBox("Cache savings", savingsText, {
        tone: totals?.estimated_cache_savings_usd > 0 ? "ok" : "",
        valClass: totals?.estimated_cache_savings_usd > 0 ? "ok" : "",
        sub: "saved",
        title: "Estimated API-equivalent USD saved by prompt cache reads",
      }),
      metricBox("API-equiv spend", spendText, {
        sub: "observed",
        title: "Estimated API-equivalent USD across observed tokens",
      }),
      metricBox("Cache busts", bustsLabel, {
        tone: busts > 0 ? "warn" : "ok",
        valClass: busts > 0 ? "warn" : "ok",
        sub: busts > 0 ? "mid-TTL switch" : "clean",
        title: "Active sessions forced to switch accounts mid-TTL",
      }),
      metricBox("TTFT EWMA", ttftText, {
        valClass: totals?.ttft_ms_ewma != null ? "info" : "",
        sub: "first token",
        title: "Exponentially weighted time-to-first-token",
      }),
    ),
    totals && Number(totals.requests_total) > 0
      ? h(
          "div",
          { class: "cache-foot" },
          h("span", {}, `${Number(totals.requests_total).toLocaleString()} requests · ${compactNum(totalTokens)} tokens`),
          modelCount > 0 ? h("span", {}, `${modelCount} ${modelCount === 1 ? "model" : "models"} observed`) : null,
        )
      : h("div", { class: "cache-foot" }, h("span", {}, "Metrics populate automatically as proxied requests stream through the hub.")),
  );

  strip.replaceChildren(fuelCard, cacheCard);
  note.textContent = `updated ${clock(now)}`;
  renderSensors();
}

// ---------------------------------------------------------------- rendering: external CLI sensors

const SENSOR_STATUS_META = {
  ok: { label: "OK", pillTone: "ok", lampTone: "ok", noteTone: "" },
  auth_required: { label: "AUTH NEEDED", pillTone: "warn", lampTone: "warn", noteTone: "warn" },
  not_installed: { label: "NOT INSTALLED", pillTone: "muted", lampTone: "", noteTone: "" },
  error: { label: "ERROR", pillTone: "bad", lampTone: "bad", noteTone: "bad" },
};

function sensorLevel(remainingPct) {
  if (remainingPct == null || !Number.isFinite(Number(remainingPct))) return "off";
  const p = clamp(Number(remainingPct), 0, 100);
  if (p <= 10) return "bad";
  if (p <= 30) return "warn";
  return "ok";
}

function formatSensorReset(bucket, now) {
  const hint = typeof bucket?.reset_hint === "string" ? bucket.reset_hint.trim() : "";
  const isoCandidate = bucket?.reset_at || (/^\d{4}-\d{2}-\d{2}T/.test(hint) ? hint : null);
  if (isoCandidate) {
    const ts = Date.parse(isoCandidate);
    if (Number.isFinite(ts)) {
      const secsLeft = (ts - now) / 1000;
      return secsLeft > 0 ? `↻ in ${duration(secsLeft)}` : "↻ resetting";
    }
  }
  if (!hint) return "";
  return hint.startsWith("↻") ? hint : `↻ ${hint}`;
}

async function refreshSensors() {
  const role = String(state.status?.role || state.status?.cluster_role || "").toLowerCase();
  if (role === "standby" || state.busy.has("sensors-refresh")) return;
  state.busy.add("sensors-refresh");
  renderSensors();
  try {
    const data = await api("POST", "/sensors/refresh", {});
    state.sensors = listOf(data, "sensors");
    toast("External CLI sensors refreshed", "ok");
  } catch (err) {
    if (err.status !== 401 && !err.quiet) {
      toast(err.message || "Could not refresh external sensors", "bad");
    }
  } finally {
    state.busy.delete("sensors-refresh");
    renderSensors();
  }
}

function renderSensors() {
  const strip = $("sensors-strip");
  if (!strip) return;
  const visible = (Array.isArray(state.sensors) ? state.sensors : []).filter((s) => {
    if (!s) return false;
    const status = String(s.status || "").toLowerCase();
    return status !== "disabled" && status !== "not_installed";
  });
  if (!visible.length) {
    strip.replaceChildren();
    strip.hidden = true;
    return;
  }

  const now = Date.now();
  const role = String(state.status?.role || state.status?.cluster_role || "").toLowerCase();
  const isStandby = role === "standby";
  const refreshing = state.busy.has("sensors-refresh");

  const cards = visible.map((sensor) => {
    const status = String(sensor.status || "error").toLowerCase();
    const meta = SENSOR_STATUS_META[status] ?? SENSOR_STATUS_META.error;
    const label = String(sensor.label || sensor.id || "External CLI");
    const source = typeof sensor.source === "string" ? sensor.source.trim() : "";
    const hasOverall =
      sensor.overall_remaining_pct != null && Number.isFinite(Number(sensor.overall_remaining_pct));
    const overallPct = hasOverall ? clamp(Number(sensor.overall_remaining_pct), 0, 100) : null;
    const overallLvl = sensorLevel(overallPct);
    const buckets = Array.isArray(sensor.buckets) ? sensor.buckets : [];

    const bucketEls = buckets.map((b) => {
      const name = String(b?.name || "Bucket");
      const rem = b?.remaining_pct != null && Number.isFinite(Number(b.remaining_pct))
        ? clamp(Number(b.remaining_pct), 0, 100)
        : 0;
      const lvl = sensorLevel(rem);
      const resetText = formatSensorReset(b, now);
      return h(
        "div",
        { class: "sensor-bucket" },
        h(
          "div",
          { class: "sensor-bucket-line" },
          h("span", { class: "sensor-bucket-name", title: name }, name),
          h("span", { class: "sensor-bucket-pct" }, `${Math.round(rem)}% left`),
        ),
        h(
          "div",
          {
            class: "meter",
            data: { level: lvl },
            role: "meter",
            "aria-label": `${name} remaining quota`,
            "aria-valuemin": "0",
            "aria-valuemax": "100",
            "aria-valuenow": String(Math.round(rem)),
          },
          h("span", { class: "meter-fill", style: { "--pct": `${rem.toFixed(1)}%` } }),
        ),
        resetText
          ? h("div", { class: "sensor-bucket-reset", title: b?.reset_hint || b?.reset_at || undefined }, resetText)
          : null,
      );
    });

    let noteEl = null;
    if (status !== "ok") {
      const fallback =
        status === "auth_required"
          ? "External CLI sign-in required on this hub."
          : status === "not_installed"
            ? "External CLI binary is not installed on this hub."
            : "Sensor check reported an error.";
      const rawErr = typeof sensor.error === "string" ? sensor.error.trim() : "";
      const noteText = truncate(rawErr || fallback, 240);
      noteEl = h("p", { class: "sensor-note", data: meta.noteTone ? { tone: meta.noteTone } : undefined }, noteText);
    } else if (!bucketEls.length && typeof sensor.raw_summary === "string" && sensor.raw_summary.trim()) {
      noteEl = h("p", { class: "sensor-note" }, truncate(sensor.raw_summary.trim(), 240));
    }

    const footParts = [];
    if (source) footParts.push(h("span", { class: "sensor-source", title: source }, source));
    if (sensor.observed_at) {
      footParts.push(h("span", {}, `observed ${clock(sensor.observed_at)}`));
    }

    return h(
      "div",
      { class: "sensor-card", data: { status } },
      h(
        "div",
        { class: "sensor-head" },
        h(
          "div",
          { class: "sensor-id", title: source || undefined },
          lamp(meta.lampTone),
          h("span", { class: "sensor-label", title: source || label }, label),
          pill("READ-ONLY CLI", "info", source || "Read-only external CLI quota sensor"),
          pill(meta.label, meta.pillTone, source || undefined),
        ),
        h(
          "div",
          { class: "sensor-head-right" },
          overallPct != null
            ? h(
                "span",
                { class: "sensor-overall", data: { level: overallLvl } },
                `${Math.round(overallPct)}% left`,
              )
            : null,
          h(
            "button",
            {
              class: "btn btn-tiny",
              type: "button",
              disabled: isStandby || refreshing,
              title: isStandby
                ? "Standby hub is read-only; refresh sensors on the active primary"
                : "Refresh external CLI sensors now",
              onclick: () => refreshSensors(),
            },
            refreshing ? "Refreshing…" : "Refresh",
          ),
        ),
      ),
      bucketEls.length ? h("div", { class: "sensor-buckets" }, bucketEls) : null,
      noteEl,
      footParts.length ? h("div", { class: "sensor-foot" }, footParts) : null,
    );
  });

  strip.replaceChildren(
    h(
      "div",
      { class: "sensors-strip-head" },
      h("span", { class: "sensors-strip-title" }, "External CLI sensors"),
    ),
    h("div", { class: "sensors-grid" }, cards),
  );
  strip.hidden = false;
}

// ---------------------------------------------------------------- rendering: quota board

function meter(info, { tall = false, pace = false } = {}) {
  const lvl = info ? level(info) : "off";
  const remaining = info ? clamp(info.remaining ?? 1 - info.used, 0, 1) : 0;
  const fill = h("span", { class: "meter-fill", style: { "--pct": pct(remaining, 1) } });
  const el = h(
    "div",
    {
      class: `meter${tall ? " meter-tall" : ""}`,
      data: { level: lvl },
      role: "meter",
      "aria-valuemin": "0",
      "aria-valuemax": "100",
      "aria-valuenow": info ? String(Math.round(remaining * 100)) : "0",
    },
    fill,
  );
  if (pace && info?.expectedRemaining != null) {
    el.append(
      h("span", {
        class: "pace-tick",
        style: { "--pace": pct(info.expectedRemaining, 2) },
        title: `Linear burndown pace: ${pct(info.expectedRemaining)} left expected (${pct(info.elapsed)} of window elapsed)`,
      }),
    );
  }
  return el;
}

function aggregateCard(title, agg, withPace) {
  const value = agg
    ? h(
        "span",
        { class: "aggregate-value" },
        `${pct(agg.remaining)} left`,
        h("small", {}, `${agg.count} acct · ${capacity(agg.capacity)}`),
      )
    : h("span", { class: "aggregate-value" }, "—");
  const info = agg
    ? {
        used: agg.used,
        remaining: agg.remaining,
        elapsed: withPace ? agg.elapsed : null,
        expectedRemaining: withPace ? agg.expectedRemaining : null,
        rejected: false,
      }
    : null;
  return h(
    "div",
    { class: "aggregate" },
    h("div", { class: "aggregate-head" }, h("span", { class: "aggregate-title" }, title), value),
    meter(info, { tall: true, pace: withPace }),
  );
}

function sessionCell(a, now) {
  const info = windowInfo(a.session, now);
  if (!info) {
    const isApiKey = a.authType === "api_key";
    const noCap = a.hasSessionLimit === false || (a.session == null && a.observedAt != null);
    const label = isApiKey
      ? "API Key"
      : a.observedAt == null && a.hasSessionLimit !== false
        ? "No cap data yet"
        : noCap
          ? "No 5h cap"
          : "5h unknown";
    return h(
      "div",
      { class: "window" },
      h("span", { class: "window-kind" }, "Session 5h"),
      h("div", {}, pill(label, "muted", isApiKey ? "API-key account (no 5h subscription window reported)" : undefined)),
    );
  }
  return h(
    "div",
    { class: "window" },
    h("span", { class: "window-kind" }, "Session 5h"),
    meter(info),
    h(
      "div",
      { class: "window-line" },
      h("span", {}, h("b", {}, pct(info.remaining)), " left"),
      h("span", { title: "Resets in" }, `↻ ${duration(info.secsLeft)}`),
    ),
  );
}

function weeklyCell(a, now) {
  const info = windowInfo(a.weekly, now);
  if (!info) {
    return h(
      "div",
      { class: "window" },
      h("span", { class: "window-kind" }, "Weekly 7d"),
      h(
        "div",
        {},
        pill(
          "No cap data yet",
          "muted",
          a.authType === "api_key" ? "API-key account (no 7d subscription window reported)" : undefined,
        ),
      ),
    );
  }
  const onPace = info.surplus != null && Math.abs(info.surplus) <= 0.05;
  const pace =
    info.surplus == null
      ? h("span", {}, "pace —")
      : onPace
        ? h(
            "span",
            {
              class: "surplus flat",
              title: `On pace (${signed(info.surplus)} vs linear burndown target, within ±5%)`,
            },
            "on pace",
          )
        : h(
            "span",
            {
              class: `surplus ${info.surplus > 0 ? "pos" : "neg"}`,
              title:
                info.surplus > 0
                  ? "Surplus fuel: more quota left than time remaining before reset"
                  : "Deficit: less quota left than time remaining before reset",
            },
            `${signed(info.surplus)} ${info.surplus > 0 ? "surplus" : "deficit"}`,
          );
  return h(
    "div",
    { class: "window" },
    h("span", { class: "window-kind" }, "Weekly 7d"),
    meter(info, { pace: true }),
    h(
      "div",
      { class: "window-line" },
      h("span", {}, h("b", {}, `${pct(info.remaining)} left`), " · ", pace),
      h("span", { title: "Resets in" }, `↻ ${duration(info.secsLeft)}`),
    ),
  );
}

function controls(a, now) {
  const ov = overrideInfo(a, now);
  const busy = (k) => state.busy.has(`${k}:${a.id}`);
  const enc = encodeURIComponent(a.id);
  const btn = (label, key, onclick, extra = "") =>
    h("button", { class: `btn btn-tiny ${extra}`.trim(), type: "button", disabled: busy(key), onclick }, label);
  return h(
    "div",
    { class: "controls" },
    btn("Pin 6h", "pin", () =>
      act(`pin:${a.id}`, () => api("POST", "/route/override", { account_id: a.id, kind: "pin", duration_secs: PIN_SECS }), `Pinned ${a.label} for 6h`),
    ),
    btn("Pause 12h", "pause", () =>
      act(`pause:${a.id}`, () => api("POST", "/route/override", { account_id: a.id, kind: "pause", duration_secs: PAUSE_SECS }), `Paused ${a.label} for 12h`),
    ),
    ov
      ? btn("Clear", "clear", () => act(`clear:${a.id}`, () => api("DELETE", `/route/override/${enc}`), `Cleared override on ${a.label}`))
      : null,
    btn(
      a.enabled ? "Disable" : "Enable",
      "toggle",
      () =>
        act(`toggle:${a.id}`, () => api("POST", `/accounts/${enc}/toggle`, { enabled: !a.enabled }), `${a.enabled ? "Disabled" : "Enabled"} ${a.label}`),
      a.enabled ? "btn-danger" : "",
    ),
    btn(
      "Remove",
      "remove",
      () => {
        if (!confirm(`Remove account "${a.label}" and delete its stored credentials from this hub?`)) return;
        act(`remove:${a.id}`, () => api("DELETE", `/accounts/${enc}`), `Removed ${a.label}`);
      },
      "btn-danger",
    ),
  );
}

function accountRow(a, now) {
  const status = accountStatus(a, now);
  const ov = overrideInfo(a, now);
  const tel = telemetryAccountById(a.id);
  const lampTone = status === "active" ? "ok" : status === "cooldown" ? "warn" : "";
  const badges = [pill(capacity(a.capacity), "cap", "Configured plan capacity")];
  if (a.authType === "api_key" && (a.session || a.weekly)) {
    badges.push(pill("API Key", "info", "Official provider API key account"));
  }
  if (a.baseUrl) {
    const host = formatBaseUrlHost(a.baseUrl);
    if (host) badges.push(pill(host, "host", `Custom upstream base URL: ${a.baseUrl}`));
  }
  const cal = tel?.calibration;
  if (cal?.observed_weight != null && Number(cal.confidence_ticks ?? 0) >= 1) {
    const tokPart = cal.tokens_per_pct != null ? `${compactNum(cal.tokens_per_pct)} tok/1%, ` : "";
    const ticks = Number(cal.confidence_ticks);
    badges.push(
      pill(
        `obs ${capacity(cal.observed_weight)}`,
        "obs",
        `Empirical observed capacity (${tokPart}${ticks} ${ticks === 1 ? "tick" : "ticks"})`,
      ),
    );
  }
  if (tel?.cache_hit_rate != null && Number.isFinite(Number(tel.cache_hit_rate))) {
    const rate = clamp(Number(tel.cache_hit_rate), 0, 1);
    const hitPct = Math.round(rate * 100);
    const savingsTip =
      tel.metrics?.estimated_cache_savings_usd > 0
        ? ` · ${formatUsd(tel.metrics.estimated_cache_savings_usd)} saved`
        : "";
    const bustsTip = tel.metrics?.cache_busts > 0 ? ` · ${tel.metrics.cache_busts} busts` : "";
    badges.push(
      pill(
        `${hitPct}% cache`,
        rate >= 0.7 ? "cache" : "cache warn",
        `Prompt cache hit rate: ${pct(rate, 1)}${savingsTip}${bustsTip}`,
      ),
    );
  }
  badges.push(
    a.allowOverage
      ? pill("Overage ON", "warn", "May spill into paid overage at 100%")
      : pill(`Guard ${a.guardPct}%`, "ok", "Overage guard: stops routing here before paid overage"),
  );
  if (status === "cooldown") {
    const left = (Date.parse(a.cooldownUntil) - now) / 1000;
    badges.push(pill(`Cooldown ${duration(left)}`, "warn", a.cooldownReason || "In cooldown"));
  }
  if (status === "disabled") badges.push(pill("Disabled", "muted"));
  if (ov) badges.push(pill(`${ov.kind === "pin" ? "Pinned" : "Paused"} ${duration(ov.secsLeft)}`, ov.kind === "pin" ? "cap" : "info"));
  for (const tag of a.tags) badges.push(pill(tag, "tag", "Account tag (scoped client keys can be limited to it)"));

  return h(
    "div",
    { class: "acct", data: { status, override: ov?.kind ?? "" } },
    h(
      "div",
      { class: "acct-id" },
      h("div", { class: "acct-label", title: a.id }, lamp(lampTone), h("span", {}, a.label)),
      h("div", { class: "badges" }, badges),
    ),
    sessionCell(a, now),
    weeklyCell(a, now),
    controls(a, now),
  );
}

function renderProviderStrip() {
  const strip = $("provider-strip");
  if (!strip) return;
  const role = String(state.status?.role || state.status?.cluster_role || "unknown").toLowerCase();
  const isStandby = role === "standby";

  const counts = new Map();
  for (const a of state.accounts) {
    const entry = counts.get(a.provider) || { active: 0, total: 0 };
    entry.total += 1;
    if (a.enabled) entry.active += 1;
    counts.set(a.provider, entry);
  }

  const shortNames = {
    anthropic: "Anthropic",
    openai: "OpenAI / Codex",
    gemini: "Gemini API",
    xai: "xAI / Grok",
    openrouter: "OpenRouter",
    vercel: "Vercel AI",
    typesafe: "TypeSafe Jev",
    "openai-compat": "Custom OpenAI",
  };

  const chips = PROVIDER_ORDER.map((id) => {
    const c = counts.get(id) || { active: 0, total: 0 };
    const cls = c.active > 0 ? "active" : c.total > 0 ? "warn" : "inactive";
    const meta = c.active > 0 ? String(c.active) : c.total > 0 ? `0/${c.total}` : "+";
    const title = isStandby
      ? `${shortNames[id] || id} (add accounts on the Primary hub)`
      : c.active > 0
        ? `${shortNames[id] || id}: ${c.active} active account${c.active === 1 ? "" : "s"} — click to add an API key`
        : `Add ${shortNames[id] || id} API key account`;
    return h(
      "button",
      {
        type: "button",
        class: `provider-chip ${cls}`,
        disabled: isStandby,
        title,
        onclick: () => openApiKeyDialog(id),
      },
      h("span", { class: "provider-dot", "aria-hidden": "true" }),
      h("span", {}, shortNames[id] || id),
      h("span", { class: "provider-chip-meta" }, meta),
    );
  });

  // Also show Antigravity (agy) read-only CLI sensor chip so users discover Section-6-compliant setup.
  const agy = (Array.isArray(state.sensors) ? state.sensors : []).find(
    (s) => s && String(s.id || "").toLowerCase() === "antigravity",
  );
  const agyStatus = String(agy?.status || "disabled").toLowerCase();
  const agyCls = agyStatus === "ok" ? "active" : agyStatus === "auth_required" ? "warn" : "inactive";
  const agyMeta =
    agyStatus === "ok" && agy?.overall_remaining_pct != null
      ? `${Math.round(Number(agy.overall_remaining_pct))}%`
      : agyStatus === "auth_required"
        ? "auth"
        : "CLI";
  chips.push(
    h(
      "button",
      {
        type: "button",
        class: `provider-chip ${agyCls}`,
        title: "Google Antigravity read-only CLI usage sensor (agy -p \"/usage\") — click for setup info",
        onclick: () => {
          const dlg = $("agy-sensor-dialog");
          if (dlg && !dlg.open) dlg.showModal();
        },
      },
      h("span", { class: "provider-dot", "aria-hidden": "true" }),
      h("span", {}, "Antigravity"),
      h("span", { class: "provider-chip-meta" }, agyMeta),
    ),
  );

  strip.replaceChildren(...chips);
}

function renderBoard() {
  renderProviderStrip();
  const board = $("board");
  const now = Date.now();
  if (!state.accounts.length) {
    const emptyText =
      state.conn !== "online"
        ? "Waiting for accounts…"
        : state.status?.passthrough
          ? "No vaulted accounts — Transparent Pass-Through Mode is active for local CLIs, or click “+ Add API Key” to build a managed pool."
          : "No accounts yet. Click “+ Add API Key” or run `switchgear accounts add-key`.";
    board.replaceChildren(h("p", { class: "empty" }, emptyText));
    $("board-note").textContent = "";
    return;
  }
  const groups = new Map();
  for (const a of state.accounts) {
    if (!groups.has(a.provider)) groups.set(a.provider, []);
    groups.get(a.provider).push(a);
  }
  const sections = [...groups.entries()]
    .sort(([x], [y]) => {
      const ix = PROVIDER_ORDER.indexOf(x);
      const iy = PROVIDER_ORDER.indexOf(y);
      if (ix !== -1 || iy !== -1) {
        return (ix === -1 ? Number.MAX_SAFE_INTEGER : ix) - (iy === -1 ? Number.MAX_SAFE_INTEGER : iy);
      }
      return x.localeCompare(y);
    })
    .map(([provider, accounts]) => {
      accounts.sort((x, y) => (y.priority ?? 0) - (x.priority ?? 0) || x.label.localeCompare(y.label));
      const meta = PROVIDER_META[provider] ?? { name: provider, compat: provider };
      const enabled = accounts.filter((a) => a.enabled).length;
      const sessionAgg = aggregate(accounts, (a) => a.session, now);
      const weeklyAgg = aggregate(accounts, (a) => a.weekly, now);
      const showAggregates = provider === "anthropic" || Boolean(sessionAgg || weeklyAgg);
      return h(
        "section",
        { class: "provider" },
        h(
          "div",
          { class: "provider-head" },
          h("span", { class: "provider-name" }, meta.name),
          h("span", { class: "provider-meta" }, `${meta.compat} · ${enabled}/${accounts.length} enabled`),
        ),
        showAggregates
          ? h(
              "div",
              { class: "aggregates" },
              aggregateCard("Session · 5h", sessionAgg, false),
              aggregateCard("Weekly · 7d", weeklyAgg, true),
            )
          : null,
        h(
          "div",
          { class: "columns", "aria-hidden": "true" },
          h("span", {}, "Account"),
          h("span", {}, "Session 5h"),
          h("span", {}, "Weekly 7d · pace"),
          h("span", {}, "Controls"),
        ),
        h("div", { class: "accounts" }, accounts.map((a) => accountRow(a, now))),
      );
    });
  board.replaceChildren(...sections);
  $("board-note").textContent = `updated ${clock(now)}`;
}

// ---------------------------------------------------------------- rendering: route explain

function renderExplain(ex) {
  const box = $("explain");
  if (!ex) {
    box.replaceChildren();
    return;
  }
  const candidates = [...(ex.candidates || [])].sort((x, y) => {
    const sx = String(x.account_id) === String(ex.selected) ? 1 : 0;
    const sy = String(y.account_id) === String(ex.selected) ? 1 : 0;
    return sy - sx || Number(y.eligible) - Number(x.eligible) || (y.score ?? 0) - (x.score ?? 0);
  });
  const selected = candidates.find((c) => String(c.account_id) === String(ex.selected));
  const summary = h(
    "div",
    { class: "explain-summary" },
    selected || ex.selected ? ["→ ", h("b", {}, selected?.label || String(ex.selected)), " "] : h("b", {}, "No eligible account "),
    h("span", {}, `· ${POLICY_LABELS[ex.policy] ?? ex.policy ?? ""}`),
    ex.selection_reason ? h("div", { class: "cand-why" }, ex.selection_reason) : null,
  );
  const stat = (label, value) => (value == null ? null : h("span", {}, `${label} `, h("b", {}, value)));
  const items = candidates.map((c) => {
    const isSel = String(c.account_id) === String(ex.selected);
    const flags = [];
    if (!c.eligible) flags.push(pill(EXCLUSION_LABELS[c.excluded_reason] ?? c.excluded_reason ?? "excluded", "bad"));
    if (c.pinned_by_affinity) flags.push(pill("affinity", "info"));
    if (c.pinned_by_override) flags.push(pill("override", "cap"));
    if (isSel) flags.push(pill("selected", "ok"));
    return h(
      "li",
      { class: `cand${isSel ? " selected" : ""}${c.eligible ? "" : " excluded"}` },
      h(
        "div",
        { class: "cand-head" },
        h("span", { class: "cand-name" }, c.label || String(c.account_id), h("span", { class: "badges" }, flags)),
        h("span", { class: "cand-score" }, c.eligible ? Number(c.score ?? 0).toFixed(3) : "—"),
      ),
      h(
        "div",
        { class: "cand-stats" },
        stat("cap", capacity(c.capacity_weight)),
        stat("prio", c.priority),
        stat("7d left", c.weekly_remaining != null ? pct(c.weekly_remaining) : null),
        stat("hrs to reset", c.weekly_hours_left != null ? Number(c.weekly_hours_left).toFixed(1) : null),
        stat("pace", c.pacing_surplus != null ? signed(c.pacing_surplus) : null),
        stat("5h left", c.session_5h_remaining != null ? pct(c.session_5h_remaining) : null),
        stat("boost", c.bottleneck_boost ? `×${Number(c.bottleneck_boost).toFixed(2)}` : null),
      ),
      c.rationale ? h("div", { class: "cand-why" }, c.rationale) : null,
    );
  });
  box.replaceChildren(summary, h("ol", { class: "candidates" }, items));
}

function wireRouting() {
  const group = $("policy");
  group.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-policy]");
    if (!btn || btn.getAttribute("aria-checked") === "true") return;
    const previous = state.status?.policy;
    renderPolicy(btn.dataset.policy);
    await mutate(async () => {
      try {
        await api("PUT", "/route/policy", { policy: btn.dataset.policy });
        state.status = { ...(state.status || {}), policy: btn.dataset.policy };
        toast(`Policy: ${POLICY_LABELS[btn.dataset.policy]}`, "ok");
        if ($("explain").childElementCount) runExplain();
      } catch (err) {
        renderPolicy(previous);
        if (err.status !== 401 && !err.quiet) toast(err.message, "bad");
      }
    });
  });
  group.addEventListener("keydown", (e) => {
    if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
    const buttons = [...group.querySelectorAll("button")];
    const i = buttons.indexOf(document.activeElement);
    if (i < 0) return;
    e.preventDefault();
    buttons[(i + (e.key === "ArrowRight" ? 1 : buttons.length - 1)) % buttons.length].focus();
  });
  $("explain-form").addEventListener("submit", (e) => {
    e.preventDefault();
    runExplain();
  });
}

async function runExplain() {
  const model = $("explain-model").value.trim();
  if (!model) return;
  const box = $("explain");
  box.replaceChildren(h("p", { class: "empty" }, "Scoring candidates…"));
  const cycle = beginCycle("explain");
  try {
    const params = new URLSearchParams({ provider: "anthropic", model });
    const ex = await api("GET", `/route/explain?${params}`, undefined, cycle.opts);
    if (cycle.isCurrent()) renderExplain(ex);
  } catch (err) {
    if (err.quiet || !cycle.isCurrent()) return;
    box.replaceChildren(h("p", { class: "empty" }, err.status === 401 ? "Management key required." : err.message));
  } finally {
    cycle.done();
  }
}

// ---------------------------------------------------------------- rendering: live topology & cluster

const topologyLayout = {
  curves: new Map(), // "c:<name>|h:<id>" or "h:<id>|a:<id>" -> { p0, p1, p2, p3 }
  activePrimaryId: null,
  clientNames: new Set(),
  hubIds: new Set(),
  accountIds: new Set(),
  activePulses: 0,
};

function clusterNodes() {
  const data = state.peers;
  const s = state.status || {};
  const peers = listOf(data, "peers");
  const local =
    (data && !Array.isArray(data) && data.local) ||
    (s.node_id || s.role
      ? { id: s.node_id ?? "this hub", role: s.role, reachable: true, generation: s.generation, seq: s.seq }
      : null);
  const nodes = [];
  if (local) nodes.push({ ...local, isLocal: true, reachable: true });
  for (const p of peers) if (!local || p.id !== local.id) nodes.push(p);
  return nodes;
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
        toast(`${nextPaused ? "Paused" : "Unpaused"} client key ${name}`, "ok");
      } catch (err) {
        if (err.status !== 401 && !err.quiet) {
          toast(err.message || `Failed to ${nextPaused ? "pause" : "unpause"} ${name}`, "bad");
        }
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
  if (!box) return;
  const note = $("keys-note");
  const keys = Array.isArray(state.keys) ? state.keys : [];
  if (note) {
    const pausedCount = keys.filter((k) => Boolean(k?.paused ?? k?.scope?.paused)).length;
    note.textContent = keys.length
      ? pausedCount > 0
        ? `${keys.length} key${keys.length === 1 ? "" : "s"} · ${pausedCount} paused`
        : `${keys.length} key${keys.length === 1 ? "" : "s"}`
      : "";
  }
  if (!keys.length) {
    box.replaceChildren(h("p", { class: "empty" }, "No client keys minted."));
    return;
  }

  const role = String(state.status?.role || state.status?.cluster_role || "").toLowerCase();
  const isStandby = role === "standby";

  box.replaceChildren(
    ...keys.map((entry) => {
      const name = String(entry?.name || "");
      const scope = entry?.scope || null;
      const paused = Boolean(entry?.paused ?? scope?.paused);
      const background = Boolean(entry?.background ?? scope?.background);
      const maxReq = entry?.max_requests_per_hour ?? scope?.max_requests_per_hour ?? null;
      const maxTok = entry?.max_tokens_per_hour ?? scope?.max_tokens_per_hour ?? null;
      const req1h = Number(entry?.requests_1h ?? 0);
      const tok1h = Number(entry?.tokens_1h ?? 0);
      const tripped = typeof entry?.tripped === "string" && entry.tripped.trim() ? entry.tripped.trim() : null;
      const busy = state.busy.has(`key-pause:${name}`);

      const badges = [];
      if (paused) badges.push(pill("PAUSED", "bad", "Key is paused by operator (429 client_key_paused)"));
      if (background) badges.push(pill("BG", "info", "Background key: obeys wake-time reserve floors"));
      if (scope && !isUnrestrictedScope(scope)) {
        badges.push(pill(formatScopeSummary(scope), "tag", "Scoped client key"));
      }
      if (tripped && !paused) {
        badges.push(pill("TRIPPED", "warn", tripped));
      }

      const reqText = maxReq != null ? `${req1h}/${maxReq}` : String(req1h);
      const tokText = maxTok != null ? `${compactNum(tok1h)}/${compactNum(maxTok)}` : compactNum(tok1h);

      return h(
        "div",
        { class: `key-row${paused ? " paused" : ""}` },
        h(
          "div",
          { class: "key-head" },
          h(
            "div",
            { class: "key-id" },
            lamp(paused ? "bad" : tripped ? "warn" : "ok"),
            h("span", { class: "key-name", title: name }, name),
            ...badges,
          ),
          h(
            "button",
            {
              class: `btn btn-tiny${paused ? " btn-copper" : ""}`,
              type: "button",
              disabled: isStandby || busy,
              title: isStandby
                ? "Standby hub is read-only; pause or unpause keys on the active primary"
                : paused
                  ? `Unpause client key ${name}`
                  : `Pause client key ${name} immediately`,
              onclick: () => toggleKeyPause(entry),
            },
            busy ? "…" : paused ? "Unpause" : "Pause",
          ),
        ),
        h(
          "div",
          { class: "key-meta" },
          h("span", {}, "1h ", h("b", {}, `${reqText} req/h`)),
          h("span", {}, h("b", {}, `${tokText} tok/h`)),
          tripped && !paused ? h("span", {}, tripped) : null,
        ),
      );
    }),
  );
}

function mergedClients() {
  const map = new Map();
  const keyScopes = new Map();
  for (const entry of state.keys) {
    if (!entry?.name) continue;
    keyScopes.set(String(entry.name), entry.scope || null);
  }
  const telClients = Array.isArray(state.telemetry?.clients) ? state.telemetry.clients : [];
  for (const c of telClients) {
    const name = String(c.client_name || "");
    if (!name) continue;
    const scope = keyScopes.get(name) ?? null;
    map.set(name, {
      client_name: name,
      scope_summary: c.scope_summary || formatScopeSummary(scope),
      restricted: Boolean(c.restricted) || (scope != null && !isUnrestrictedScope(scope)),
      scope,
      last_seen: c.last_seen ?? null,
      last_model: c.last_model ?? null,
      last_account: c.last_account ?? null,
      requests_total: Number(c.requests_total || 0),
      cache_hit_rate: c.cache_hit_rate ?? null,
      idle: false,
    });
  }
  for (const [name, live] of state.liveClients.entries()) {
    const scope = keyScopes.get(name) ?? null;
    if (map.has(name)) {
      const existing = map.get(name);
      if (live.last_seen && (!existing.last_seen || Date.parse(live.last_seen) > Date.parse(existing.last_seen))) {
        existing.last_seen = live.last_seen;
        existing.last_model = live.last_model || existing.last_model;
        existing.last_account = live.last_account || existing.last_account;
      }
      if (live.restricted) existing.restricted = true;
    } else {
      map.set(name, {
        client_name: name,
        scope_summary: live.scope_summary || formatScopeSummary(scope),
        restricted: Boolean(live.restricted) || (scope != null && !isUnrestrictedScope(scope)),
        scope,
        last_seen: live.last_seen ?? null,
        last_model: live.last_model ?? null,
        last_account: live.last_account ?? null,
        requests_total: live.requests_total || 1,
        cache_hit_rate: live.cache_hit_rate ?? null,
        idle: false,
      });
    }
  }
  for (const entry of state.keys) {
    const name = String(entry?.name || "");
    if (!name || map.has(name)) continue;
    const scope = entry.scope || null;
    map.set(name, {
      client_name: name,
      scope_summary: formatScopeSummary(scope),
      restricted: !isUnrestrictedScope(scope),
      scope,
      last_seen: null,
      last_model: null,
      last_account: null,
      requests_total: 0,
      cache_hit_rate: null,
      idle: true,
    });
  }
  return [...map.values()].sort((a, b) => {
    const aActive = a.idle ? 0 : 1;
    const bActive = b.idle ? 0 : 1;
    return bActive - aActive || (b.requests_total || 0) - (a.requests_total || 0) || a.client_name.localeCompare(b.client_name);
  });
}

function clientAllowsAccount(client, acct) {
  if (!client || !client.restricted) return true;
  const scope = client.scope;
  if (scope && !isUnrestrictedScope(scope)) {
    const allowedAccounts = Array.isArray(scope.allowed_accounts) ? scope.allowed_accounts.map(String) : [];
    const allowedTags = Array.isArray(scope.allowed_tags) ? scope.allowed_tags.map((t) => String(t).trim().toLowerCase()) : [];
    if (allowedAccounts.includes(String(acct.id))) return true;
    if (acct.tags.some((t) => allowedTags.includes(String(t).trim().toLowerCase()))) return true;
    return false;
  }
  const summary = String(client.scope_summary || "").toLowerCase();
  if (summary && summary !== "all" && summary !== "unrestricted") {
    const tagMatch = summary.match(/tags?:\s*([^;·]+)/);
    const acctMatch = summary.match(/(?:accts?|accounts?):\s*([^;·]+)/);
    let parsedAny = false;
    if (tagMatch) {
      parsedAny = true;
      const tags = tagMatch[1].split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
      if (acct.tags.some((t) => tags.includes(String(t).trim().toLowerCase()))) return true;
    }
    if (acctMatch) {
      parsedAny = true;
      const ids = acctMatch[1].split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
      if (ids.includes(String(acct.id).toLowerCase()) || ids.includes(String(acct.label).toLowerCase())) return true;
    }
    if (parsedAny) return false;
  }
  return client.last_account ? String(client.last_account) === String(acct.id) : true;
}

function ensureTopologySvg() {
  const wrap = $("topology-wrap");
  let svg = $("topology-svg");
  if (svg) return svg;

  const defs = svgEl(
    "defs",
    {},
    svgEl(
      "pattern",
      { id: "topo-grid", width: 20, height: 20, patternUnits: "userSpaceOnUse" },
      svgEl("circle", { cx: 10, cy: 10, r: 0.85, fill: "#1e2730" }),
    ),
    svgEl(
      "filter",
      { id: "glow-ok", x: "-80%", y: "-80%", width: "260%", height: "260%" },
      svgEl("feGaussianBlur", { stdDeviation: 2.8, result: "blur" }),
      svgEl("feMerge", {}, svgEl("feMergeNode", { in: "blur" }), svgEl("feMergeNode", { in: "SourceGraphic" })),
    ),
    svgEl(
      "filter",
      { id: "glow-warn", x: "-80%", y: "-80%", width: "260%", height: "260%" },
      svgEl("feGaussianBlur", { stdDeviation: 3, result: "blur" }),
      svgEl("feMerge", {}, svgEl("feMergeNode", { in: "blur" }), svgEl("feMergeNode", { in: "SourceGraphic" })),
    ),
  );

  svg = svgEl(
    "svg",
    {
      id: "topology-svg",
      class: "topology-svg",
      viewBox: "0 0 920 260",
      role: "img",
      "aria-label": "Live cluster topology showing clients, hubs, and accounts",
      onclick: (e) => {
        if (!e.target.closest?.(".topo-node")) {
          if (state.selectedClient) {
            state.selectedClient = null;
            applyTopologyFocus();
          }
        }
      },
    },
    defs,
    svgEl("rect", { id: "topo-bg", x: 0, y: 0, width: 920, height: 260, fill: "url(#topo-grid)" }),
    svgEl("g", { id: "topo-edges" }),
    svgEl("g", { id: "topo-nodes" }),
    svgEl("g", { id: "topo-pulses" }),
  );
  wrap.replaceChildren(svg);
  return svg;
}

function cubicPath(x0, y0, x1, y1) {
  const midX = (x0 + x1) / 2;
  return {
    d: `M ${x0} ${y0} C ${midX} ${y0}, ${midX} ${y1}, ${x1} ${y1}`,
    p0: { x: x0, y: y0 },
    p1: { x: midX, y: y0 },
    p2: { x: midX, y: y1 },
    p3: { x: x1, y: y1 },
  };
}

function cubicPoint(c, t) {
  const u = 1 - t;
  const uu = u * u;
  const tt = t * t;
  const uuu = uu * u;
  const ttt = tt * t;
  return {
    x: uuu * c.p0.x + 3 * uu * t * c.p1.x + 3 * u * tt * c.p2.x + ttt * c.p3.x,
    y: uuu * c.p0.y + 3 * uu * t * c.p1.y + 3 * u * tt * c.p2.y + ttt * c.p3.y,
  };
}

function applyTopologyFocus() {
  const svg = $("topology-svg");
  if (!svg) return;
  const clients = mergedClients();
  const focusName = state.hoveredClient || state.selectedClient;
  const focusClient = focusName ? clients.find((c) => c.client_name === focusName) : null;
  const accountsById = new Map(state.accounts.map((a) => [String(a.id), a]));

  for (const node of svg.querySelectorAll(".topo-node[data-kind='client']")) {
    const name = node.dataset.id;
    node.classList.toggle("selected", state.selectedClient === name);
    node.classList.toggle("dimmed", Boolean(focusClient && name !== focusClient.client_name));
  }
  for (const node of svg.querySelectorAll(".topo-node[data-kind='account']")) {
    const acct = accountsById.get(node.dataset.id);
    const allowed = !focusClient || !acct ? true : clientAllowsAccount(focusClient, acct);
    node.classList.toggle("dimmed", Boolean(focusClient && !allowed));
  }
  for (const edge of svg.querySelectorAll(".topo-edge")) {
    const kind = edge.dataset.edgeKind;
    if (!focusClient) {
      edge.classList.remove("highlighted");
      edge.classList.toggle("dimmed", edge.dataset.baseDim === "1");
      continue;
    }
    if (kind === "c2h") {
      const match = edge.dataset.client === focusClient.client_name && edge.dataset.hub === topologyLayout.activePrimaryId;
      edge.classList.toggle("highlighted", match);
      edge.classList.toggle("dimmed", !match);
    } else if (kind === "h2a") {
      const acct = accountsById.get(edge.dataset.account);
      const allowed = acct && edge.dataset.hub === topologyLayout.activePrimaryId && clientAllowsAccount(focusClient, acct);
      edge.classList.toggle("highlighted", Boolean(allowed));
      edge.classList.toggle("dimmed", !allowed);
    } else {
      edge.classList.remove("highlighted");
      edge.classList.add("dimmed");
    }
  }
}

function accountWeeklyRemainingPct(a, now) {
  const fc = Array.isArray(state.forecast?.accounts)
    ? state.forecast.accounts.find((x) => String(x.account_id) === String(a.id))
    : null;
  if (fc?.weekly_remaining_pct != null && Number.isFinite(Number(fc.weekly_remaining_pct))) {
    return clamp(Math.round(Number(fc.weekly_remaining_pct)), 0, 100);
  }
  const info = windowInfo(a.weekly, now);
  if (!info) return null;
  return clamp(Math.round((1 - info.used) * 100), 0, 100);
}

function renderTopology() {
  const svg = ensureTopologySvg();
  const edgesGroup = $("topo-edges");
  const nodesGroup = $("topo-nodes");
  const now = Date.now();

  const clients = mergedClients();
  const hubs = clusterNodes();
  const accounts = [...state.accounts].sort((x, y) => (y.priority ?? 0) - (x.priority ?? 0) || x.label.localeCompare(y.label));

  const primaryHub =
    hubs.find((hNode) => String(hNode.role || "").toLowerCase() === "primary") ||
    hubs.find((hNode) => String(hNode.role || "").toLowerCase() === "standalone") ||
    hubs.find((hNode) => hNode.isLocal) ||
    hubs[0] ||
    null;

  topologyLayout.activePrimaryId = primaryHub ? String(primaryHub.id) : null;
  topologyLayout.curves.clear();
  topologyLayout.clientNames = new Set(clients.map((c) => c.client_name));
  topologyLayout.hubIds = new Set(hubs.map((x) => String(x.id)));
  topologyLayout.accountIds = new Set(accounts.map((a) => String(a.id)));

  const nodeW = 220;
  const maxRows = Math.max(clients.length, hubs.length, accounts.length, 1);
  const nodeH = maxRows > 4 ? 50 : 56;
  const gapY = maxRows > 4 ? 10 : 12;
  const topY = 38;
  const bottomPad = 18;
  const contentH = maxRows * nodeH + Math.max(0, maxRows - 1) * gapY;
  const viewH = Math.max(260, topY + contentH + bottomPad);

  svg.setAttribute("viewBox", `0 0 920 ${viewH}`);
  const bg = $("topo-bg");
  if (bg) bg.setAttribute("height", String(viewH));

  const colX = { client: 24, hub: 350, account: 676 };
  const availH = viewH - topY - bottomPad;
  const colPositions = (count) => {
    const n = Math.max(1, count);
    const total = n * nodeH + (n - 1) * gapY;
    const start = topY + Math.max(0, (availH - total) / 2);
    return Array.from({ length: n }, (_, i) => start + i * (nodeH + gapY));
  };

  const clientYs = colPositions(clients.length);
  const hubYs = colPositions(hubs.length);
  const accountYs = colPositions(accounts.length);

  const clientPos = new Map();
  const hubPos = new Map();
  const accountPos = new Map();

  clients.forEach((c, i) => clientPos.set(c.client_name, { x: colX.client, y: clientYs[i], cy: clientYs[i] + nodeH / 2 }));
  hubs.forEach((hub, i) => hubPos.set(String(hub.id), { x: colX.hub, y: hubYs[i], cy: hubYs[i] + nodeH / 2 }));
  accounts.forEach((a, i) => accountPos.set(String(a.id), { x: colX.account, y: accountYs[i], cy: accountYs[i] + nodeH / 2 }));

  const edgeEls = [];
  const nodeEls = [];

  // Column headers
  nodeEls.push(
    svgEl("text", { x: colX.client, y: 22, class: "topo-col-title" }, `Clients / Machines (${clients.length})`),
    svgEl("text", { x: colX.hub, y: 22, class: "topo-col-title" }, `Hubs (${hubs.length})`),
    svgEl("text", { x: colX.account, y: 22, class: "topo-col-title" }, `Accounts (${accounts.length})`),
  );

  // Replication arc between Primary and Standby hubs
  if (primaryHub && hubs.length > 1) {
    const pPos = hubPos.get(String(primaryHub.id));
    for (const hNode of hubs) {
      if (String(hNode.id) === String(primaryHub.id)) continue;
      const sPos = hubPos.get(String(hNode.id));
      if (!pPos || !sPos) continue;
      const arcX = colX.hub + nodeW / 2;
      const y1 = pPos.cy < sPos.cy ? pPos.y + nodeH : pPos.y;
      const y2 = pPos.cy < sPos.cy ? sPos.y : sPos.y + nodeH;
      edgeEls.push(
        svgEl("path", {
          d: `M ${arcX} ${y1} L ${arcX} ${y2}`,
          class: "topo-edge sync",
          data: { edgeKind: "sync", baseDim: "0" },
        }),
      );
    }
  }

  // Edges: Clients -> Hubs
  for (const c of clients) {
    const cp = clientPos.get(c.client_name);
    for (const hNode of hubs) {
      const hp = hubPos.get(String(hNode.id));
      if (!cp || !hp) continue;
      const isPrimary = primaryHub && String(hNode.id) === String(primaryHub.id);
      const curve = cubicPath(cp.x + nodeW, cp.cy, hp.x, hp.cy);
      const edgeKey = `c:${c.client_name}|h:${hNode.id}`;
      topologyLayout.curves.set(edgeKey, curve);
      const baseDim = !isPrimary && hNode.reachable === false ? "1" : "0";
      edgeEls.push(
        svgEl("path", {
          d: curve.d,
          class: `topo-edge ${isPrimary ? "primary" : "standby"}${baseDim === "1" ? " dimmed" : ""}`,
          data: { edgeKey, edgeKind: "c2h", client: c.client_name, hub: String(hNode.id), baseDim },
        }),
      );
    }
  }

  // Edges: Hubs -> Accounts
  const anyUnrestricted = clients.length === 0 || clients.some((c) => !c.restricted);
  for (const hNode of hubs) {
    const hp = hubPos.get(String(hNode.id));
    const isPrimary = primaryHub && String(hNode.id) === String(primaryHub.id);
    for (const a of accounts) {
      const ap = accountPos.get(String(a.id));
      if (!hp || !ap) continue;
      const reachableByAnyClient = anyUnrestricted || clients.some((c) => clientAllowsAccount(c, a));
      const curve = cubicPath(hp.x + nodeW, hp.cy, ap.x, ap.cy);
      const edgeKey = `h:${hNode.id}|a:${a.id}`;
      topologyLayout.curves.set(edgeKey, curve);
      // Only draw standby->account edges faintly when there are <= 4 accounts to keep the SVG clean
      if (!isPrimary && accounts.length > 4) continue;
      const isDim = !a.enabled || !reachableByAnyClient || !isPrimary;
      edgeEls.push(
        svgEl("path", {
          d: curve.d,
          class: `topo-edge ${isPrimary ? "primary" : "standby"}${isDim ? " dimmed" : ""}`,
          data: { edgeKey, edgeKind: "h2a", hub: String(hNode.id), account: String(a.id), baseDim: isDim ? "1" : "0" },
        }),
      );
    }
  }

  // Render Client nodes
  if (!clients.length) {
    const y = clientYs[0];
    nodeEls.push(
      svgEl(
        "g",
        { class: "topo-node placeholder" },
        svgEl("rect", { x: colX.client, y, width: nodeW, height: nodeH, rx: 5, class: "topo-node-box" }),
        svgEl("text", { x: colX.client + 14, y: y + 24, class: "topo-sub" }, "No active clients yet"),
        svgEl("text", { x: colX.client + 14, y: y + 40, class: "topo-sub" }, "Traffic will appear live"),
      ),
    );
  } else {
    for (const c of clients) {
      const pos = clientPos.get(c.client_name);
      const dotColor = c.idle ? "#6b7783" : "#5fd38d";
      const modelShort = c.last_model ? truncate(shortModel(c.last_model), 15) : c.idle ? "idle key" : "active";
      const lockLabel = c.restricted ? truncate(`🔒 ${c.scope_summary || "scoped"}`, 17) : "";
      const tipParts = [c.client_name];
      if (c.restricted) tipParts.push(`Scope: ${c.scope_summary || "restricted"}`);
      if (c.last_model) tipParts.push(`Last model: ${c.last_model}`);
      if (c.requests_total > 0) tipParts.push(`${c.requests_total} reqs`);
      if (c.cache_hit_rate != null) tipParts.push(`${Math.round(c.cache_hit_rate * 100)}% cache`);
      tipParts.push("Click to pin scope highlight");

      const children = [
        svgEl("title", {}, tipParts.join(" · ")),
        svgEl("rect", { x: pos.x, y: pos.y, width: nodeW, height: nodeH, rx: 5, class: "topo-node-box" }),
        svgEl("circle", { cx: pos.x + 13, cy: pos.y + 19, r: 3.5, fill: dotColor }),
        svgEl("text", { x: pos.x + 23, y: pos.y + 23, class: "topo-title" }, truncate(c.client_name, 20)),
        svgEl("circle", { cx: pos.x + nodeW, cy: pos.cy, r: 3.2, class: `topo-port${c.idle ? "" : " active"}` }),
      ];

      if (c.restricted) {
        const pillW = Math.min(138, Math.max(68, lockLabel.length * 6.3 + 18));
        children.push(
          svgEl("rect", { x: pos.x + 10, y: pos.y + nodeH - 22, width: pillW, height: 15, rx: 3, class: "topo-tag-box lock" }),
          svgEl("text", { x: pos.x + 16, y: pos.y + nodeH - 11.5, class: "topo-tag-text lock" }, lockLabel),
          svgEl("text", { x: pos.x + nodeW - 10, y: pos.y + nodeH - 11.5, "text-anchor": "end", class: "topo-sub" }, truncate(modelShort, 10)),
        );
      } else {
        const subLeft = c.last_model ? truncate(shortModel(c.last_model), 18) : c.idle ? "idle key" : "unrestricted";
        const subRight = c.requests_total > 0 ? `${compactNum(c.requests_total)} req` : "";
        children.push(
          svgEl("text", { x: pos.x + 12, y: pos.y + nodeH - 11, class: "topo-sub" }, subLeft),
          subRight ? svgEl("text", { x: pos.x + nodeW - 10, y: pos.y + nodeH - 11, "text-anchor": "end", class: "topo-sub info" }, subRight) : null,
        );
      }

      nodeEls.push(
        svgEl(
          "g",
          {
            class: "topo-node interactive",
            data: { kind: "client", id: c.client_name },
            onmouseenter: () => {
              state.hoveredClient = c.client_name;
              applyTopologyFocus();
            },
            onmouseleave: () => {
              state.hoveredClient = null;
              applyTopologyFocus();
            },
            onclick: (e) => {
              e.stopPropagation();
              state.selectedClient = state.selectedClient === c.client_name ? null : c.client_name;
              applyTopologyFocus();
            },
          },
          children,
        ),
      );
    }
  }

  // Render Hub nodes
  if (!hubs.length) {
    const y = hubYs[0];
    nodeEls.push(
      svgEl(
        "g",
        { class: "topo-node placeholder" },
        svgEl("rect", { x: colX.hub, y, width: nodeW, height: nodeH, rx: 5, class: "topo-node-box" }),
        svgEl("text", { x: colX.hub + 14, y: y + 32, class: "topo-sub" }, "Waiting for hub status…"),
      ),
    );
  } else {
    for (const hNode of hubs) {
      const id = String(hNode.id || "hub");
      const pos = hubPos.get(id);
      const role = String(hNode.role || "unknown").toLowerCase();
      const isPrimary = role === "primary";
      const isStandby = role === "standby";
      const isStandalone = role === "standalone";
      const reachable = hNode.reachable !== false;
      const canPromote = isStandby && reachable && !state.busy.has(`transfer:${id}`);

      const roleClass = !reachable ? "unreachable" : isPrimary ? "primary" : isStandby ? "standby" : isStandalone ? "standalone" : "";
      const roleTagClass = isPrimary ? "role-primary" : isStandalone ? "role-standalone" : "role-standby";
      const roleText = role === "unknown" ? "HUB" : role.toUpperCase();
      const roleBadgeW = roleText.length * 5.8 + 12;

      const genStr = hNode.generation != null ? `g${hNode.generation}:${hNode.seq ?? 0}` : "—";
      const netStr = !reachable
        ? "unreachable"
        : hNode.isLocal
          ? "local"
          : [hNode.rtt_ms != null ? `${hNode.rtt_ms}ms` : null, hNode.sync_lag_ms != null ? `lag ${hNode.sync_lag_ms}ms` : null]
              .filter(Boolean)
              .join(" · ") || "reachable";

      const tip = `${id} (${roleText})${hNode.isLocal ? " · this hub" : ""} · ${genStr} · ${netStr}`;

      const children = [
        svgEl("title", {}, tip),
        svgEl("rect", { x: pos.x, y: pos.y, width: nodeW, height: nodeH, rx: 5, class: "topo-node-box" }),
        svgEl("circle", { cx: pos.x, cy: pos.cy, r: 3.2, class: `topo-port${isPrimary || isStandalone ? " active" : ""}` }),
        svgEl("circle", { cx: pos.x + nodeW, cy: pos.cy, r: 3.2, class: `topo-port${isPrimary || isStandalone ? " active" : ""}` }),
      ];

      // Primary crisp amber/gold crown dot or standard status lamp
      if (isPrimary) {
        children.push(
          svgEl("circle", { cx: pos.x + 14, cy: pos.y + 19, r: 4.4, fill: "#f2b544", filter: "url(#glow-warn)" }),
          svgEl("circle", { cx: pos.x + 14, cy: pos.y + 19, r: 1.8, fill: "#fff3c4" }),
        );
      } else {
        const dotFill = !reachable ? "#ef5d5d" : isStandalone ? "#6cc4d9" : "#f2b544";
        children.push(svgEl("circle", { cx: pos.x + 14, cy: pos.y + 19, r: 3.5, fill: dotFill }));
      }

      children.push(
        svgEl("text", { x: pos.x + 25, y: pos.y + 23, class: "topo-title" }, truncate(id, 14)),
        svgEl("rect", {
          x: pos.x + nodeW - roleBadgeW - 8,
          y: pos.y + 11,
          width: roleBadgeW,
          height: 15,
          rx: 3,
          class: `topo-tag-box ${roleTagClass}`,
        }),
        svgEl(
          "text",
          { x: pos.x + nodeW - roleBadgeW / 2 - 8, y: pos.y + 21.5, "text-anchor": "middle", class: `topo-tag-text ${roleTagClass}` },
          roleText,
        ),
        svgEl("text", { x: pos.x + 12, y: pos.y + nodeH - 11, class: "topo-sub" }, genStr),
      );

      if (canPromote) {
        const promoW = 74;
        children.push(
          svgEl(
            "g",
            {
              class: "topo-promote-hit",
              role: "button",
              tabindex: "0",
              "aria-label": `Make ${id} primary`,
              onclick: (e) => {
                e.stopPropagation();
                transferPrimary(id);
              },
              onkeydown: (e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  e.stopPropagation();
                  transferPrimary(id);
                }
              },
            },
            svgEl("title", {}, `Promote ${id} to Primary`),
            svgEl("rect", { x: pos.x + nodeW - promoW - 8, y: pos.y + nodeH - 22, width: promoW, height: 16, rx: 3, class: "topo-tag-box promote" }),
            svgEl("text", { x: pos.x + nodeW - promoW / 2 - 8, y: pos.y + nodeH - 11, "text-anchor": "middle", class: "topo-tag-text promote" }, "Make Primary"),
          ),
        );
      } else {
        children.push(
          svgEl(
            "text",
            { x: pos.x + nodeW - 10, y: pos.y + nodeH - 11, "text-anchor": "end", class: `topo-sub ${!reachable ? "bad" : ""}`.trim() },
            truncate(netStr, 18),
          ),
        );
      }

      nodeEls.push(svgEl("g", { class: `topo-node ${roleClass}`.trim(), data: { kind: "hub", id } }, children));
    }
  }

  // Render Account nodes
  if (!accounts.length) {
    const y = accountYs[0];
    nodeEls.push(
      svgEl(
        "g",
        { class: "topo-node placeholder" },
        svgEl("rect", { x: colX.account, y, width: nodeW, height: nodeH, rx: 5, class: "topo-node-box" }),
        svgEl("text", { x: colX.account + 14, y: y + 32, class: "topo-sub" }, "No accounts configured"),
      ),
    );
  } else {
    for (const a of accounts) {
      const id = String(a.id);
      const pos = accountPos.get(id);
      const st = accountStatus(a, now);
      const rem = accountWeeklyRemainingPct(a, now);
      const dotColor = st === "active" ? "#5fd38d" : st === "cooldown" ? "#f2b544" : "#6b7783";
      const remClass = rem == null ? "" : rem <= 15 ? "bad" : rem <= 30 ? "warn" : "ok";
      const remText = rem != null ? `${rem}%` : "—";
      const capText = capacity(a.capacity);

      const children = [
        svgEl("title", {}, `${a.label} (${capText}) · 7d left: ${remText}${a.tags.length ? ` · tags: ${a.tags.join(", ")}` : ""}`),
        svgEl("rect", { x: pos.x, y: pos.y, width: nodeW, height: nodeH, rx: 5, class: "topo-node-box" }),
        svgEl("circle", { cx: pos.x, cy: pos.cy, r: 3.2, class: `topo-port${a.enabled ? " active" : ""}` }),
        svgEl("circle", { cx: pos.x + 13, cy: pos.y + 19, r: 3.5, fill: dotColor }),
        svgEl("text", { x: pos.x + 23, y: pos.y + 23, class: "topo-title" }, truncate(a.label, 14)),
        svgEl("text", { x: pos.x + nodeW - 44, y: pos.y + 22, "text-anchor": "end", class: "topo-sub copper" }, capText),
        svgEl("text", { x: pos.x + nodeW - 10, y: pos.y + 22, "text-anchor": "end", class: `topo-sub ${remClass}`.trim() }, remText),
      ];

      // Bottom line: tag pills (up to 2) + overflow or status
      let tagX = pos.x + 10;
      const maxTagX = pos.x + nodeW - 10;
      const displayTags = a.tags.slice(0, 3);
      for (const tag of displayTags) {
        const label = truncate(tag, 10);
        const w = Math.max(28, label.length * 5.6 + 10);
        if (tagX + w > maxTagX) break;
        children.push(
          svgEl("rect", { x: tagX, y: pos.y + nodeH - 22, width: w, height: 15, rx: 3, class: "topo-tag-box" }),
          svgEl("text", { x: tagX + w / 2, y: pos.y + nodeH - 11.5, "text-anchor": "middle", class: "topo-tag-text" }, label),
        );
        tagX += w + 4;
      }
      if (!displayTags.length) {
        const stText = st === "disabled" ? "disabled" : st === "cooldown" ? "cooldown" : "7d remaining";
        children.push(svgEl("text", { x: pos.x + 12, y: pos.y + nodeH - 11, class: "topo-sub" }, stText));
      } else if (a.tags.length > displayTags.length) {
        children.push(svgEl("text", { x: maxTagX, y: pos.y + nodeH - 11.5, "text-anchor": "end", class: "topo-sub" }, `+${a.tags.length - displayTags.length}`));
      }

      nodeEls.push(
        svgEl(
          "g",
          { class: `topo-node${!a.enabled ? " dimmed" : ""}`, data: { kind: "account", id } },
          children,
        ),
      );
    }
  }

  edgesGroup.replaceChildren(...edgeEls);
  nodesGroup.replaceChildren(...nodeEls);
  applyTopologyFocus();
}

function flashTopoElement(el, cls, ms = 950) {
  if (!el) return;
  el.classList.remove("pulse-ok", "pulse-bust");
  el.classList.add(cls);
  clearTimeout(el._pulseTimer);
  el._pulseTimer = setTimeout(() => el.classList.remove(cls), ms);
}

function animateFlowPulse(ev) {
  const svg = $("topology-svg");
  const pulsesLayer = $("topo-pulses");
  if (!svg || !pulsesLayer) return;

  const clientName = String(ev.client_name || "");
  const hubId = topologyLayout.hubIds.has(String(ev.hub_id || "")) ? String(ev.hub_id) : topologyLayout.activePrimaryId;
  let acctId = String(ev.account_id || "");
  if (!topologyLayout.accountIds.has(acctId) && ev.account_label) {
    const byLabel = state.accounts.find((a) => a.label === ev.account_label);
    if (byLabel) acctId = String(byLabel.id);
  }

  const isBust = Boolean(ev.cache_bust);
  const pulseClass = isBust ? "pulse-bust" : "pulse-ok";
  const color = isBust ? "#f2b544" : "#5fd38d";
  const filter = isBust ? "url(#glow-warn)" : "url(#glow-ok)";

  const leg1Key = `c:${clientName}|h:${hubId}`;
  const leg2Key = `h:${hubId}|a:${acctId}`;
  const curve1 = topologyLayout.curves.get(leg1Key);
  const curve2 = topologyLayout.curves.get(leg2Key);

  // Highlight edges and nodes briefly
  const safeSel = (attr, val) => {
    for (const el of svg.querySelectorAll(`[${attr}]`)) {
      if (el.getAttribute(attr) === val) return el;
    }
    return null;
  };
  flashTopoElement(safeSel("data-edge-key", leg1Key), pulseClass, 950);
  flashTopoElement(safeSel("data-edge-key", leg2Key), pulseClass, 950);
  for (const node of svg.querySelectorAll(".topo-node")) {
    const k = node.dataset.kind;
    const id = node.dataset.id;
    if ((k === "client" && id === clientName) || (k === "hub" && id === hubId) || (k === "account" && id === acctId)) {
      flashTopoElement(node, pulseClass, 950);
    }
  }

  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  if (document.hidden || reducedMotion || (!curve1 && !curve2) || topologyLayout.activePulses >= 24) return;

  const segments = [curve1, curve2].filter(Boolean);
  const segMs = 430;
  const totalMs = segments.length * segMs;
  const startPoint = segments[0].p0;

  const halo = svgEl("circle", { cx: startPoint.x, cy: startPoint.y, r: 7, fill: color, opacity: 0.28 });
  const dot = svgEl("circle", { cx: startPoint.x, cy: startPoint.y, r: 4.2, fill: color, filter });
  const group = svgEl("g", { class: "topo-pulse-group" }, halo, dot);
  pulsesLayer.append(group);
  topologyLayout.activePulses += 1;

  let finished = false;
  const cleanup = () => {
    if (finished) return;
    finished = true;
    clearTimeout(guardTimer);
    group.remove();
    topologyLayout.activePulses = Math.max(0, topologyLayout.activePulses - 1);
  };
  const guardTimer = setTimeout(cleanup, totalMs + 300);

  const t0 = performance.now();
  const ease = (x) => (x < 0.5 ? 2 * x * x : 1 - Math.pow(-2 * x + 2, 2) / 2);

  function step(nowMs) {
    if (finished) return;
    const elapsed = nowMs - t0;
    if (elapsed >= totalMs) {
      cleanup();
      return;
    }
    const idx = Math.min(segments.length - 1, Math.floor(elapsed / segMs));
    const localT = clamp((elapsed - idx * segMs) / segMs, 0, 1);
    const pt = cubicPoint(segments[idx], ease(localT));
    dot.setAttribute("cx", pt.x.toFixed(1));
    dot.setAttribute("cy", pt.y.toFixed(1));
    halo.setAttribute("cx", pt.x.toFixed(1));
    halo.setAttribute("cy", pt.y.toFixed(1));
    const fade = elapsed > totalMs - 140 ? clamp((totalMs - elapsed) / 140, 0, 1) : 1;
    group.setAttribute("opacity", fade.toFixed(2));
    requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function renderFlowTicker() {
  const el = $("flow-ticker");
  const ev = state.lastFlow;
  if (!el) return;
  if (!ev) {
    el.replaceChildren();
    el.hidden = true;
    return;
  }
  const isBust = Boolean(ev.cache_bust);
  el.dataset.tone = isBust ? "bust" : "ok";
  const parts = [
    lamp(isBust ? "warn" : "ok"),
    h("span", {}, clock(ev.timestamp)),
    h("b", {}, ev.client_name || "client"),
    " → ",
    h("span", {}, ev.hub_id || topologyLayout.activePrimaryId || "hub"),
    " → ",
    h("b", {}, ev.account_label || String(ev.account_id || "account")),
    ev.model ? pill(shortModel(ev.model), "muted") : null,
    isBust ? pill("cache bust", "warn") : null,
    ev.via_affinity && !isBust ? pill("affinity", "info") : null,
    ev.ttft_ms != null ? pill(formatTtft(ev.ttft_ms), "info") : null,
    ev.cache_hit_rate != null ? pill(`${Math.round(clamp(Number(ev.cache_hit_rate), 0, 1) * 100)}% cache`, "cache") : null,
  ];
  el.replaceChildren(...parts.filter(Boolean));
  el.hidden = false;
}

async function transferPrimary(targetHubId) {
  const key = `transfer:${targetHubId}`;
  if (state.busy.has(key)) return;
  if (!confirm(`Transfer primary role to "${targetHubId}"? Traffic will reroute to it immediately.`)) return;
  state.busy.add(key);
  renderCluster();
  renderTopology();
  try {
    await mutate(async () => {
      try {
        const res = await api("POST", "/cluster/transfer", { target_hub_id: targetHubId });
        toast(res?.message || `Primary transferred to ${targetHubId}`, "ok");
      } catch (err) {
        if (err.status !== 401 && !err.quiet) toast(err.message || "Primary transfer failed", "bad");
      } finally {
        state.busy.delete(key);
      }
    });
  } finally {
    renderCluster();
    renderTopology();
  }
}

function renderCluster() {
  const box = $("cluster");
  const data = state.peers;
  const nodes = clusterNodes();
  if (!nodes.length) {
    box.replaceChildren(h("p", { class: "empty" }, data ? "Standalone: no peers configured." : "No cluster data yet."));
    return;
  }
  const now = Date.now();
  const warnings = Array.isArray(state.status?.mirror_warnings) ? state.status.mirror_warnings : [];
  const warningEls = warnings.map((w) =>
    h(
      "div",
      {
        class: "node",
        style: "border-color: var(--danger, #e05252); background: rgba(224,82,82,0.08);",
      },
      lamp("bad"),
      h("span", { style: "font-size: 12px; color: var(--fg);" }, `Mirror parity warning: ${w}`),
    ),
  );
  box.replaceChildren(
    ...warningEls,
    ...nodes.map((n) => {
      const id = String(n.id || "peer");
      const role = String(n.role || "unknown").toLowerCase();
      const reachable = n.reachable !== false;
      const tone = !reachable ? "bad" : role === "primary" || role === "standalone" ? "ok" : "warn";
      const seen = n.last_seen ? duration((now - Date.parse(n.last_seen)) / 1000) : null;
      const stat = (label, value) => (value == null ? null : h("span", {}, `${label} `, h("b", {}, value)));
      const showMakePrimary = role === "standby" && reachable;
      const transferBusy = state.busy.has(`transfer:${id}`);

      return h(
        "div",
        { class: `node${n.isLocal ? " local" : ""}` },
        lamp(tone),
        h("span", { class: "node-name", title: n.url || id }, id, n.isLocal ? h("small", {}, "this hub") : null),
        h("span", { class: "role-badge", data: { role } }, role.toUpperCase()),
        h(
          "div",
          { class: "node-stats" },
          stat("gen:seq", n.generation != null ? `${n.generation}:${n.seq ?? 0}` : null),
          stat("rtt", n.rtt_ms != null ? `${n.rtt_ms}ms` : null),
          stat("lag", n.sync_lag_ms != null ? `${n.sync_lag_ms}ms` : null),
          stat("seen", seen ? `${seen} ago` : null),
          !reachable ? h("span", {}, h("b", {}, "unreachable")) : null,
        ),
        showMakePrimary
          ? h(
              "div",
              { class: "node-actions" },
              h(
                "button",
                {
                  class: "btn btn-tiny btn-copper",
                  type: "button",
                  disabled: transferBusy,
                  title: `Transfer primary role to ${id}`,
                  onclick: () => transferPrimary(id),
                },
                transferBusy ? "Transferring…" : "Make Primary",
              ),
            )
          : null,
      );
    }),
  );
}

function wireCluster() {
  $("failback").addEventListener("click", async () => {
    if (state.busy.has("failback")) return;
    if (!confirm("Start a planned failback? The preferred hub takes the primary role back once it is in sync.")) return;
    state.busy.add("failback");
    renderStatus();
    try {
      await mutate(async () => {
        try {
          const res = await api("POST", "/cluster/failback");
          toast(res?.message || "Planned failback started", "ok");
        } catch (err) {
          if (err.status !== 401 && !err.quiet) toast(err.message, "bad");
        } finally {
          state.busy.delete("failback");
        }
      });
    } finally {
      renderStatus();
    }
  });

  $("failover-drill").addEventListener("click", async () => {
    if (state.busy.has("drill")) return;
    if (!confirm("Run a live failover drill? The cluster will test standby promotion and report measured latency.")) return;
    state.busy.add("drill");
    renderStatus();
    try {
      await mutate(async () => {
        try {
          const res = await api("POST", "/cluster/drill", {});
          if (res?.elapsed_ms != null) {
            toast(
              res.ok === false
                ? `Failover drill failed (${res.elapsed_ms}ms): ${res.detail || "see hub logs"}`
                : `Failover drill verified in ${res.elapsed_ms}ms`,
              res.ok === false ? "bad" : "ok",
            );
          } else {
            toast(res?.message || "Failover drill complete", "ok");
          }
        } catch (err) {
          if (err.status !== 401 && !err.quiet) toast(err.message || "Failover drill failed", "bad");
        } finally {
          state.busy.delete("drill");
        }
      });
    } finally {
      renderStatus();
    }
  });
}

// ---------------------------------------------------------------- live SSE stream (/api/v1/stream)

let streamController = null;
let streamReconnectTimer = null;
let streamBackoffMs = STREAM_MIN_BACKOFF_MS;
let streamDisabledEpoch = -1;

function setStreamState(next) {
  if (state.streamState === next) return;
  state.streamState = next;
  const badge = $("stream-badge");
  if (!badge) return;
  badge.dataset.state = next;
  const labels = {
    live: "stream live",
    reconnecting: "reconnecting",
    idle: "stream idle",
    unavailable: "stream off",
  };
  badge.querySelector(".stream-badge-text").textContent = labels[next] ?? next;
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
    const clientName = String(ev.client_name || "");
    const needRerender = clientName && !topologyLayout.clientNames.has(clientName);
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
        cache_hit_rate: ev.cache_hit_rate ?? prev?.cache_hit_rate ?? null,
      });
    }
    state.lastFlow = ev;
    if (needRerender) renderTopology();
    renderFlowTicker();
    animateFlowPulse(ev);
  } else if (ev.type === "topology_changed") {
    const label = ev.active_primary ? `${ev.active_primary} is now primary` : "Cluster topology changed";
    const gen = ev.generation != null ? ` (g${ev.generation}:${ev.seq ?? 0})` : "";
    toast(`${label}${gen}`, "ok");
    if (state.mutations === 0) refreshCore();
  } else if (ev.type === "drill_result") {
    const ms = ev.elapsed_ms != null ? `${ev.elapsed_ms}ms` : "—";
    if (ev.ok === false) {
      toast(`Failover drill failed (${ms}): ${ev.detail || "see hub logs"}`, "bad");
    } else {
      toast(`Failover drill verified in ${ms}`, "ok");
    }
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

    if (res.status === 401) {
      streamController = null;
      streamDisabledEpoch = epoch;
      setStreamState("idle");
      return;
    }
    if (res.status === 404 || res.status === 405 || res.status === 501) {
      streamController = null;
      streamDisabledEpoch = epoch;
      setStreamState("unavailable");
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
          if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trimStart());
          }
        }
        if (dataLines.length) {
          try {
            handleLiveFlowEvent(JSON.parse(dataLines.join("\n")));
          } catch {
            /* ignore malformed SSE frames */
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

// ---------------------------------------------------------------- rendering: decision feed

function renderFeed(freshKeys = new Set()) {
  const feed = $("feed");
  if (!state.events.length) {
    feed.replaceChildren(h("li", { class: "empty" }, "No routing decisions yet."));
    return;
  }
  feed.replaceChildren(
    ...state.events.map((ev) =>
      h(
        "li",
        { class: `event${freshKeys.has(ev._key) ? " fresh" : ""}` },
        h("time", { class: "ev-time", datetime: ev.timestamp }, clock(ev.timestamp)),
        h("span", { class: "ev-model", title: ev.model }, ev.model),
        h("span", { class: "ev-acct", title: String(ev.selected) }, ev.label || String(ev.selected)),
        h(
          "span",
          { class: "badges" },
          ev.via_override ? pill("override", "cap") : null,
          ev.via_affinity ? pill("affinity", "info") : null,
          !ev.via_override && !ev.via_affinity ? pill(POLICY_LABELS[ev.policy] ?? ev.policy ?? "scored", "muted") : null,
        ),
        h("span", { class: "ev-why", title: ev.reason }, ev.reason || ""),
      ),
    ),
  );
}

async function refreshEvents() {
  const cycle = beginCycle("events");
  try {
    const data = await api("GET", "/events", undefined, cycle.opts);
    if (!cycle.isCurrent()) return;
    const events = listOf(data, "events")
      .map((ev) => ({ ...ev, _key: `${ev.timestamp}|${ev.selected}|${ev.model}` }))
      .sort((x, y) => Date.parse(y.timestamp) - Date.parse(x.timestamp))
      .slice(0, MAX_EVENTS);
    const first = state.seenEvents.size === 0;
    const fresh = new Set(first ? [] : events.filter((e) => !state.seenEvents.has(e._key)).map((e) => e._key));
    state.seenEvents = new Set(events.map((e) => e._key));
    state.events = events;
    renderFeed(fresh);
  } catch {
    /* aborted, stale, or already reflected in the connection state and banner */
  } finally {
    cycle.done();
  }
}

function wireFeed() {
  $("feed-toggle").addEventListener("click", () => {
    state.eventsPaused = !state.eventsPaused;
    const btn = $("feed-toggle");
    btn.setAttribute("aria-pressed", String(state.eventsPaused));
    btn.querySelector(".feed-toggle-text").textContent = state.eventsPaused ? "Paused" : "Live · 5s";
    if (!state.eventsPaused) refreshEvents();
  });
}

// ---------------------------------------------------------------- polling

/**
 * Reloads status, accounts, peers, forecast, telemetry and client keys. A newer refresh,
 * a mutation or a key change aborts this one; its responses are then dropped rather than rendered.
 */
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
    if (entries.length) {
      state.keys = entries;
    } else {
      state.keys = listOf(keys.value, "keys").map((name) => ({ name: String(name), scope: null }));
    }
  }
  if (sensors.status === "fulfilled") {
    state.sensors = listOf(sensors.value, "sensors");
  }
  const connected = results.some((r) => r.status === "fulfilled");
  if (connected) {
    state.authPrompted = false;
    ensureStream();
  }
  renderStatus();
  renderTelemetry();
  renderBoard();
  renderKeys();
  renderTopology();
  renderCluster();
  const sig = state.accounts
    .map((a) => `${a.id}:${a.enabled}:${a.observedAt ?? ""}:${a.override?.kind ?? ""}`)
    .join("|");
  if (connected && (!state.explainedOnce || sig !== state.lastAccountsSig)) {
    state.explainedOnce = true;
    state.lastAccountsSig = sig;
    runExplain();
  }
}

async function refreshAll() {
  await Promise.all([refreshCore(), state.eventsPaused ? null : refreshEvents()]);
}

function startPolling() {
  setInterval(() => {
    if (!document.hidden && state.mutations === 0) refreshCore();
  }, CORE_POLL_MS);
  setInterval(() => {
    if (!document.hidden && !state.eventsPaused) refreshEvents();
  }, EVENTS_POLL_MS);
  setInterval(() => {
    if (!document.hidden) {
      renderTelemetry();
      renderBoard(); // keep countdowns and pace ticks moving between polls
      renderTopology();
    }
  }, TICK_MS);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      if (state.conn === "online") ensureStream();
      if (state.mutations === 0) refreshAll();
    }
  });
}

// ---------------------------------------------------------------- boot

wireKeyDialog();
wireApiKeyDialog();
wireLoginClaudeDialog();
const agyClose = $("agy-sensor-close");
if (agyClose) {
  agyClose.addEventListener("click", () => {
    const dlg = $("agy-sensor-dialog");
    if (dlg && dlg.open) dlg.close();
  });
}
wireRouting();
wireCluster();
wireFeed();
updateKeyButton();
renderTelemetry();
renderBoard();
renderKeys();
renderTopology();
renderCluster();
refreshAll();
startPolling();
