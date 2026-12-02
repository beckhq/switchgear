// switchgear management console — dependency-free ES module, served from web/dist by rust-embed.
//
// Native API (all under /api/v1, management key as `Authorization: Bearer …`):
//   GET    status                     { role, node_id?, policy?, generation?, seq?, overrides?, overage_guard_pct? }
//   GET    accounts                   AccountRecord[] | { accounts: AccountRecord[] }  (+ optional `override`)
//   POST   accounts/:id/toggle        { enabled }
//   POST   accounts/:id/tags          { tags }   (AccountRecord.config.tags, shown as pills)
//   GET    route/explain?provider=&model=[&client=<key name>]   RouteExplanation
//   PUT    route/policy               { policy }
//   POST   route/override             { account_id, kind, duration_secs }
//   DELETE route/override/:account_id
//   GET    events                     RoutingEvent[] | { events: RoutingEvent[] }
//   GET    cluster/peers              PeerStatus[] | { local?, peers: PeerStatus[] }
//   POST   cluster/failback

const API = "/api/v1";
const KEY_STORE = "switchgear.managementKey";
const CORE_POLL_MS = 10_000;
const EVENTS_POLL_MS = 5_000;
const TICK_MS = 30_000;
const PIN_SECS = 6 * 3600;
const PAUSE_SECS = 12 * 3600;
const DEFAULT_GUARD_PCT = 98;
const MAX_EVENTS = 120;

const POLICY_LABELS = {
  "drain-expiring": "Drain expiring",
  "paced-balance": "Paced balance",
  "fill-first": "Fill first",
};

const PROVIDER_LABELS = {
  anthropic: ["Anthropic", "claude"],
  openai: ["OpenAI", "codex"],
  gemini: ["Gemini", "gemini"],
  xai: ["xAI", "grok"],
};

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
};

const state = {
  key: storageGet(KEY_STORE),
  conn: "connecting",
  status: null,
  accounts: [],
  peers: null,
  events: [],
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

/** Utilization, reset countdown and linear pace for one quota window at `now` (ms). */
function windowInfo(w, now) {
  if (!w) return null;
  const reset = w.reset_at ? Date.parse(w.reset_at) : NaN;
  const known = Number.isFinite(reset);
  const elapsedReset = known && now >= reset;
  const used = elapsedReset ? 0 : clamp(Number(w.utilization) || 0, 0, 1.5);
  const secsLeft = known && !elapsedReset ? (reset - now) / 1000 : null;
  const span = Number(w.window_secs) || null;
  const elapsed = secsLeft != null && span ? clamp(1 - secsLeft / span, 0, 1) : null;
  return {
    used,
    secsLeft,
    elapsed,
    surplus: elapsed != null ? elapsed - used : null, // > 0: under linear pace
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
  return { used: used / weight, elapsed: paced ? elapsed / paced : null, count, capacity: weight };
}

// ---------------------------------------------------------------- rendering: header

function renderStatus() {
  const s = state.status || {};
  const role = String(s.role || s.cluster_role || "unknown").toLowerCase();
  const badge = $("role-badge");
  badge.dataset.role = role;
  badge.textContent = role === "unknown" ? "—" : role.toUpperCase();
  const node = s.node_id ?? s.node?.id ?? "";
  const version = s.version ? ` · v${s.version}` : "";
  $("node-id").textContent = node ? `${node}${version}` : version.replace(" · ", "");
  renderPolicy(s.policy);
  const failback = $("failback");
  const canFailback = role === "primary" || role === "standby";
  failback.disabled = !canFailback;
  failback.title = canFailback ? "Hand the primary role back to the preferred hub" : "Only hubs in a cluster can fail back";
}

function renderPolicy(policy) {
  for (const btn of document.querySelectorAll("#policy button")) {
    btn.setAttribute("aria-checked", String(btn.dataset.policy === policy));
    btn.tabIndex = btn.dataset.policy === policy || (!policy && btn.dataset.policy === "drain-expiring") ? 0 : -1;
  }
}

// ---------------------------------------------------------------- rendering: quota board

function meter(info, { tall = false, pace = false } = {}) {
  const lvl = info ? level(info) : "off";
  const fill = h("span", { class: "meter-fill", style: { "--pct": pct(info ? Math.min(info.used, 1) : 0, 1) } });
  const el = h(
    "div",
    {
      class: `meter${tall ? " meter-tall" : ""}`,
      data: { level: lvl },
      role: "meter",
      "aria-valuemin": "0",
      "aria-valuemax": "100",
      "aria-valuenow": info ? String(Math.round(info.used * 100)) : "0",
    },
    fill,
  );
  if (pace && info?.elapsed != null) {
    el.append(h("span", { class: "pace-tick", style: { "--pace": pct(info.elapsed, 2) }, title: `Linear pace: ${pct(info.elapsed)} of the window elapsed` }));
  }
  return el;
}

function aggregateCard(title, agg, withPace) {
  const value = agg
    ? h("span", { class: "aggregate-value" }, pct(agg.used), h("small", {}, `${agg.count} acct · ${capacity(agg.capacity)}`))
    : h("span", { class: "aggregate-value" }, "—");
  const info = agg ? { used: agg.used, elapsed: withPace ? agg.elapsed : null, rejected: false } : null;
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
    const noCap = a.hasSessionLimit === false || (a.session == null && a.observedAt != null);
    const label = a.observedAt == null && a.hasSessionLimit !== false ? "No data yet" : noCap ? "No 5h cap" : "5h unknown";
    return h(
      "div",
      { class: "window" },
      h("span", { class: "window-kind" }, "Session 5h"),
      h("div", {}, pill(label, "muted")),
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
      h("span", {}, h("b", {}, pct(info.used)), " used"),
      h("span", { title: "Resets in" }, `↻ ${duration(info.secsLeft)}`),
    ),
  );
}

function weeklyCell(a, now) {
  const info = windowInfo(a.weekly, now);
  if (!info) {
    return h("div", { class: "window" }, h("span", { class: "window-kind" }, "Weekly 7d"), h("div", {}, pill("No data yet", "muted")));
  }
  const pace =
    info.surplus == null
      ? h("span", {}, "pace —")
      : h(
          "span",
          {
            class: `surplus ${info.surplus >= 0 ? "pos" : "neg"}`,
            title: info.surplus >= 0 ? "Under linear pace: quota left to spend before reset" : "Ahead of linear pace",
          },
          `${signed(info.surplus)} ${info.surplus >= 0 ? "surplus" : "deficit"}`,
        );
  return h(
    "div",
    { class: "window" },
    h("span", { class: "window-kind" }, "Weekly 7d"),
    meter(info, { pace: true }),
    h(
      "div",
      { class: "window-line" },
      h("span", {}, h("b", {}, pct(info.used)), " · ", pace),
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
  const lampTone = status === "active" ? "ok" : status === "cooldown" ? "warn" : "";
  const badges = [pill(capacity(a.capacity), "cap", "Plan capacity")];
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

function renderBoard() {
  const board = $("board");
  const now = Date.now();
  if (!state.accounts.length) {
    board.replaceChildren(
      h("p", { class: "empty" }, state.conn === "online" ? "No accounts yet. Add one with `switchgear login`." : "Waiting for accounts…"),
    );
    $("board-note").textContent = "";
    return;
  }
  const groups = new Map();
  for (const a of state.accounts) {
    if (!groups.has(a.provider)) groups.set(a.provider, []);
    groups.get(a.provider).push(a);
  }
  const sections = [...groups.entries()]
    .sort(([x], [y]) => x.localeCompare(y))
    .map(([provider, accounts]) => {
      accounts.sort((x, y) => (y.priority ?? 0) - (x.priority ?? 0) || x.label.localeCompare(y.label));
      const [name, compat] = PROVIDER_LABELS[provider] ?? [provider, provider];
      const enabled = accounts.filter((a) => a.enabled).length;
      return h(
        "section",
        { class: "provider" },
        h(
          "div",
          { class: "provider-head" },
          h("span", { class: "provider-name" }, name),
          h("span", { class: "provider-meta" }, `${compat} · ${enabled}/${accounts.length} enabled`),
        ),
        h(
          "div",
          { class: "aggregates" },
          aggregateCard("Session · 5h", aggregate(accounts, (a) => a.session, now), false),
          aggregateCard("Weekly · 7d", aggregate(accounts, (a) => a.weekly, now), true),
        ),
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

// ---------------------------------------------------------------- rendering: cluster

function renderCluster() {
  const box = $("cluster");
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
  if (!nodes.length) {
    box.replaceChildren(h("p", { class: "empty" }, data ? "Standalone: no peers configured." : "No cluster data yet."));
    return;
  }
  const now = Date.now();
  box.replaceChildren(
    ...nodes.map((n) => {
      const role = String(n.role || "unknown").toLowerCase();
      const tone = !n.reachable ? "bad" : role === "primary" || role === "standalone" ? "ok" : "warn";
      const seen = n.last_seen ? duration((now - Date.parse(n.last_seen)) / 1000) : null;
      const stat = (label, value) => (value == null ? null : h("span", {}, `${label} `, h("b", {}, value)));
      return h(
        "div",
        { class: `node${n.isLocal ? " local" : ""}` },
        lamp(tone),
        h("span", { class: "node-name", title: n.url || n.id }, n.id || "peer", n.isLocal ? h("small", {}, "this hub") : null),
        h("span", { class: "role-badge", data: { role } }, role.toUpperCase()),
        h(
          "div",
          { class: "node-stats" },
          stat("gen:seq", n.generation != null ? `${n.generation}:${n.seq ?? 0}` : null),
          stat("rtt", n.rtt_ms != null ? `${n.rtt_ms}ms` : null),
          stat("lag", n.sync_lag_ms != null ? `${n.sync_lag_ms}ms` : null),
          stat("seen", seen ? `${seen} ago` : null),
          n.reachable === false ? h("span", {}, h("b", {}, "unreachable")) : null,
        ),
      );
    }),
  );
}

function wireCluster() {
  $("failback").addEventListener("click", async () => {
    if (!confirm("Start a planned failback? The preferred hub takes the primary role back once it is in sync.")) return;
    const btn = $("failback");
    btn.disabled = true;
    await mutate(async () => {
      try {
        const res = await api("POST", "/cluster/failback");
        toast(res?.message || "Planned failback started", "ok");
      } catch (err) {
        if (err.status !== 401 && !err.quiet) toast(err.message, "bad");
      }
    });
  });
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
 * Reloads status, accounts and peers. A newer refresh, a mutation or a key change aborts
 * this one; its responses are then dropped rather than rendered.
 */
async function refreshCore() {
  const cycle = beginCycle("core");
  const results = await Promise.allSettled([
    api("GET", "/status", undefined, cycle.opts),
    api("GET", "/accounts", undefined, cycle.opts),
    api("GET", "/cluster/peers", undefined, cycle.opts),
  ]);
  cycle.done();
  if (!cycle.isCurrent()) return;
  const [status, accounts, peers] = results;
  if (status.status === "fulfilled") state.status = status.value;
  if (accounts.status === "fulfilled") state.accounts = listOf(accounts.value, "accounts").map(normalizeAccount);
  if (peers.status === "fulfilled") state.peers = peers.value;
  const connected = results.some((r) => r.status === "fulfilled");
  if (connected) state.authPrompted = false;
  renderStatus();
  renderBoard();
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
    if (!document.hidden) renderBoard(); // keep countdowns and pace ticks moving between polls
  }, TICK_MS);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && state.mutations === 0) refreshAll();
  });
}

// ---------------------------------------------------------------- boot

wireKeyDialog();
wireRouting();
wireCluster();
wireFeed();
updateKeyButton();
renderBoard();
refreshAll();
startPolling();
