// AgentLoupe web UI: loads one capture and renders it in five views.

import { closeDetail, isDetailOpen, onDetailClose, showEvent } from "./detail.js";
import { renderConversation } from "./conversation.js";
import { renderGraph } from "./graph.js";
import { language, setLanguage, t, translateStatic } from "./i18n.js";
import { $, fill, displayEvents, fmtDateTime, fmtNum, h, isNoise, scopeText, store } from "./lib.js";
import { renderLogs } from "./logs.js";
import { redrawTimeline, renderTimeline, resetTimeline } from "./timeline.js";
import { renderTree } from "./tree.js";

const VIEWS = {
  timeline: renderTimeline,
  conversation: renderConversation,
  tree: renderTree,
  "prop-graph": renderGraph,
  logs: renderLogs,
};
const LOOKBACK_MS = 15_000;     // re-read this much history on a live refresh

const S = {
  view: "timeline",
  captures: [],
  captureId: null,
  capture: null,
  snapshot: null,
  events: [],
  live: null,
  liveSource: null,
  poll: 0,
  hideNoise: store.get("hideNoise") !== "0",
  selectedId: null,
  scale: Number(store.get("scale")) || 1,
  refreshing: false,
  refreshAgain: false,
};

class AuthError extends Error {}

async function fetchJson(path) {
  const response = await fetch(path, { credentials: "same-origin", headers: { Accept: "application/json" } });
  if (response.status === 401) throw new AuthError(t("status.auth"));
  if (!response.ok) {
    let detail = response.statusText;
    try { detail = (await response.json()).detail || detail; } catch { /* not JSON */ }
    throw new Error(`${response.status} ${detail}`);
  }
  return response.json();
}

/* ---------- data ---------- */

function snapshotPath(sinceMs = null) {
  const q = new URLSearchParams({ audit_limit: "50000" });
  if (S.captureId) q.set("capture_id", S.captureId);
  if (sinceMs !== null) q.set("audit_since_ms", String(Math.max(0, Math.floor(sinceMs))));
  return `/api/v1/snapshot?${q}`;
}

async function loadSnapshot() {
  const snapshot = await fetchJson(snapshotPath());
  S.snapshot = snapshot;
  S.capture = snapshot.capture;
  S.captureId = snapshot.capture?.id || S.captureId;
  S.events = displayEvents(snapshot);
}

/** Re-read the recent window and splice it over what we have. */
async function refresh() {
  if (S.refreshing) { S.refreshAgain = true; return; }
  S.refreshing = true;
  try {
    do {
      S.refreshAgain = false;
      const old = S.snapshot;
      const latest = old?.audit_events?.length ? old.audit_events[old.audit_events.length - 1].timestamp_ms : null;
      const since = latest === null ? null : latest - LOOKBACK_MS;
      const incoming = await fetchJson(snapshotPath(since));
      if (since !== null && old) {
        const kept = old.audit_events.filter((e) => e.timestamp_ms < since);
        incoming.audit_events = [...kept, ...incoming.audit_events];
      }
      S.snapshot = incoming;
      S.capture = incoming.capture || S.capture;
      S.events = displayEvents(incoming);
    } while (S.refreshAgain);
    renderTop();
    if (S.view !== "prop-graph" || !isDetailOpen()) renderView();
  } catch (err) {
    if (err instanceof AuthError) showProblem(err.message);
  } finally {
    S.refreshing = false;
  }
}

async function loadCaptures() {
  S.captures = await fetchJson("/api/v1/captures");
}

function isLiveCapture() {
  return Boolean(S.live?.live && S.live.capture_id && S.live.capture_id === S.captureId);
}

function watchLive() {
  S.liveSource?.close();
  S.liveSource = null;
  if (!S.live?.live) return;
  let lastRevision = S.live.revision;
  const source = new EventSource("/api/v1/live/events");
  source.addEventListener("revision", (msg) => {
    try { S.live = JSON.parse(msg.data); } catch { return; }
    renderHealth();
    if (isLiveCapture() && S.live.revision !== lastRevision) {
      lastRevision = S.live.revision;
      scheduleRefresh();
    }
  });
  source.onerror = () => { /* the browser reconnects by itself */ };
  S.liveSource = source;
}

let refreshTimer = 0;
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(refresh, 400);
}

/** A capture another agentloupe process is still recording: poll it. */
function watchRunning() {
  clearInterval(S.poll);
  if (isLiveCapture() || S.capture?.status !== "running") return;
  S.poll = setInterval(async () => {
    await refresh();
    try { await loadCaptures(); } catch { return; }
    const current = S.captures.find((c) => c.id === S.captureId);
    if (current && current.status !== "running") {
      S.capture = { ...S.capture, ...current };
      clearInterval(S.poll);
      renderTop();
    }
  }, 3000);
}

/* ---------- top bar ---------- */

function captureTitle(capture) {
  if (!capture) return t("status.nocapture");
  if (capture.command?.length) return capture.command.join(" ");
  if (capture.source) return `${capture.kind} · ${capture.source}`;
  return `${capture.kind} · ${fmtDateTime(capture.started_at_ms)}`;
}

function renderTop() {
  const capture = S.capture;
  $("#capture-title").textContent = captureTitle(capture);
  $("#capture-sub").textContent = capture ? `${capture.id} · ${fmtDateTime(capture.started_at_ms)}` : "";
  $("#capture-btn").title = t("picker.title");

  const scope = isLiveCapture() ? S.live.scope : capture?.scope;
  const payload = isLiveCapture() ? S.live.payload_mode : capture?.payload_mode || "unknown";
  fill($("#scope"),
    capture ? h(`span.chip${scope?.mode === "system" ? ".warn" : ""}`, { title: t("scope.label") },
      `${t("scope.label")}: `, h("b", null, scopeText(scope))) : null,
    capture ? h(`span.chip${payload === "full" ? ".warn" : ""}`, { title: t(`payload.hint.${payload}`) },
      t(`payload.${["metadata", "redacted", "full"].includes(payload) ? payload : "unknown"}`)) : null,
  );

  const snap = S.snapshot;
  const tokens = (snap?.token_summary || []).reduce((sum, row) => sum + (row.total_tokens || 0), 0);
  fill($("#facts"), snap ? [
    [t("facts.calls"), snap.summary?.llm_calls ?? 0],
    [t("facts.tokens"), fmtNum(tokens)],
    [t("facts.processes"), snap.process_nodes?.length ?? 0],
    [t("facts.events"), fmtNum(snap.audit_events?.length ?? 0)],
  ].map(([dt, dd]) => h("div", null, h("dt", null, dt), h("dd", null, String(dd)))) : []);
  renderHealth();
}

function renderHealth() {
  const el = $("#health");
  let cls = "";
  let text = "";
  let gaps = 0;
  if (isLiveCapture()) {
    const stats = S.live.collector_stats || {};
    gaps = (stats.ringbuf_dropped || 0) + (stats.perf_output_failed || 0) + (stats.perf_buffer_lost || 0);
    if (S.live.collector_running) { cls = "live"; text = t("health.live"); }
    else { cls = "bad"; text = t("health.stopped"); }
  } else if (S.capture?.status === "running") {
    cls = "live"; text = t("health.running");
  } else if (S.capture?.status === "interrupted") {
    cls = "bad"; text = t("health.interrupted");
  } else if (S.capture) {
    text = t("health.stored");
  }
  el.className = `health ${cls}`;
  fill(el,
    text ? h("span.dot") : null, text,
    gaps ? h("span.chip.warn", { title: S.live?.last_error || "" }, t("health.gaps", { n: gaps })) : null,
  );
}

/* ---------- capture picker ---------- */

function openPicker(open = $("#capture-pop").hidden) {
  $("#capture-pop").hidden = !open;
  $("#capture-btn").setAttribute("aria-expanded", String(open));
  if (open) {
    $("#capture-q").value = "";
    renderPicker();
    $("#capture-q").focus();
    loadCaptures().then(renderPicker).catch(() => {});
  }
}

function renderPicker() {
  const term = $("#capture-q").value.trim().toLowerCase();
  const rows = S.captures.filter((c) => !term
    || [c.id, c.kind, c.source, ...(c.command || [])].join(" ").toLowerCase().includes(term));
  fill($("#capture-list"),
    rows.length ? rows.map((c) => h("button.capture-item", {
      role: "option",
      "aria-selected": String(c.id === S.captureId),
      onclick: () => { openPicker(false); selectCapture(c.id); },
    },
      h("span.t", null, captureTitle(c)),
      h("span.i", null, `${c.id} · ${c.kind} · ${c.payload_mode} · ${fmtDateTime(c.started_at_ms)}`),
      h("span.w", null, t("picker.calls", { n: c.llm_calls }), h("br"), c.status),
    )) : h("div.capture-empty", null, t("picker.none")),
  );
}

async function selectCapture(id) {
  S.captureId = id;
  S.selectedId = null;
  closeDetail();
  const q = new URLSearchParams(location.search);
  q.set("capture", id);
  history.replaceState(null, "", `${location.pathname}?${q}`);
  resetTimeline(id);
  showLoading();
  try {
    await loadSnapshot();
  } catch (err) {
    showProblem(err instanceof AuthError ? err.message : t("status.error", { error: err.message }));
    return;
  }
  renderTop();
  renderView();
  watchRunning();
}

/* ---------- views ---------- */

function viewFromPath() {
  const name = location.pathname.replace(/^\/+|\/+$/g, "");
  return VIEWS[name] ? name : "timeline";
}

function setView(name) {
  S.view = name;
  const q = location.search;
  history.replaceState(null, "", `/${name}${q}`);
  for (const button of document.querySelectorAll("#tabs button")) {
    button.setAttribute("aria-current", button.dataset.view === name ? "page" : "false");
  }
  renderView();
}

function visibleEvents() {
  if (!S.hideNoise) return S.events;
  return S.events.filter((e) => e.kind !== "tls" && !isNoise(e.noise, e.signal));
}

function payloadNote() {
  const mode = S.capture?.payload_mode;
  if (mode !== "metadata") return null;
  return h("p.note", null, t("payload.hint.metadata"));
}

function renderView() {
  const stage = $("#stage");
  if (!S.capture && !S.snapshot?.capture) {
    fill(stage, h("div.empty", null,
      h("b", null, t("status.nocapture")), " ",
      ...t("status.nocapture.hint", { cmd: "\u0000" }).split("\u0000").flatMap((part, i) =>
        i ? [h("code", null, "agentloupe record -- <command>"), part] : [part])));
    return;
  }
  const events = visibleEvents();
  const origin = S.events.length ? S.events[0].ts : 0;
  VIEWS[S.view](stage, {
    events,
    allEvents: S.events,
    snapshot: S.snapshot,
    origin,
    captureId: S.captureId,
    selectedId: S.selectedId,
    hideNoise: S.hideNoise,
    payloadNote: payloadNote(),
    fetchJson,
    setHideNoise(value) {
      S.hideNoise = value;
      store.set("hideNoise", value ? "1" : "0");
      renderView();
    },
    openEvent(e) {
      S.selectedId = e.id;
      showEvent(e);
      for (const el of document.querySelectorAll(".row.sel")) el.classList.remove("sel");
      for (const el of document.querySelectorAll(`.row[data-id="${CSS.escape(e.id)}"]`)) el.classList.add("sel");
    },
  });
}

function showLoading() {
  fill($("#stage"), h("div.empty", null, t("status.loading"), "…"));
}

function showProblem(message) {
  fill($("#stage"), h("div.empty", null, h("b", null, message)));
}

/* ---------- preferences ---------- */

function setTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
  store.set("theme", theme || "");
  redrawTimeline();
}

function toggleTheme() {
  const current = document.documentElement.dataset.theme
    || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  setTheme(current === "dark" ? "light" : "dark");
}

function setScale(k) {
  S.scale = k;
  document.documentElement.style.setProperty("--scale", String(k));
  store.set("scale", String(k));
  redrawTimeline();
}

function setLang(lang) {
  setLanguage(lang);
  store.set("lang", lang);
  $("#lang-btn").textContent = lang === "zh" ? "EN" : "中";
  translateStatic();
  renderTop();
  if (S.snapshot || S.capture) renderView();
}

function onKey(ev) {
  const tag = ev.target.tagName;
  if (!$("#capture-pop").hidden) {
    if (ev.key === "Escape") { openPicker(false); $("#capture-btn").focus(); }
    return;
  }
  if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA" || ev.metaKey || ev.ctrlKey || ev.altKey) return;
  const names = Object.keys(VIEWS);
  if (ev.key === "Escape" && isDetailOpen()) closeDetail();
  else if (ev.key === "/") { ev.preventDefault(); openPicker(true); }
  else if (ev.key >= "1" && ev.key <= String(names.length)) setView(names[Number(ev.key) - 1]);
  else if (ev.key === "t" || ev.key === "T") toggleTheme();
  else if (ev.key === "+" || ev.key === "=") setScale(Math.min(1.45, +(S.scale + 0.15).toFixed(2)));
  else if (ev.key === "-") setScale(Math.max(0.85, +(S.scale - 0.15).toFixed(2)));
}

/* ---------- start ---------- */

async function init() {
  const theme = store.get("theme");
  if (theme) document.documentElement.dataset.theme = theme;
  if (S.scale !== 1) setScale(S.scale);
  const browserZh = (navigator.language || "").toLowerCase().startsWith("zh");
  setLanguage(store.get("lang") || (browserZh ? "zh" : "en"));
  $("#lang-btn").textContent = language() === "zh" ? "EN" : "中";
  translateStatic();

  $("#capture-btn").onclick = () => openPicker();
  $("#capture-q").oninput = renderPicker;
  document.addEventListener("click", (ev) => {
    if (!$("#capture-pop").hidden && !ev.target.closest(".picker")) openPicker(false);
  });
  $("#theme-btn").onclick = toggleTheme;
  $("#size-btn").onclick = () => setScale(S.scale >= 1.3 ? 1 : +(S.scale + 0.15).toFixed(2));
  $("#lang-btn").onclick = () => setLang(language() === "zh" ? "en" : "zh");
  for (const button of document.querySelectorAll("#tabs button")) {
    button.onclick = () => setView(button.dataset.view);
  }
  document.addEventListener("keydown", onKey);
  onDetailClose(() => {
    S.selectedId = null;
    for (const el of document.querySelectorAll(".row.sel")) el.classList.remove("sel");
  });
  let resizeFrame = 0;
  window.addEventListener("resize", () => {
    cancelAnimationFrame(resizeFrame);
    resizeFrame = requestAnimationFrame(redrawTimeline);
  });

  S.view = viewFromPath();
  for (const button of document.querySelectorAll("#tabs button")) {
    button.setAttribute("aria-current", button.dataset.view === S.view ? "page" : "false");
  }
  $("#capture-title").textContent = t("picker.loading");
  showLoading();
  try {
    S.live = await fetchJson("/api/v1/live/status");
    await loadCaptures();
  } catch (err) {
    $("#capture-title").textContent = "";
    showProblem(err instanceof AuthError ? err.message : t("status.error", { error: err.message }));
    return;
  }
  const wanted = new URLSearchParams(location.search).get("capture");
  const id = (wanted && S.captures.some((c) => c.id === wanted) && wanted)
    || (S.live?.live && S.live.capture_id)
    || S.captures[0]?.id
    || null;
  if (!id) {
    S.capture = null;
    renderTop();
    renderView();
    watchLive();
    return;
  }
  watchLive();
  await selectCapture(id);
}

init();
