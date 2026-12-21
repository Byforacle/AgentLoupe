// Shared helpers: DOM building, formatting, local preferences, and the event
// model every view draws from.
//
// Captured text (prompts, responses, paths, command lines) is untrusted. The
// DOM is only ever built through h(), which sets text with textContent and
// never parses HTML.

import { t } from "./i18n.js";

const SVG_NS = "http://www.w3.org/2000/svg";

/** h("div.a.b", {attrs}, children...) — `on*` attrs become listeners. */
export function h(spec, attrs, ...children) {
  const [tag, ...classes] = spec.split(".");
  const el = document.createElement(tag || "div");
  if (classes.length) el.className = classes.join(" ");
  apply(el, attrs);
  append(el, children);
  return el;
}

export function s(spec, attrs, ...children) {
  const [tag, ...classes] = spec.split(".");
  const el = document.createElementNS(SVG_NS, tag);
  if (classes.length) el.setAttribute("class", classes.join(" "));
  apply(el, attrs);
  append(el, children);
  return el;
}

function apply(el, attrs) {
  if (!attrs) return;
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value);
    else if (key === "class") el.setAttribute("class", value);
    else if (key === "text") el.textContent = value;
    else if (key === "style") for (const [p, v] of Object.entries(value)) el.style.setProperty(p, v);
    else if (key === "dataset") Object.assign(el.dataset, value);
    else if (value === true) el.setAttribute(key, "");
    else el.setAttribute(key, String(value));
  }
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export const $ = (sel, root = document) => root.querySelector(sel);

export function clear(el) {
  el.replaceChildren();
  return el;
}

/** Replace el's children; like h(), skips null/false and flattens arrays. */
export function fill(el, ...children) {
  el.replaceChildren();
  append(el, children);
  return el;
}

export const store = {
  get(key) { try { return localStorage.getItem(`agentloupe.${key}`); } catch { return null; } },
  set(key, value) { try { localStorage.setItem(`agentloupe.${key}`, value); } catch { /* private window */ } },
};

let toastTimer = 0;
export function toast(message) {
  const el = $("#toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 2600);
}

export function css(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

/* ---------- formatting ---------- */

// Captures with a collector SESSION header have wall-clock timestamps; older
// ones only have kernel uptime, shown relative to the capture start.
const WALL_CLOCK_MS = 1e12;

export function fmtClock(ms, origin = 0) {
  if (!ms) return "";
  if (ms >= WALL_CLOCK_MS) {
    const d = new Date(ms);
    const pad = (n, w = 2) => String(n).padStart(w, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
  }
  return `+${((ms - origin) / 1000).toFixed(3)} s`;
}

export function fmtDateTime(ms) {
  if (!ms) return "";
  if (ms < WALL_CLOCK_MS) return fmtClock(ms);
  const d = new Date(ms);
  return `${d.toLocaleDateString()} ${d.toLocaleTimeString([], { hour12: false })}`;
}

export function fmtRel(ms) {
  const abs = Math.abs(ms);
  if (abs < 1000) return `${Math.round(ms)} ms`;
  if (abs < 60_000) return `${(ms / 1000).toFixed(abs < 10_000 ? 2 : 1)} s`;
  return `${(ms / 60_000).toFixed(1)} min`;
}

export function fmtNum(n) {
  if (n === null || n === undefined) return "0";
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e4) return `${(n / 1e3).toFixed(1)}k`;
  return String(n);
}

export function pretty(value) {
  if (typeof value === "string") return value;
  try { return JSON.stringify(value, null, 2); } catch { return String(value); }
}

export function who(pid, comm) {
  return `${comm || "?"}(${pid ?? "?"})`;
}

/* ---------- event model ---------- */

export const KINDS = ["prompt", "response", "process", "file", "net", "label", "tls", "other"];

// Display classes (from the server's noise reducer) hidden by "Hide noise":
// an agent's own state files, shell environment bootstrap, stdio plumbing,
// local DNS and IPC.
const NOISE_CLASSES = new Set(["internal_openclaw_file", "env_bootstrap", "tool_stdio", "dns_local", "local_ipc"]);

export function isNoise(noiseLevel, signalClass) {
  return noiseLevel === "verbose" || NOISE_CLASSES.has(signalClass);
}

const RULES = {
  1: ["label", "THREAD"],
  3: ["process", "FORK"],
  4: ["file", "WRITE"],
  5: ["net", "CONNECT"],
  6: ["process", "EXEC"],
  8: ["file", "OPEN"],
  9: ["file", "READ"],
  10: ["file", "CLOSE"],
  11: ["net", "ACCEPT"],
  12: ["net", "SEND"],
  13: ["net", "RECV"],
  14: ["net", "FD_ALIAS"],
};

export function classify(ev) {
  const d = ev.details && typeof ev.details === "object" ? ev.details : {};
  if (ev.audit_type === "llm_prompt") return ["prompt", "PROMPT"];
  if (ev.audit_type === "llm_response") return ["response", "RESPONSE"];
  if (ev.audit_type === "unattached_chunk") return ["tls", "TLS"];
  if (ev.audit_type?.startsWith("prop_")) {
    const rule = RULES[d.rule];
    if (rule) return rule;
    return ["other", (ev.action || ev.audit_type.slice(5)).toUpperCase()];
  }
  return ["other", (ev.audit_type || "EVENT").toUpperCase()];
}

/** Snapshot audit rows → display events, oldest first. */
export function displayEvents(snapshot) {
  const out = [];
  for (const ev of snapshot?.audit_events || []) {
    const d = ev.details && typeof ev.details === "object" ? ev.details : {};
    const [kind, label] = classify(ev);
    const chain = d.chain_id || null;
    let target = ev.target || "";
    if (label === "FORK" && d.ppid) target = t("event.forkFrom", { ppid: d.ppid });
    else if (label === "THREAD") target = t("event.label", { cls: d.cls_name || "?" });
    else if (label === "EXEC" && typeof d.cmdline === "string" && d.cmdline) target = d.cmdline.split("\u0000").join(" ");
    out.push({
      id: ev.id,
      ts: ev.timestamp_ms || 0,
      ns: d.timestamp_ns || d.first_timestamp_ns || 0,
      kind,
      label,
      pid: ev.pid,
      comm: ev.comm || d.comm || "",
      chain,
      summary: ev.summary || "",
      target,
      noise: d.noise_level || "context",
      signal: d.signal_class || "",
      collapsed: d.raw_event_count || 0,
      err: ev.status === "error",
      raw: ev,
    });
  }
  out.sort((a, b) => a.ts - b.ts || a.ns - b.ns);
  return out;
}

export function eventText(e) {
  if (e.kind === "prompt" || e.kind === "response") return e.summary || e.target;
  return e.target || e.summary;
}

export function kindTag(kind, label, err = false) {
  return h(`span.tag.k-${kind}${err ? ".err" : ""}`, { title: t(`kind.${kind}`) }, label);
}

/** One clickable event row: time, kind, process, what. */
export function eventRow(e, { origin = 0, onOpen, selected = false, future = false, extra = null } = {}) {
  return h(
    `button.row${selected ? ".sel" : ""}${future ? ".future" : ""}`,
    { onclick: () => onOpen?.(e), title: eventText(e), dataset: { id: e.id } },
    h("time", null, fmtClock(e.ts, origin)),
    kindTag(e.kind, e.label, e.err),
    h("span.who", null, who(e.pid, e.comm)),
    extra,
    h("span.what", null, eventText(e)),
    e.collapsed > 1 ? h("span.n", null, `×${e.collapsed}`) : null,
  );
}

export function scopeText(scope) {
  if (!scope || !scope.mode) return t("scope.unknown");
  if (scope.mode === "tree") return t("scope.tree", { pid: scope.pid });
  if (scope.mode === "pid") return t("scope.pid", { pid: scope.pid });
  if (scope.mode === "uid") return t("scope.uid", { uid: scope.uid });
  if (scope.mode === "system") return t("scope.system");
  return scope.mode;
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("common.copied"));
  } catch { /* clipboard unavailable */ }
}
