// Timeline: one lane per process, a bar for every model call (prompt to
// response) and a mark for every event, coloured by kind. A playhead replays
// the capture; events after it fade.

import { t } from "./i18n.js";
import { KINDS, fill, css, eventRow, fmtClock, fmtRel, h, who } from "./lib.js";

const AXIS = 28;
const LANE = 24;
const MAX_LANES = 80;
const SPEEDS = [1, 4, 16, 64];

const view = {
  captureId: null,
  range: null,          // [start, end] ms currently shown
  follow: true,         // keep showing everything as a live capture grows
  t: Infinity,          // playhead; Infinity = everything
  playing: false,
  speed: 4,
  listLimit: 300,
};

let model = null;       // lanes, calls, span — rebuilt when events change
let dom = null;
let ctx = null;         // view context from app.js

export function resetTimeline(captureId) {
  if (view.captureId !== captureId) {
    view.captureId = captureId;
    view.range = null;
    view.follow = true;
    view.t = Infinity;
    view.playing = false;
    view.listLimit = 300;
  }
}

function build(events) {
  const lanes = new Map();
  for (const e of events) {
    let lane = lanes.get(e.pid);
    if (!lane) {
      lane = { pid: e.pid, comm: e.comm, first: e.ts, events: [], llm: false };
      lanes.set(e.pid, lane);
    }
    lane.events.push(e);
    if (e.kind === "prompt" || e.kind === "response") {
      lane.llm = true;
      lane.comm = e.comm || lane.comm;
    } else if (!lane.llm && e.comm && e.label !== "FORK") {
      lane.comm = e.comm;     // the name after exec, not the parent's at fork
    }
  }
  let ordered = [...lanes.values()].sort((a, b) => (b.llm - a.llm) || a.first - b.first);
  if (ordered.length > MAX_LANES) {
    const rest = { pid: null, comm: `+${ordered.length - MAX_LANES + 1}`, first: 0, events: [], llm: false };
    for (const lane of ordered.slice(MAX_LANES - 1)) rest.events.push(...lane.events);
    ordered = [...ordered.slice(0, MAX_LANES - 1), rest];
  }
  ordered.forEach((lane, i) => { lane.y = AXIS + i * LANE; });

  const prompts = new Map();
  const calls = [];
  for (const e of events) {
    if (e.kind === "prompt" && e.chain) prompts.set(e.chain, e);
    if (e.kind === "response" && e.chain && prompts.has(e.chain)) {
      const p = prompts.get(e.chain);
      calls.push({ pid: p.pid, start: p.ts, end: Math.max(e.ts, p.ts), err: e.err, chain: e.chain });
    }
  }
  const start = events.length ? events[0].ts : 0;
  const end = events.length ? events[events.length - 1].ts : 1;
  const pad = Math.max(50, (end - start) * 0.02);
  return { lanes: ordered, calls, span: [start - pad, end + pad], origin: start, events };
}

export function renderTimeline(root, context) {
  ctx = context;
  model = build(context.events);
  if (!view.range || view.follow) view.range = model.span.slice();

  const speed = h("select.btn", { "aria-label": t("tl.speed"), onchange: (ev) => { view.speed = Number(ev.target.value); } },
    SPEEDS.map((v) => h("option", { value: v, selected: v === view.speed }, `${v}×`)));
  const play = h("button.btn", { onclick: togglePlay });
  const final = h("button.btn", { onclick: () => { stop(); setT(Infinity); } }, t("tl.final"));
  const clock = h("span.clock");
  const canvas = h("canvas.tl-canvas", { "aria-label": t("view.timeline") });
  const tip = h("div.tip", { hidden: true });
  const list = h("div");
  dom = { root, play, final, clock, canvas, tip, list, body: null };

  fill(root,
    h("div.bar", null,
      play, speed, clock, final,
      h("label.btn", null,
        h("input", { type: "checkbox", checked: context.hideNoise, onchange: (ev) => context.setHideNoise(ev.target.checked) }),
        t("common.hideNoise")),
      h("span.grow"),
      h("div.legend", null, KINDS.filter((k) => context.events.some((e) => e.kind === k)).map((k) =>
        h("span", null, h(`span.sw.k-${k}`, { style: { "--c": `var(--k-${k})` } }), t(`kind.${k}`)))),
    ),
    dom.body = h("div.tl-body", null, canvas, tip),
    h("div.hint", null, t("tl.hint")),
    h("div.pad", null, list),
  );
  wire();
  draw();
  renderList();
  renderControls();
}

export function redrawTimeline() {
  if (dom && dom.canvas.isConnected) draw();
}

/* ---------- geometry ---------- */

function gutter(w) { return w < 640 ? 120 : 190; }
function xOf(ts, w) {
  const g = gutter(w);
  return g + ((ts - view.range[0]) / (view.range[1] - view.range[0])) * (w - g - 12);
}
function tOf(x, w) {
  const g = gutter(w);
  return view.range[0] + ((x - g) / (w - g - 12)) * (view.range[1] - view.range[0]);
}
function niceStep(raw) {
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  for (const m of [1, 2, 5, 10]) if (m * p >= raw) return m * p;
  return 10 * p;
}
function clip(c, text, width) {
  if (c.measureText(text).width <= width) return text;
  while (text.length > 1 && c.measureText(`${text}…`).width > width) text = text.slice(0, -1);
  return `${text}…`;
}

let hits = [];

function draw() {
  const { canvas } = dom;
  const w = dom.body.clientWidth || 800;
  const hgt = AXIS + model.lanes.length * LANE + 10;
  const dpr = window.devicePixelRatio || 1;
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(hgt * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(hgt * dpr);
    canvas.style.setProperty("height", `${hgt}px`);
  }
  const c = canvas.getContext("2d");
  c.setTransform(dpr, 0, 0, dpr, 0, 0);
  const C = {
    sheet: css("--sheet"), ink: css("--ink"), ink2: css("--ink-2"), muted: css("--muted"),
    rule: css("--rule"), rule2: css("--rule-2"), hover: css("--hover"), crit: css("--critical"),
  };
  const kc = Object.fromEntries(KINDS.map((k) => [k, css(`--k-${k}`)]));
  const fs = parseFloat(getComputedStyle(document.documentElement).fontSize) || 14;
  const g = gutter(w);
  c.fillStyle = C.sheet;
  c.fillRect(0, 0, w, hgt);
  hits = [];

  // axis: seconds from the first event
  const span = view.range[1] - view.range[0];
  const step = niceStep(span / Math.max(2, (w - g) / 110));
  c.font = `${fs * 0.78}px ${css("--sans")}`;
  c.textBaseline = "middle";
  c.textAlign = "center";
  const first = Math.ceil((view.range[0] - model.origin) / step) * step + model.origin;
  for (let tt = first; tt <= view.range[1]; tt += step) {
    const x = xOf(tt, w);
    c.fillStyle = C.rule2;
    c.fillRect(Math.round(x), AXIS - 4, 1, hgt - AXIS);
    c.fillStyle = C.muted;
    c.fillText(fmtRel(tt - model.origin), x, AXIS / 2);
  }
  c.fillStyle = C.rule;
  c.fillRect(g, AXIS - 1, w - g - 12, 1);

  // lane labels
  c.textAlign = "left";
  c.font = `${fs * 0.82}px ${css("--mono")}`;
  for (const lane of model.lanes) {
    const cy = lane.y + LANE / 2;
    c.fillStyle = lane.llm ? C.ink : C.ink2;
    const label = lane.pid === null ? lane.comm : t("tl.lane", { comm: lane.comm || "?", pid: lane.pid });
    c.fillText(clip(c, label, g - 16), 10, cy);
    c.fillStyle = C.rule2;
    c.fillRect(g, lane.y + LANE - 0.5, w - g - 12, 0.5);
  }

  c.save();
  c.beginPath();
  c.rect(g - 2, AXIS, w - g - 10, hgt - AXIS);
  c.clip();
  const laneOf = new Map(model.lanes.map((lane) => [lane.pid, lane]));
  const restLane = model.lanes.find((lane) => lane.pid === null);
  const live = (ts) => ts <= view.t;

  // model calls in flight
  for (const call of model.calls) {
    const lane = laneOf.get(call.pid) || restLane;
    if (!lane) continue;
    const xa = xOf(call.start, w);
    const xb = Math.max(xa + 3, xOf(Math.min(call.end, view.t), w));
    if (!live(call.start) || xb < g || xa > w) continue;
    c.globalAlpha = 0.28;
    c.fillStyle = call.err ? C.crit : kc.prompt;
    c.fillRect(xa, lane.y + LANE / 2 - 4, xb - xa, 8);
    c.globalAlpha = 1;
  }

  // event marks
  for (const lane of model.lanes) {
    const cy = lane.y + LANE / 2;
    for (const e of lane.events) {
      const x = xOf(e.ts, w);
      if (x < g - 4 || x > w) continue;
      const tall = e.kind === "prompt" || e.kind === "response";
      const mh = tall ? 16 : 10;
      c.globalAlpha = live(e.ts) ? 1 : 0.18;
      c.fillStyle = e.err ? C.crit : kc[e.kind] || C.muted;
      c.fillRect(x - 1.5, cy - mh / 2, tall ? 4 : 3, mh);
      hits.push({ x: x - 3, x2: x + 3, y: lane.y, y2: lane.y + LANE, e });
    }
  }
  c.globalAlpha = 1;
  c.restore();

  // playhead
  if (Number.isFinite(view.t)) {
    const x = xOf(view.t, w);
    c.fillStyle = C.ink;
    c.fillRect(Math.round(x) - 1, AXIS - 6, 2, hgt - AXIS + 6);
    c.beginPath();
    c.moveTo(x - 5, AXIS - 10);
    c.lineTo(x + 5, AXIS - 10);
    c.lineTo(x, AXIS - 3);
    c.closePath();
    c.fill();
  }
}

/* ---------- interaction ---------- */

function at(ev) {
  const rect = dom.canvas.getBoundingClientRect();
  return { x: ev.clientX - rect.left, y: ev.clientY - rect.top, w: rect.width };
}

function hitAt(p) {
  let best = null;
  let dist = Infinity;
  for (const hit of hits) {
    if (p.y < hit.y || p.y > hit.y2 || p.x < hit.x - 3 || p.x > hit.x2 + 3) continue;
    const d = Math.abs((hit.x + hit.x2) / 2 - p.x);
    if (d < dist) { dist = d; best = hit; }
  }
  return best;
}

function wire() {
  const cv = dom.canvas;
  let drag = null;
  cv.addEventListener("pointerdown", (ev) => {
    const p = at(ev);
    drag = { x: ev.clientX, range: view.range.slice(), moved: false, scrub: p.y < AXIS && p.x >= gutter(p.w), w: p.w };
    cv.setPointerCapture(ev.pointerId);
    if (drag.scrub) { stop(); setT(tOf(p.x, p.w)); }
  });
  cv.addEventListener("pointermove", (ev) => {
    const p = at(ev);
    if (drag) {
      if (drag.scrub) { setT(tOf(p.x, p.w)); return; }
      const dx = ev.clientX - drag.x;
      if (Math.abs(dx) > 4) drag.moved = true;
      if (drag.moved) {
        const dt = (dx / (drag.w - gutter(drag.w) - 12)) * (drag.range[1] - drag.range[0]);
        view.range = [drag.range[0] - dt, drag.range[1] - dt];
        view.follow = false;
        dom.tip.hidden = true;
        draw();
        return;
      }
    }
    const hit = hitAt(p);
    cv.style.setProperty("cursor", p.y < AXIS && p.x >= gutter(p.w) ? "col-resize" : hit ? "pointer" : "default");
    showTip(hit, p);
  });
  cv.addEventListener("pointerup", (ev) => {
    const d = drag;
    drag = null;
    if (!d || d.moved || d.scrub) return;
    const hit = hitAt(at(ev));
    if (hit) ctx.openEvent(hit.e);
  });
  cv.addEventListener("pointerleave", () => { dom.tip.hidden = true; });
  cv.addEventListener("dblclick", () => { view.range = model.span.slice(); view.follow = true; draw(); });
  cv.addEventListener("wheel", (ev) => {
    const p = at(ev);
    if (ev.ctrlKey || ev.metaKey) {
      ev.preventDefault();
      const pivot = tOf(p.x, p.w);
      const k = Math.exp(ev.deltaY * 0.0025);
      const full = model.span[1] - model.span[0];
      const span = Math.max(2, Math.min(full * 1.5, (view.range[1] - view.range[0]) * k));
      const f = (pivot - view.range[0]) / (view.range[1] - view.range[0]);
      view.range = [pivot - f * span, pivot - f * span + span];
      view.follow = false;
      draw();
    } else if (Math.abs(ev.deltaX) > Math.abs(ev.deltaY)) {
      ev.preventDefault();
      const dt = (ev.deltaX / (p.w - gutter(p.w))) * (view.range[1] - view.range[0]);
      view.range = [view.range[0] + dt, view.range[1] + dt];
      view.follow = false;
      draw();
    }
  }, { passive: false });
}

function showTip(hit, p) {
  const tip = dom.tip;
  if (!hit) { tip.hidden = true; return; }
  const e = hit.e;
  fill(tip,
    h("div", null, h("b", null, e.label), " ", who(e.pid, e.comm), " · ", fmtClock(e.ts, model.origin)),
    h("div.d", null, (e.target || e.summary || "").slice(0, 300)),
  );
  tip.hidden = false;
  const left = Math.min(p.x + 14, p.w - 320);
  tip.style.setProperty("left", `${Math.max(4, left)}px`);
  tip.style.setProperty("top", `${p.y + 14}px`);
}

/* ---------- replay ---------- */

function setT(value) {
  view.t = value >= model.span[1] ? Infinity : Math.max(model.span[0], value);
  draw();
  renderControls();
  renderList();
}

function stop() {
  view.playing = false;
  renderControls();
}

function togglePlay() {
  if (view.playing) { stop(); return; }
  if (!Number.isFinite(view.t) || view.t >= model.span[1]) view.t = model.span[0];
  view.playing = true;
  renderControls();
  let last = performance.now();
  let lastList = 0;
  const tick = (now) => {
    if (!view.playing || !dom.canvas.isConnected) { view.playing = false; return; }
    view.t += (now - last) * view.speed;
    last = now;
    if (view.t >= model.span[1]) { view.playing = false; setT(Infinity); return; }
    draw();
    renderControls();
    if (now - lastList > 250) { renderList(); lastList = now; }
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

function renderControls() {
  dom.play.textContent = view.playing ? `❚❚ ${t("tl.pause")}` : `▶ ${t("tl.play")}`;
  dom.final.hidden = !Number.isFinite(view.t) && !view.playing;
  dom.clock.textContent = Number.isFinite(view.t)
    ? `${fmtRel(view.t - model.origin)} / ${fmtRel(model.span[1] - model.origin)}`
    : fmtRel(Math.max(0, model.span[1] - model.origin));
}

function renderList() {
  const visible = model.events.filter((e) => e.ts <= view.t);
  const shown = visible.slice(-view.listLimit);
  const hidden = visible.length - shown.length;
  fill(dom.list,
    h("div.list-h", null, t("tl.inView"), h("span.count", null, t("common.events", { n: visible.length }))),
    hidden > 0 ? h("button.more", { onclick: () => { view.listLimit += 500; renderList(); } },
      t("common.showMore", { n: Math.min(500, hidden) })) : null,
    h("ul.rows", null, shown.map((e) => h("li", null,
      eventRow(e, { origin: model.origin, onOpen: ctx.openEvent, selected: e.id === ctx.selectedId })))),
  );
}
