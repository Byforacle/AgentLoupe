// Propagation graph: processes, files, executables and sockets joined by the
// label propagation steps (R1-R14) the kernel reported. A chain filter keeps
// one model call's consequences in focus.

import { showNode } from "./detail.js";
import { t } from "./i18n.js";
import { fill, h, isNoise, s } from "./lib.js";

const MAX_NODES = 400;
const state = {
  chain: "", positions: new Map(), captureId: null, transform: { x: 0, y: 0, k: 1 }, fitted: false,
  selected: null, filterKey: "",
};

const EDGE_COLOR = {
  fork: "--s7", execve: "--s7",
  write: "--s2", file_attach: "--s2", read: "--s2", close: "--s2",
  connect: "--s5", accept: "--s5", net_send: "--s5", net_recv: "--s5", fd_alias: "--s5",
  thread_attach: "--s4",
};
const NODE_KINDS = ["process", "file", "exe", "fd", "misc"];

function trimLabel(label, max = 30) {
  if (!label || label.length <= max) return label || "";
  return `…${label.slice(-(max - 1))}`;
}

function prepare(graph) {
  const degree = new Map();
  for (const e of graph.edges) {
    degree.set(e.source, (degree.get(e.source) || 0) + 1);
    degree.set(e.target, (degree.get(e.target) || 0) + 1);
  }
  let nodes = graph.nodes.filter((n) => degree.has(n.id));
  let capped = false;
  if (nodes.length > MAX_NODES) {
    capped = true;
    nodes = nodes.sort((a, b) => degree.get(b.id) - degree.get(a.id)).slice(0, MAX_NODES);
  }
  const keep = new Set(nodes.map((n) => n.id));
  const pairs = new Map();
  for (const e of graph.edges) {
    if (!keep.has(e.source) || !keep.has(e.target)) continue;
    const key = `${e.source}\u0000${e.target}`;
    let pair = pairs.get(key);
    if (!pair) {
      pair = { source: e.source, target: e.target, edges: [], label: e.label };
      pairs.set(key, pair);
    }
    pair.edges.push(e);
  }
  return { nodes: nodes.map((n) => ({ ...n, degree: degree.get(n.id) })), pairs: [...pairs.values()], capped };
}

/** Fruchterman–Reingold layout; known nodes keep their previous position. */
function layout(nodes, pairs, width, height) {
  const pos = new Map();
  const area = width * height;
  const k = Math.max(40, Math.min(130, Math.sqrt(area / Math.max(1, nodes.length)) * 0.3));
  const neighbors = new Map(nodes.map((n) => [n.id, []]));
  for (const p of pairs) {
    neighbors.get(p.source)?.push(p.target);
    neighbors.get(p.target)?.push(p.source);
  }
  let fresh = 0;
  nodes.forEach((n, i) => {
    const old = state.positions.get(n.id);
    if (old) { pos.set(n.id, { ...old }); return; }
    const anchor = neighbors.get(n.id).map((id) => state.positions.get(id)).find(Boolean);
    const angle = i * 2.399963;     // golden angle spiral
    const r = anchor ? k * 0.6 : Math.sqrt(i + 1) * k * 0.5;
    const base = anchor || { x: 0, y: 0 };
    pos.set(n.id, { x: base.x + r * Math.cos(angle), y: base.y + r * Math.sin(angle) });
    fresh++;
  });
  const iterations = fresh === 0 ? 0 : fresh === nodes.length ? 260 : 90;
  let temp = fresh === nodes.length ? width / 8 : k;
  const list = nodes.map((n) => pos.get(n.id));
  for (let it = 0; it < iterations; it++) {
    const disp = list.map(() => ({ x: 0, y: 0 }));
    for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        let dx = list[i].x - list[j].x;
        let dy = list[i].y - list[j].y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 0.5; }
        const f = (k * k) / d2;
        disp[i].x += dx * f; disp[i].y += dy * f;
        disp[j].x -= dx * f; disp[j].y -= dy * f;
      }
    }
    const index = new Map(nodes.map((n, i) => [n.id, i]));
    for (const p of pairs) {
      const a = index.get(p.source), b = index.get(p.target);
      const dx = list[a].x - list[b].x, dy = list[a].y - list[b].y;
      const d = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const f = d / k;
      disp[a].x -= dx * f; disp[a].y -= dy * f;
      disp[b].x += dx * f; disp[b].y += dy * f;
    }
    for (let i = 0; i < list.length; i++) {
      disp[i].x -= list[i].x * 0.08;       // gravity keeps islands together
      disp[i].y -= list[i].y * 0.08;
      const len = Math.sqrt(disp[i].x ** 2 + disp[i].y ** 2) || 1;
      const step = Math.min(len, temp);
      list[i].x += (disp[i].x / len) * step;
      list[i].y += (disp[i].y / len) * step;
    }
    temp *= 0.97;
  }
  for (const n of nodes) state.positions.set(n.id, pos.get(n.id));
  return pos;
}

function shape(kind, r) {
  if (kind === "file") return s("rect.shape", { x: -r, y: -r, width: 2 * r, height: 2 * r, rx: 2 });
  if (kind === "exe") return s("path.shape", { d: `M0 ${-r * 1.3}L${r * 1.3} 0L0 ${r * 1.3}L${-r * 1.3} 0Z` });
  if (kind === "fd") return s("path.shape", { d: `M0 ${-r * 1.2}L${r * 1.15} ${r * 0.9}L${-r * 1.15} ${r * 0.9}Z` });
  return s("circle.shape", { r });
}

export async function renderGraph(root, ctx) {
  if (state.captureId !== ctx.captureId) {
    state.captureId = ctx.captureId;
    state.positions.clear();
    state.transform = { x: 0, y: 0, k: 1 };
    state.fitted = false;
    state.chain = "";
    state.selected = null;
  }
  const query = ctx.captureId ? `?capture_id=${encodeURIComponent(ctx.captureId)}` : "";
  let graph;
  try {
    graph = await ctx.fetchJson(`/api/v1/prop_graph${query}`);
  } catch (err) {
    fill(root, h("p.empty", null, String(err.message || err)));
    return;
  }
  if (!root.isConnected) return;
  drawGraph(root, ctx, graph);
}

/** Lay out and draw the part of the graph the filters keep: one chain (or all)
 * and, with "Hide noise", without an agent's own state files, stdio plumbing,
 * local DNS or IPC. A filter change gets a fresh layout fitted to the view. */
function drawGraph(root, ctx, graph) {
  const chains = [...new Set(graph.edges.map((e) => e.chain_id).filter(Boolean))].sort((a, b) => a - b);
  if (state.chain && !chains.includes(Number(state.chain))) state.chain = "";
  const filterKey = `${state.chain}|${ctx.hideNoise}`;
  if (state.filterKey !== filterKey) {
    state.filterKey = filterKey;
    state.positions.clear();
    state.fitted = false;
  }
  const kept = graph.edges.filter((e) =>
    (!state.chain || String(e.chain_id) === state.chain)
    && !(ctx.hideNoise && isNoise(e.noise_level, e.signal_class)));
  const { nodes, pairs, capped } = prepare({ nodes: graph.nodes, edges: kept });

  const svg = s("svg.graph-svg", { role: "img", "aria-label": t("view.graph") });
  const world = s("g");
  svg.append(world);
  const wrap = h("div.graph-wrap", null, svg);

  fill(root,
    h("div.bar", null,
      h("label", null, `${t("graph.chain")} `,
        h("select.btn", { onchange: (ev) => { state.chain = ev.target.value; drawGraph(root, ctx, graph); } },
          h("option", { value: "" }, t("graph.allChains")),
          chains.map((c) => h("option", { value: c, selected: String(c) === state.chain }, `chain ${c}`)))),
      h("label.btn", null,
        h("input", { type: "checkbox", checked: ctx.hideNoise, onchange: (ev) => ctx.setHideNoise(ev.target.checked) }),
        t("common.hideNoise")),
      h("span.count", null, t("graph.stats", { nodes: nodes.length, edges: kept.length })),
      capped ? h("span.count", null, t("graph.capped", { n: MAX_NODES })) : null,
      h("span.grow"),
      h("div.legend", null,
        NODE_KINDS.filter((k) => nodes.some((n) => n.kind === k)).map((k) =>
          h("span", null, h(`span.sw.n-${k}`), t(`graph.node.${k}`)))),
    ),
    nodes.length ? wrap : h("p.empty", null, t("graph.none")),
    nodes.length ? h("div.hint", null, t("graph.hint")) : null,
  );
  if (!nodes.length) return;

  const width = wrap.clientWidth || 900;
  const height = wrap.clientHeight || 600;
  const pos = layout(nodes, pairs, width, height);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const nodeEls = new Map();

  for (const pair of pairs) {
    const a = pos.get(pair.source), b = pos.get(pair.target);
    const line = s("line.edge", { x1: a.x, y1: a.y, x2: b.x, y2: b.y });
    line.style.setProperty("--c", `var(${EDGE_COLOR[pair.label] || "--muted"})`);
    line.append(s("title", null, `${pair.label} ×${pair.edges.length}`));
    world.append(line);
  }
  for (const n of nodes) {
    const p = pos.get(n.id);
    const r = n.kind === "process" ? Math.min(11, 6 + Math.sqrt(n.degree)) : 5.5;
    const g = s(`g.node.n-${n.kind}`, {
      transform: `translate(${p.x} ${p.y})`,
      tabindex: 0,
      onclick: (ev) => { ev.stopPropagation(); select(n.id); },
      onkeydown: (ev) => { if (ev.key === "Enter") select(n.id); },
    }, s("title", null, n.label));
    // Glyphs keep their screen size at any zoom (see --inv in app.css).
    const glyph = s("g.glyph", null, shape(n.kind, r));
    if (nodes.length <= 80 || n.kind === "process" || n.degree > 1) {
      glyph.append(s("text", { x: r + 4, y: 4 }, trimLabel(n.label)));
    }
    g.append(glyph);
    world.append(g);
    nodeEls.set(n.id, g);
  }

  function select(id) {
    state.selected = id;
    paint();
    const node = byId.get(id);
    const incident = kept
      .filter((e) => e.source === id || e.target === id)
      .sort((a, b) => a.timestamp_ms - b.timestamp_ms);
    showNode(node, incident, (edge) => select(edge.source === id ? edge.target : edge.source));
  }

  function paint() {
    for (const [id, el] of nodeEls) el.classList.toggle("sel", id === state.selected);
  }

  function applyTransform() {
    const { x, y, k } = state.transform;
    world.setAttribute("transform", `translate(${width / 2 + x} ${height / 2 + y}) scale(${k})`);
    world.style.setProperty("--inv", String(1 / k));
  }

  let drag = null;
  svg.addEventListener("pointerdown", (ev) => {
    if (ev.target.closest(".node")) return;
    drag = { x: ev.clientX, y: ev.clientY, start: { ...state.transform } };
    svg.setPointerCapture(ev.pointerId);
    svg.classList.add("dragging");
  });
  svg.addEventListener("pointermove", (ev) => {
    if (!drag) return;
    state.transform.x = drag.start.x + ev.clientX - drag.x;
    state.transform.y = drag.start.y + ev.clientY - drag.y;
    applyTransform();
  });
  svg.addEventListener("pointerup", () => { drag = null; svg.classList.remove("dragging"); });
  svg.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const rect = svg.getBoundingClientRect();
    const cx = ev.clientX - rect.left - width / 2 - state.transform.x;
    const cy = ev.clientY - rect.top - height / 2 - state.transform.y;
    const factor = Math.exp(-ev.deltaY * 0.0015);
    const k = Math.min(6, Math.max(0.15, state.transform.k * factor));
    const ratio = k / state.transform.k;
    state.transform.x -= cx * (ratio - 1);
    state.transform.y -= cy * (ratio - 1);
    state.transform.k = k;
    applyTransform();
  }, { passive: false });

  function fit() {
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const p of pos.values()) {
      x0 = Math.min(x0, p.x); y0 = Math.min(y0, p.y);
      x1 = Math.max(x1, p.x); y1 = Math.max(y1, p.y);
    }
    const k = Math.max(0.2, Math.min(1.6, (width - 240) / Math.max(1, x1 - x0), (height - 100) / Math.max(1, y1 - y0)));
    state.transform = { k, x: -((x0 + x1) / 2) * k, y: -((y0 + y1) / 2) * k };
  }
  svg.addEventListener("dblclick", () => { fit(); applyTransform(); });

  if (!state.fitted) {
    fit();
    state.fitted = true;
  }
  applyTransform();
  paint();
}
