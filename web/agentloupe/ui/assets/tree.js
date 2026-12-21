// Process tree: parent/child processes from the capture, each with the
// model calls and system events attributed to it.

import { t } from "./i18n.js";
import { KINDS, clear, fill, eventRow, fmtClock, h, kindTag } from "./lib.js";

const state = { collapsed: new Set(), expandedRows: new Set(), allOpen: true };
const ROWS = 30;

function buildTree(snapshot, events) {
  const nodes = new Map();
  const ensure = (pid, seed = {}) => {
    if (pid === null || pid === undefined) return null;
    let node = nodes.get(pid);
    if (!node) {
      node = { pid, ppid: null, comm: "", argv: [], command: "", start: null, events: [], children: [] };
      nodes.set(pid, node);
    }
    Object.assign(node, Object.fromEntries(Object.entries(seed).filter(([, v]) => v !== null && v !== undefined && v !== "")));
    return node;
  };
  for (const p of snapshot?.process_nodes || []) {
    ensure(p.pid, { ppid: p.ppid, comm: p.comm, argv: p.argv, command: p.command, start: p.start_timestamp_ms });
  }
  for (const e of events) {
    const node = ensure(e.pid);
    if (!node) continue;
    if (!node.comm) node.comm = e.comm;
    if (node.start === null || e.ts < node.start) node.start = e.ts;
    node.events.push(e);
    const ppid = e.raw.details?.ppid;
    if (e.label === "FORK" && ppid && ppid !== e.pid && node.ppid === null) node.ppid = ppid;
  }
  const roots = [];
  for (const node of nodes.values()) {
    const parent = node.ppid !== null ? nodes.get(node.ppid) : null;
    if (parent && parent !== node) parent.children.push(node);
    else roots.push(node);
  }
  const order = (a, b) => (a.start ?? 0) - (b.start ?? 0) || a.pid - b.pid;
  for (const node of nodes.values()) node.children.sort(order);
  // Roots that never saw a model call or an event sink to the bottom.
  roots.sort((a, b) => (b.events.length > 0) - (a.events.length > 0) || order(a, b));
  return { roots, count: nodes.size };
}

function kindCounts(events) {
  const counts = new Map();
  for (const e of events) counts.set(e.kind, (counts.get(e.kind) || 0) + 1);
  return KINDS.filter((k) => counts.has(k)).map((k) => kindTag(k, `${t(`kind.${k}`)} ${counts.get(k)}`));
}

function nodeView(node, ctx, redraw, depth = 0) {
  const open = !state.collapsed.has(node.pid);
  const hasBody = node.children.length || node.events.length;
  const showAll = state.expandedRows.has(node.pid);
  const rows = showAll ? node.events : node.events.slice(0, ROWS);
  const argv = node.argv?.length ? node.argv.join(" ") : node.command || "";
  return h("div.pnode", null,
    h("button.phead", {
      "aria-expanded": hasBody ? String(open) : null,
      onclick: () => {
        if (open) state.collapsed.add(node.pid); else state.collapsed.delete(node.pid);
        redraw();
      },
    },
      h("span.tw", null, hasBody ? (open ? "▾" : "▸") : ""),
      h("span.pn", null, node.comm || "?"),
      h("span.pid", null, `pid ${node.pid}`),
      h("span.kinds", null, kindCounts(node.events)),
      h("span.life", null, node.start ? fmtClock(node.start, ctx.origin) : ""),
      argv ? h("span.argv", { title: argv }, argv) : null,
    ),
    open && rows.length ? h("ul.rows", null, rows.map((e) => h("li", null,
      eventRow(e, { origin: ctx.origin, onOpen: ctx.openEvent, selected: e.id === ctx.selectedId })))) : null,
    open && node.events.length > rows.length
      ? h("button.more", { onclick: () => { state.expandedRows.add(node.pid); redraw(); } },
        t("common.showMore", { n: node.events.length - rows.length })) : null,
    open ? node.children.map((child) => nodeView(child, ctx, redraw, depth + 1)) : null,
  );
}

export function renderTree(root, ctx) {
  const { roots, count } = buildTree(ctx.snapshot, ctx.events);
  const body = h("div.tree");
  const allPids = [];
  const walk = (n) => { allPids.push(n.pid); n.children.forEach(walk); };
  roots.forEach(walk);
  const redraw = () => fill(body, roots.map((node) => nodeView(node, ctx, redraw)));
  fill(root,
    h("div.bar", null,
      h("button.btn", { onclick: () => { state.collapsed.clear(); redraw(); } }, t("tree.expand")),
      h("button.btn", { onclick: () => { allPids.forEach((p) => state.collapsed.add(p)); redraw(); } }, t("tree.collapse")),
      h("label.btn", null,
        h("input", { type: "checkbox", checked: ctx.hideNoise, onchange: (ev) => ctx.setHideNoise(ev.target.checked) }),
        t("common.hideNoise")),
      h("span.count", null, `${count} ${t("facts.processes")}`),
    ),
    h("div.pad", null, count ? body : h("p.empty", null, t("tree.none"))),
  );
  redraw();
}
