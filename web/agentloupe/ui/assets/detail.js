// The detail column: one event, or one propagation-graph node, in full.

import { t } from "./i18n.js";
import { $, fill, copyText, fmtDateTime, h, kindTag, pretty, who } from "./lib.js";

let onCloseHook = null;

export function onDetailClose(fn) {
  onCloseHook = fn;
}

function frame(title, ...body) {
  const panel = $("#detail");
  fill(panel,
    h("div.detail-h", null,
      h("h2", { title }, title),
      h("button.icon-btn", { title: t("common.close"), "aria-label": t("common.close"), onclick: closeDetail }, "✕"),
    ),
    h("div.detail-b", null, ...body),
  );
  panel.hidden = false;
  $("#shell").classList.add("with-detail");
  panel.scrollTop = 0;
}

export function closeDetail() {
  $("#detail").hidden = true;
  $("#shell").classList.remove("with-detail");
  onCloseHook?.();
}

export function isDetailOpen() {
  return !$("#detail").hidden;
}

function scalarFields(details) {
  const rows = [];
  for (const [key, value] of Object.entries(details || {})) {
    if (value === null || value === undefined || value === "") continue;
    if (typeof value === "object") continue;
    rows.push(h("tr", null, h("td", null, key), h("td", null, String(value))));
  }
  return rows;
}

export function showEvent(e) {
  const ev = e.raw;
  const details = ev.details && typeof ev.details === "object" ? ev.details : {};
  const json = pretty(details);
  const fields = scalarFields(details);
  frame(
    `${e.label} · ${who(e.pid, e.comm)}`,
    h("div.what-big", null, e.target || e.summary || e.label),
    h("div.meta", null,
      kindTag(e.kind, e.label, e.err), " ",
      `${t("detail.time")} ${fmtDateTime(e.ts)}`,
      e.chain ? ` · ${t("detail.chain")} ${e.chain}` : "",
      details.event_id ? ` · ${t("detail.event")} ${details.event_id}` : "",
    ),
    e.summary && e.summary !== e.target ? h("p.note", null, e.summary) : null,
    e.collapsed > 1 ? h("p.note", null, t("detail.collapsed", { n: e.collapsed })) : null,
    fields.length ? h("div.sec", null, t("detail.fields")) : null,
    fields.length ? h("table.fields", null, h("tbody", null, fields)) : null,
    h("details.fold", { open: fields.length < 4 },
      h("summary", null, t("detail.json"), " ",
        h("button.linkish", { onclick: (ev) => { ev.preventDefault(); copyText(json); } }, "copy")),
      h("pre.code", null, json),
    ),
  );
}

export function showNode(node, edges, onPickEdge) {
  frame(
    node.label,
    h("div.what-big", null, node.id),
    h("div.meta", null, `${t("detail.node")} · ${t(`graph.node.${node.kind}`)}`),
    h("div.sec", null, t("detail.edges", { n: edges.length })),
    h("ul.rows", null, edges.slice(0, 300).map((edge) =>
      h("li", null, h("button.row.compact", { onclick: () => onPickEdge?.(edge) },
        h("span.tag.k-other", null, edge.label),
        h("span.what", { title: `${edge.source} → ${edge.target}` },
          `${edge.source === node.id ? "→ " + edge.target : "← " + edge.source}`),
        h("span.n", null, edge.chain_id ? `#${edge.chain_id}` : ""),
      )),
    )),
  );
}
