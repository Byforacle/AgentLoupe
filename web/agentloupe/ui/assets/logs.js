// Raw log: every event of the capture, filterable by kind, process and text.

import { t } from "./i18n.js";
import { KINDS, fill, eventRow, h, who } from "./lib.js";

const state = { kind: "", pid: "", term: "", limit: 1000 };

function searchable(e) {
  if (!e._text) e._text = `${e.label} ${e.comm} ${e.pid} ${e.chain ?? ""} ${e.summary} ${e.target} ${JSON.stringify(e.raw.details ?? {})}`.toLowerCase();
  return e._text;
}

export function renderLogs(root, ctx) {
  const processes = new Map();
  for (const e of ctx.events) if (e.pid != null && e.label !== "FORK") processes.set(e.pid, e.comm);
  for (const e of ctx.events) if (e.pid != null && !processes.has(e.pid)) processes.set(e.pid, e.comm);
  if (state.pid && !processes.has(Number(state.pid))) state.pid = "";

  const list = h("ul.rows");
  const count = h("span.count");
  const more = h("div");
  const draw = () => {
    const term = state.term.trim().toLowerCase();
    const rows = ctx.events.filter((e) =>
      (!state.kind || e.kind === state.kind)
      && (!state.pid || String(e.pid) === state.pid)
      && (!term || searchable(e).includes(term)));
    count.textContent = `${rows.length} / ${ctx.events.length}`;
    const shown = rows.slice(0, state.limit);
    fill(list, shown.map((e) => h("li", null, eventRow(e, {
      origin: ctx.origin, onOpen: ctx.openEvent, selected: e.id === ctx.selectedId,
      extra: h("span.n", null, e.chain ? `#${e.chain}` : ""),
    }))));
    fill(more, rows.length > shown.length
      ? h("button.more", { onclick: () => { state.limit += 1000; draw(); } },
        t("common.showMore", { n: Math.min(1000, rows.length - shown.length) }))
      : null);
  };

  fill(root,
    h("div.bar", null,
      h("select.btn", { "aria-label": t("logs.kind"), onchange: (ev) => { state.kind = ev.target.value; draw(); } },
        h("option", { value: "" }, `${t("logs.kind")}: ${t("common.all")}`),
        KINDS.filter((k) => ctx.events.some((e) => e.kind === k)).map((k) =>
          h("option", { value: k, selected: k === state.kind }, t(`kind.${k}`)))),
      h("select.btn", { "aria-label": t("logs.process"), onchange: (ev) => { state.pid = ev.target.value; draw(); } },
        h("option", { value: "" }, t("logs.allProcesses")),
        [...processes.entries()].sort((a, b) => a[0] - b[0]).map(([pid, comm]) =>
          h("option", { value: pid, selected: String(pid) === state.pid }, who(pid, comm)))),
      h("input.search", {
        type: "search", placeholder: t("common.search"), value: state.term,
        oninput: (ev) => { state.term = ev.target.value; state.limit = 1000; draw(); },
      }),
      h("label.btn", null,
        h("input", { type: "checkbox", checked: ctx.hideNoise, onchange: (ev) => ctx.setHideNoise(ev.target.checked) }),
        t("common.hideNoise")),
      count,
    ),
    h("div.pad.logs", null, list, more),
  );
  draw();
}
