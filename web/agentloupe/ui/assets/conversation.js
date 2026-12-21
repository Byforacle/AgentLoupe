// Conversation: one card per causal chain. The request (what the agent sent),
// the response (what the model said and which tools it asked for), and the
// system events the kernel attributed to the same chain.

import { t } from "./i18n.js";
import { fill, eventRow, fmtClock, h, pretty, who } from "./lib.js";

const state = { filter: "", limit: 40 };

function textOf(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return content == null ? "" : pretty(content);
  return content.map((block) => {
    if (typeof block === "string") return block;
    if (!block || typeof block !== "object") return "";
    if (block.type === "text") return block.text || "";
    if (block.type === "tool_use") return `[tool_use ${block.name || ""}] ${pretty(block.input ?? {})}`;
    if (block.type === "tool_result") return `[tool_result ${block.tool_use_id || ""}] ${textOf(block.content)}`;
    if (block.type === "image") return "[image]";
    return `[${block.type || "block"}]`;
  }).filter(Boolean).join("\n");
}

function isOutline(message) {
  return message && typeof message === "object" && "chars" in message && !("content" in message);
}

function messageView(message, small = false) {
  const role = message.role || "?";
  if (isOutline(message)) {
    return h("div.msg", null,
      h("div.role", null, role),
      h("div.outline", null,
        t("conv.notStored", { chars: message.chars ?? 0 }),
        message.blocks?.length ? ` · ${message.blocks.join(", ")}` : ""),
    );
  }
  const calls = Array.isArray(message.tool_calls) ? message.tool_calls : [];
  return h("div.msg", null,
    h("div.role", null, message.name ? `${role} · ${message.name}` : role),
    h(`p.said${small ? ".small" : ""}`, null, textOf(message.content)),
    calls.map((call) => h("div.toolcall", null,
      h("span.nm", null, call.name || "?"), h("span.tid", null, call.id || ""),
      call.input !== undefined || call.input_raw
        ? h("pre.code", null, pretty(call.input ?? call.input_raw)) : null)),
  );
}

function promptHalf(prompt, origin) {
  const d = prompt.raw.details || {};
  const req = d.request || {};
  const messages = Array.isArray(req.messages) ? req.messages : [];
  const system = messages.filter((m) => m.role === "system");
  const dialog = messages.filter((m) => m.role !== "system");
  const lastUser = [...dialog].reverse().findIndex((m) => m.role === "user" || m.role === "tool");
  const cut = lastUser >= 0 ? dialog.length - 1 - lastUser : dialog.length - 1;
  const earlier = dialog.slice(0, Math.max(0, cut));
  const latest = dialog.slice(Math.max(0, cut));
  const tools = Array.isArray(req.tools) ? req.tools : [];
  return h("div.half.prompt", null,
    h("div.half-h", null,
      h("span.tag.k-prompt", null, "PROMPT"),
      h("time.muted", null, fmtClock(prompt.ts, origin)),
      d.provider ? h("span.pidchip", null, d.provider) : null,
      d.model ? h("span.pidchip", null, d.model) : null,
      h("span.where", null, `${d.host || ""}${d.path || req.path || ""}`),
      h("span.end", null, t("conv.writes", { n: d.n_write_records ?? 0 })),
    ),
    req.raw ? h("pre.code", null, req.raw) : null,
    system.length ? h("details.fold", null, h("summary", null, t("conv.system")),
      system.map((m) => messageView(m, true))) : null,
    earlier.length ? h("details.fold", null, h("summary", null, t("conv.earlier", { n: earlier.length })),
      earlier.map((m) => messageView(m, true))) : null,
    latest.map((m) => messageView(m)),
    tools.length ? h("details.fold", null, h("summary", null, t("conv.tools", { n: tools.length })),
      h("pre.code", null, tools.map((tool) => `${tool.name}${tool.description ? ` — ${tool.description}` : ""}`).join("\n"))) : null,
    req.body !== undefined ? h("details.fold", null, h("summary", null, t("conv.body")), h("pre.code", null, pretty(req.body))) : null,
    req.headers ? h("details.fold", null, h("summary", null, t("conv.headers")), h("pre.code", null, pretty(req.headers))) : null,
  );
}

function toolCallView(call) {
  const input = call.input !== undefined && call.input !== null && !(typeof call.input === "object" && !Object.keys(call.input).length)
    ? call.input : call.input_partial_json;
  return h("div.toolcall", null,
    h("span.nm", null, call.name || "?"),
    h("span.tid", null, call.id || ""),
    Array.isArray(call.input_keys)
      ? h("div.outline", null, t("conv.keys", { keys: call.input_keys.join(", ") || "—" }))
      : input !== undefined && input !== null && input !== "" ? h("pre.code", null, pretty(input)) : null,
  );
}

function responseHalf(response, origin) {
  if (!response) return h("div.half", null, h("p.note", null, t("conv.noResponse")));
  const d = response.raw.details || {};
  const r = d.response || {};
  const calls = Array.isArray(r.tool_calls) ? r.tool_calls : Array.isArray(d.tool_calls) ? d.tool_calls : [];
  const usage = r.usage || d.usage || {};
  const text = r.display_text ?? r.text;
  const error = r.error && (r.error.type || r.error.message) ? r.error : null;
  return h(`div.half.response${response.err ? ".err" : ""}`, null,
    h("div.half-h", null,
      h(`span.tag.k-response${response.err ? ".err" : ""}`, null, "RESPONSE"),
      h("time.muted", null, fmtClock(response.ts, origin)),
      d.status_code ? h("span.pidchip", null, `HTTP ${d.status_code}`) : null,
      r.stop_reason || d.stop_reason ? h("span.pidchip", null, r.stop_reason || d.stop_reason) : null,
      h("span.end", null, t("conv.reads", { n: d.n_read_records ?? 0 })),
    ),
    error ? h("div.errbox", null, [error.type, error.message].filter(Boolean).join(": ")) : null,
    r.decode_error ? h("div.errbox", null, r.decode_error) : null,
    r.thinking ? h("details.fold", null, h("summary", null, t("conv.thinking", { n: r.thinking.length })),
      h("p.said.small", null, r.thinking)) : null,
    text ? h("p.said", null, text) : null,
    text == null && r.text_chars !== undefined
      ? h("div.outline", null, t("conv.notStored", { chars: r.text_chars })) : null,
    calls.length ? h("div.role", null, t("conv.toolCalls", { n: calls.length })) : null,
    calls.map(toolCallView),
    Object.keys(usage).length ? h("div.usage", null, Object.entries(usage)
      .filter(([, v]) => typeof v === "number")
      .map(([k, v]) => h("span", null, `${k}: `, h("b", null, String(v))))) : null,
    h("details.fold", null, h("summary", null, t("conv.raw")), h("pre.code", null, pretty(r))),
  );
}

function chainCards(events) {
  const chains = new Map();
  for (const e of events) {
    if (!e.chain) continue;
    let chain = chains.get(e.chain);
    if (!chain) {
      chain = { id: e.chain, prompts: [], responses: [], system: [], pids: new Map(), forkNamed: new Set(), first: e.ts };
      chains.set(e.chain, chain);
    }
    chain.first = Math.min(chain.first, e.ts);
    if (e.kind === "prompt") chain.prompts.push(e);
    else if (e.kind === "response") chain.responses.push(e);
    else chain.system.push(e);
    // The first name seen wins (not a worker thread's name later on), except
    // a FORK record's name, which is still the parent's before exec.
    if (e.pid != null && (!chain.pids.has(e.pid) || chain.forkNamed.has(e.pid))) {
      chain.pids.set(e.pid, e.comm);
      if (e.label === "FORK") chain.forkNamed.add(e.pid); else chain.forkNamed.delete(e.pid);
    }
  }
  return [...chains.values()].filter((c) => c.prompts.length || c.responses.length).sort((a, b) => a.first - b.first);
}

function matches(chain, term) {
  if (!term) return true;
  const hay = [...chain.prompts, ...chain.responses]
    .map((e) => JSON.stringify(e.raw.details || {})).join(" ").toLowerCase();
  return hay.includes(term) || [...chain.pids.values()].some((c) => (c || "").toLowerCase().includes(term));
}

export function renderConversation(root, ctx) {
  const all = chainCards(ctx.events);
  const list = h("div");
  const count = h("span.count");
  const draw = () => {
    const term = state.filter.trim().toLowerCase();
    const chains = all.filter((c) => matches(c, term));
    count.textContent = `${chains.length} / ${all.length}`;
    const shown = chains.slice(0, state.limit);
    fill(list,
      all.length ? null : h("p.empty", null, t("conv.none")),
      shown.map((chain) => h("section.chain", null,
        h("div.chain-h", null,
          h("span.id", null, t("conv.chain", { id: chain.id })),
          h("time", null, fmtClock(chain.first, ctx.origin)),
          [...chain.pids.entries()].map(([pid, comm]) => h("span.pidchip", null, who(pid, comm))),
          h("span.end", null, t("conv.counts", { p: chain.prompts.length, r: chain.responses.length, s: chain.system.length })),
        ),
        chain.prompts.map((p) => promptHalf(p, ctx.origin)),
        responseHalf(chain.responses[chain.responses.length - 1], ctx.origin),
        chain.system.length ? h("details.fold.chain-sys", { open: chain.system.length <= 12 },
          h("summary", null, t("conv.syscalls", { n: chain.system.length })),
          h("ul.rows", null, chain.system.slice(0, 400).map((e) => h("li", null,
            eventRow(e, { origin: ctx.origin, onOpen: ctx.openEvent, selected: e.id === ctx.selectedId }))))) : null,
      )),
      chains.length > shown.length
        ? h("button.more", { onclick: () => { state.limit += 40; draw(); } },
          t("common.showMore", { n: Math.min(40, chains.length - shown.length) })) : null,
    );
  };
  fill(root,
    h("div.bar", null,
      h("input.search", {
        type: "search", placeholder: t("conv.filter"), value: state.filter,
        oninput: (ev) => { state.filter = ev.target.value; state.limit = 40; draw(); },
      }),
      count,
    ),
    h("div.pad", null, ctx.payloadNote, list),
  );
  draw();
}
