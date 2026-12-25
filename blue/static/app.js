// Analyst screen. Log text is written by attackers, so everything reaches the page through textContent, never as HTML.
"use strict";
const $ = id => document.getElementById(id);
const store = sessionStorage;
const LABEL = { malicious: ["Malicious", "bad"], uncertain: ["Uncertain", "warn"] };
const STATE = {
  pending_approval: ["Needs a decision", "warn"], contained: ["Contained (simulated)", "good"], rejected: ["Rejected", ""], open: ["Open", "bad"],
  simulated: ["Done (simulated)", "good"], released: ["Released", ""], refused: ["Refused by the safety gate", "bad"],
};
const INTENT = { block_ip: "Block address", disable_user: "Disable account", isolate_host: "Isolate host" };
const UNDO = { block_ip: "Unblock address", disable_user: "Enable account", isolate_host: "Reconnect host" };
const drafts = {};          // reasons being typed, so that a refresh never loses them
let incidents = [], selected = location.hash.slice(1), filter = "pending", shown = "", busy = false, session = 0;

// Show control and direction-changing characters instead of obeying them: they can disguise a log line.
const visible = s => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
  c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) k in el ? el[k] = v : el.setAttribute(k, v);
  el.append(...children.flat().filter(c => c != null && c !== "").map(c => c instanceof Node ? c : visible(c)));
  return el;
}
const tag = ([text, tone]) => h("span", { className: tone }, text);
const state = s => STATE[s] || [s, ""];
const overall = i => i.residual_status === "open" && i.actions.some(a => a.status === "released") ? ["Released, no longer contained", "warn"] : state(i.residual_status);
const label = s => LABEL[s] || [s, ""];
const when = s => s.slice(0, 19).replace("T", " ") + " UTC";
function lasting(s) {
  if (s == null) return "Not measured";
  if (s < 1) return "under 1 s";
  if (s < 120) return `${Math.round(s)} s`;
  return s < 7200 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
}
// With no detected technique the brief holds only the closest text match, which must not look like a finding.
const known = i => i.brief.attack.filter(a => i.mitre_technique_ids.includes(a.id));
const title = i => known(i).map(a => a.name).join(", then ") || "Unclassified activity";

function problem(text) { $("problem").textContent = text; $("problem").hidden = !text; }

async function call(path, body) {
  const mine = session;
  let r;
  try {
    r = await fetch(path, { method: body ? "POST" : "GET", cache: "no-store", body: body && JSON.stringify(body),
      headers: { Authorization: `Bearer ${store.token}`, ...(body && { "Content-Type": "application/json" }) } });
  } catch { throw new Error("Can't reach the server. What you see may be out of date."); }
  if (r.status === 401) {
    if (mine === session) signOut();
    throw new Error("That analyst token was not accepted. Sign in again.");
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof data.detail === "string" ? `The server refused: ${data.detail}.` : `The server returned an error (${r.status}).`);
  return data;
}

function signOut() {
  session++;
  store.clear(); incidents = []; shown = "";
  for (const k in drafts) delete drafts[k];
  $("detail").replaceChildren(); $("list").replaceChildren();
  $("work").hidden = $("signout").hidden = true; $("signin").hidden = false; $("token").value = "";
  $("token").focus();
}

async function refresh() {
  if (!store.token || busy) return;
  busy = true;
  const mine = session;
  try {
    const got = await call("/api/v1/incidents");
    if (mine !== session) return;
    incidents = got;
    $("signin").hidden = true; $("work").hidden = $("signout").hidden = false;
    problem(""); draw();
  } catch (e) { problem(e.message); } finally { busy = false; }
}

async function checkAudit() {
  try {
    const ok = (await (await fetch("/health", { cache: "no-store" })).json()).audit_intact;
    $("audit").className = ok ? "good" : "bad";
    $("audit").textContent = ok ? "Audit log intact" : "Audit log has been altered";
  } catch { $("audit").className = "warn"; $("audit").textContent = "Audit log not checked"; }
}

function draw() {
  const pending = i => i.residual_status === "pending_approval";
  const order = [...incidents].sort((a, b) => pending(b) - pending(a) || b.detected_at_utc.localeCompare(a.detected_at_utc));
  const list = order.filter(i => filter === "all" || pending(i));
  const focus = document.activeElement?.id, at = document.activeElement?.selectionStart;
  $("filters").replaceChildren(...[["pending", "Needs a decision", incidents.filter(pending).length], ["all", "All", incidents.length]].map(([k, text, n]) =>
    h("button", { type: "button", id: `f-${k}`, "aria-pressed": String(filter === k), onclick: () => { filter = k; draw(); } }, `${text} (${n})`)));
  $("list").replaceChildren(...(list.length ? list.map(i => h("li", null,
    h("button", { type: "button", id: `i-${i.incident_id}`, "aria-current": String(i.incident_id === selected), onclick: () => choose(i.incident_id) },
      h("strong", null, title(i)), h("span", null, `${i.actor} to ${i.target_asset}`),
      h("span", null, tag(label(i.label)), " · ", tag(overall(i))), h("span", { className: "soft" }, when(i.detected_at_utc))))) :
    [h("li", { className: "soft" }, incidents.length ? "Nothing is waiting for a decision." : "No incidents yet. They appear here as logs arrive.")]));
  const i = incidents.find(x => x.incident_id === selected), now = JSON.stringify(i || null) + selected;
  if (now !== shown || !$("detail").childElementCount) {
    shown = now;
    $("detail").replaceChildren(...(i ? detail(i) : [h("section", { className: "soft" }, selected ? "This incident is not on the server. Its saved state may have been cleared." : "Choose an incident to see why it was raised and what is proposed.")]));
  }
  if (focus && document.activeElement?.id !== focus && $(focus)) {
    $(focus).focus({ preventScroll: true });
    if (at != null) $(focus).setSelectionRange?.(at, at);
  }
}

function choose(id) { selected = id; history.replaceState(null, "", `#${id}`); draw(); }

function detail(i) {
  const x = i.explanation, facts = { "Target": i.target_asset, "Source": i.actor, "Model score": x.model_score ?? i.confidence,
    "Detected": when(i.detected_at_utc), "Time to detect": lasting(i.mttd_sec), "Time to contain": i.mttc_sec == null ? "Not contained" : lasting(i.mttc_sec) };
  return [
    h("section", null, h("h2", null, title(i)), h("p", null, tag(label(i.label)), " · ", tag(overall(i))),
      h("dl", null, Object.entries(facts).map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, String(v)))))),
    h("section", null, h("h3", null, "Proposed actions"), i.actions.length ? i.actions.map((a, n) => action(i, a, n)) : h("p", null, "None.")),
    h("section", null, h("h3", null, "Why it was raised"), h("p", null, x.reasoning),
      x.features.length ? h("div", { className: "scroll" }, h("table", null,
        h("thead", null, h("tr", null, h("th", null, "Measured"), h("th", null, "Value"), h("th", null, "Effect on the model score"))),
        h("tbody", null, x.features.map(f => h("tr", null, h("td", null, f.meaning), h("td", null, String(f.value)),
          h("td", null, f.shap == null ? "Not used by the model" : `${f.shap > 0 ? "Raised" : "Lowered"} by ${Math.abs(f.shap).toFixed(3)}`)))))) : null),
    h("section", null, h("h3", null, "What to do next"),
      i.brief.attack.length && !known(i).length ? h("p", { className: "warn" }, `No technique was identified. This is general advice for the closest match, ${i.brief.attack[0].name}.`) : null,
      i.brief.next_steps.length ? h("ul", null, i.brief.next_steps.map(s => h("li", null, s))) : h("p", null, "No guidance is recorded for this technique."),
      i.brief.ai_narrative ? h("p", { className: "soft" }, `${i.brief.ai_narrative.label}: ${i.brief.ai_narrative.text}`) : null,
      h("p", { className: "soft" }, `ATT&CK: ${i.mitre_technique_ids.join(", ") || "not identified"}`)),
    h("section", null, h("h3", null, `Evidence (${x.evidence.length} of ${x.evidence_total} log lines)`),
      x.evidence.map(e => h("div", null, h("span", { className: "soft" }, `${when(e.timestamp_utc)} · ${e.source} · ${e.kind}`), h("pre", null, e.raw_log)))),
  ];
}

function action(i, a, n) {
  const key = `${i.incident_id}-${n}`, path = `/api/v1/incidents/${encodeURIComponent(i.incident_id)}/actions/${n}/`;
  const commands = (text, calls) => calls.length ? [h("p", { className: "soft" }, text), h("pre", null, calls.join("\n"))] : null;
  return h("div", { className: "action" },
    h("p", null, h("strong", null, `${INTENT[a.intent] || a.intent} ${a.target}${a.address ? ` (${a.address})` : ""}`), " · ", tag(state(a.status))), h("p", null, a.gate_reason),
    a.approved_by ? h("p", null, `Approved by ${a.approved_by}.`) : null,
    commands("Commands it would send:", a.vendor_calls),
    a.released_by ? h("p", null, `Released by ${a.released_by}: ${a.release_reason}`) : null,
    commands("Commands to undo it:", a.release_calls),
    a.status === "pending_approval" ? form(key, [["Approve", `${path}decision`, { approve: true }], ["Reject", `${path}decision`, { approve: false }]]) : null,
    a.status === "simulated" ? h("details", { open: Boolean(drafts[key]) }, h("summary", { id: `u-${key}` }, "Undo this action"),
      h("p", { className: "soft" }, "This lifts it for every incident with the same target. If the attack continues, you will be asked again."),
      form(key, [[UNDO[a.intent] || "Undo", `${path}release`, {}]])) : null);
}

// A reason and one button per choice. Each choice is [text, path, fields to send with the name and reason].
function form(key, choices) {
  const reason = h("textarea", { id: `r-${key}`, rows: 2, maxLength: 1000, value: drafts[key] || "", oninput: e => { drafts[key] = e.target.value; } });
  const error = h("p", { className: "bad", role: "alert" });
  const buttons = choices.map(([text, path, fields], n) =>
    h("button", { type: "button", id: `b${n}-${key}`, className: n ? "" : "primary", onclick: () => send(path, fields) }, text));
  async function send(path, fields) {
    if (reason.value.trim().length < 3) { error.textContent = "Write a reason first (at least 3 characters)."; reason.focus(); return; }
    buttons.forEach(b => { b.disabled = true; }); error.textContent = "";
    try {
      const updated = await call(path, { ...fields, analyst: store.name, reason: reason.value.trim() });
      delete drafts[key];
      incidents = incidents.map(x => x.incident_id === updated.incident_id ? updated : x);
      draw(); checkAudit(); refresh();
    } catch (e) { error.textContent = e.message; buttons.forEach(b => { b.disabled = false; }); refresh(); }
  }
  return h("div", null, h("label", { htmlFor: reason.id }, `Reason, recorded as ${store.name}`), reason, h("div", { className: "buttons" }, buttons), error);
}

$("signin").onsubmit = e => {
  e.preventDefault();
  if (!$("name").value.trim()) { problem("Enter your name."); return; }
  session++; store.token = $("token").value.trim(); store.name = $("name").value.trim();
  problem(""); refresh();
};
$("signout").onclick = () => { problem(""); signOut(); };
window.onhashchange = () => { selected = location.hash.slice(1); if (!$("work").hidden) draw(); };
setInterval(() => { if (!document.hidden) refresh(); }, 5000);
setInterval(checkAudit, 30000);
checkAudit();
store.token ? refresh() : signOut();
