// Analyst screen. Log text is written by attackers, so everything reaches the page through textContent, never as HTML.
"use strict";
const $ = id => document.getElementById(id);
const store = sessionStorage;
const PATCH = {
  open: ["Needs a patch decision", "warn"], mitigated: ["Patched and proven", "good"], failed: ["Patch failed and was removed", "bad"],
  inconclusive: ["Not proven", "warn"], needs_code_fix: ["Needs a code fix", "bad"],
};
const LABEL = { malicious: ["Malicious", "bad"], uncertain: ["Uncertain", "warn"] };
const STATE = {
  pending_approval: ["Needs a decision", "warn"], contained: ["Contained (simulated)", "good"], rejected: ["Rejected", ""], open: ["Open", "bad"],
  simulated: ["Done (simulated)", "good"], enforced: ["In force on the real machine", "good"], expired: ["Ended", ""], released: ["Released", ""], refused: ["Refused by the safety gate", "bad"],
};
const INTENT = { block_ip: "Block address", disable_user: "Disable account", isolate_host: "Isolate host" };
const UNDO = { block_ip: "Unblock address", disable_user: "Enable account", isolate_host: "Reconnect host" };
const drafts = {};          // reasons being typed, so that a refresh never loses them
const opened = new Set();      // undo sections the analyst opened, kept open across refreshes
const writing = new Set(), aiErrors = {};      // AI summaries in progress, and why the last one failed
let findings = [], incidents = [], selected = location.hash.slice(1), filter = "pending", shown = "", busy = false, session = 0;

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
const badge = ([text, tone]) => h("span", { className: `badge ${tone}` }, text);
const state = s => STATE[s] || [s, ""];
const overall = i => i.residual_status === "open" && i.actions.some(a => a.status === "released") ? ["Released, no longer contained", "warn"] :
  i.residual_status === "contained" && i.actions.some(a => a.status === "enforced") ? [i.actions.some(a => a.status === "simulated") ? "Contained (partly simulated)" : "Contained on the real machine", "good"] : state(i.residual_status);
const label = s => LABEL[s] || [s, ""];
const when = s => s.slice(0, 19).replace("T", " ") + " UTC";
const clock = s => when(new Date(s * 1000).toISOString());
function lasting(s) {
  if (s == null) return "Not measured";
  if (s < 1) return "under 1 s";
  if (s < 120) return `${Math.round(s)} s`;
  return s < 7200 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
}
// With no detected technique the brief holds only the closest text match, which must not look like a finding.
const known = i => i.brief.attack.filter(a => i.mitre_technique_ids.includes(a.id));
const title = i => [...new Set(i.timeline.map(s => s.name).filter(Boolean))].join(", then ") || known(i).map(a => a.name).join(", then ") || "Unclassified activity";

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
  store.clear(); incidents = []; findings = []; shown = "";
  for (const k in drafts) delete drafts[k];
  for (const k in aiErrors) delete aiErrors[k];
  $("detail").replaceChildren(); $("list").replaceChildren();
  $("work").hidden = $("signout").hidden = true; $("signin").hidden = false; $("token").value = $("search").value = "";
  $("token").focus();
}

async function refresh() {
  if (!store.token || busy) return;
  busy = true;
  const mine = session;
  try {
    const got = await Promise.all([call("/api/v1/incidents"), call("/api/v1/findings")]);
    if (mine !== session) return;
    [incidents, findings] = got;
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
  const urgent = i => i.label === "malicious";
  const order = [...incidents].sort((a, b) => pending(b) - pending(a) || urgent(b) - urgent(a) || b.confidence - a.confidence || b.detected_at_utc.localeCompare(a.detected_at_utc));
  const words = $("search").value.toLowerCase().split(/\s+/).filter(Boolean), found = text => words.every(w => text.toLowerCase().includes(w));
  const list = order.filter(i => (filter === "all" || pending(i)) && found([title(i), i.actor, i.target_asset, i.label, i.incident_id, ...i.mitre_technique_ids].join(" ")));
  const reds = findings.filter(({ finding: f }) => found([f.finding_id, f.cwe_id, f.target_asset].join(" ")));
  if (!selected && list.length && filter !== "findings") selected = list[0].incident_id;      // open the most urgent one
  const focus = document.activeElement?.id, at = document.activeElement?.selectionStart;
  $("filters").replaceChildren(...[["pending", "Needs a decision", incidents.filter(pending).length], ["all", "All", incidents.length], ["findings", "Red findings", findings.length]].map(([k, text, n]) =>
    h("button", { type: "button", id: `f-${k}`, "aria-pressed": String(filter === k), onclick: () => { filter = k; draw(); } }, `${text} (${n})`)));
  if (filter === "findings") $("list").replaceChildren(...(reds.length ? reds.map(f => h("li", null,
    h("button", { type: "button", id: `i-${f.finding.finding_id}`, "aria-current": String(f.finding.finding_id === selected), onclick: () => choose(f.finding.finding_id) },
      h("strong", null, `${f.finding.finding_id}: ${f.finding.cwe_id}`), h("span", null, f.finding.target_asset), h("span", null, tag(PATCH[f.status]))))) :
    [h("li", { className: "soft" }, findings.length ? "Nothing matches the search." : "No findings from Red yet.")]));
  else $("list").replaceChildren(...(list.length ? list.map(i => h("li", null,
    h("button", { type: "button", id: `i-${i.incident_id}`, "aria-current": String(i.incident_id === selected), onclick: () => choose(i.incident_id) },
      h("span", { className: "badges" }, badge(label(i.label)), tag(overall(i))), h("strong", null, title(i)),
      h("span", null, `${i.actor} → ${i.target_asset}`), h("span", { className: "soft" }, when(i.detected_at_utc))))) :
    [h("li", { className: "soft" }, words.length && incidents.length ? "Nothing matches the search." : incidents.length ? "Nothing is waiting for a decision." : "No incidents yet. They appear here as logs arrive.")]));
  const i = incidents.find(x => x.incident_id === selected), f = findings.find(x => x.finding.finding_id === selected), now = JSON.stringify([i, f, writing.has(selected), aiErrors[selected]]) + selected;
  if (now !== shown || !$("detail").childElementCount) {
    shown = now;
    $("detail").replaceChildren(...(i ? detail(i) : f ? finding(f) : [h("section", { className: "soft" }, selected ? "This item is not on the server. Its saved state may have been cleared." : "Choose an incident to see why it was raised and what is proposed.")]));
  }
  if (focus && document.activeElement?.id !== focus && $(focus)) {
    $(focus).focus({ preventScroll: true });
    if (at != null) $(focus).setSelectionRange?.(at, at);
  }
}

function choose(id) { selected = id; history.replaceState(null, "", `#${id}`); draw(); }

function detail(i) {
  const facts = { "Source": i.actor, "Target": i.target_asset, "Detected": when(i.detected_at_utc), "Time to detect": lasting(i.mttd_sec),
    "Time to contain": i.mttc_sec == null ? "Not contained" : lasting(i.mttc_sec), "Time to recover": i.mttr_sec == null ? "Not recovered" : lasting(i.mttr_sec) };
  return [
    h("section", { className: "head" }, h("h2", null, title(i)),
      h("p", { className: "badges" }, badge(label(i.label)), badge(overall(i)), i.asset ? badge([`Tier ${i.asset.criticality_tier} target, can be down ${i.asset.mtd_minutes} min`, ""]) : badge(["Target not in the inventory", "warn"])),
      h("dl", null, Object.entries(facts).map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, String(v)))))),
    h("div", { className: "case" },
      h("div", { className: "why" }, story(i), reasons(i)),
      h("aside", { "aria-label": "Decision" }, decisions(i), recovery(i)),
      h("div", { className: "more" }, i.ai_available || i.ai_summary ? h("section", null, h("h3", null, "AI summary"), aiSummary(i)) : null, advice(i))),
  ];
}

const time = s => s.slice(11, 19);
const FOUND = { rule: "Matched a rule", model: "Found by the model", logon: "Not suspicious alone" };
const SOURCE = { suricata: "Suricata", fortigate: "FortiGate", cisco: "Cisco", windows: "Windows", linux: "Linux" };
const lines = list => list.map(e => h("div", null, h("span", { className: "soft" }, `${when(e.timestamp_utc)} · ${SOURCE[e.source] || e.source} · ${e.kind}`), h("pre", null, e.raw_log)));

function story(i) {
  if (!i.timeline.length) return h("section", null, h("h3", null, `Evidence (${i.explanation.evidence.length} of ${i.explanation.evidence_total} log lines)`), lines(i.explanation.evidence));      // saved by an older version
  const days = i.timeline[0].first.slice(0, 10) !== i.timeline.at(-1).last.slice(0, 10), at = s => days ? when(s).slice(0, 19) : time(s);
  const steps = i.timeline.map((s, n) => ({ at: s.first, node: h("li", { className: s.found_by === "logon" ? "plain" : "" },
    h("p", { className: "soft" }, `${at(s.first)}${at(s.last) === at(s.first) ? "" : ` to ${at(s.last)}`} · ${s.sources.map(x => SOURCE[x] || x).join(", ")}`),
    h("p", null, h("strong", null, s.name || (s.found_by === "logon" ? "Logged on" : "Unclassified activity")), s.technique ? [" ", h("span", { className: "code" }, s.technique)] : null),
    h("p", null, `${s.what[0].toUpperCase()}${s.what.slice(1)}.`.replace(/,? 1 time\(s\)/, ", once").replace("time(s)", "times"), " ", h("span", { className: "soft" }, `${FOUND[s.found_by]}.`)),
    fold(`${i.incident_id}-s${n}`, `Show ${s.samples.length < s.count ? `${s.samples.length} of ${s.count} log lines` : s.count === 1 ? "the log line" : `all ${s.count} log lines`}`, lines(s.samples))) }));
  const mark = { at: i.detected_at_utc, node: h("li", { className: "mark" }, h("p", null, h("strong", null, "Blue raised this incident"), " ", h("span", { className: "soft" }, `${at(i.detected_at_utc)}, ${lasting(i.mttd_sec)} after the first sign`))) };
  const later = steps.findIndex(s => Date.parse(s.at) > Date.parse(mark.at));
  steps.splice(later < 0 ? steps.length : later, 0, mark);
  return h("section", null, h("h3", null, "What happened"), h("ol", { className: "timeline" }, steps.map(s => s.node)), h("p", { className: "soft" }, "Times are UTC."));
}

// A section that stays open or closed when the page refreshes.
function fold(key, text, body) {
  return h("details", { open: opened.has(key), ontoggle: e => { opened[e.target.open ? "add" : "delete"](key); } }, h("summary", { id: `d-${key}` }, text), body);
}

function reasons(i) {
  const x = i.explanation, score = x.model_score ?? i.confidence, limits = x.thresholds, most = Math.max(...x.features.map(f => Math.abs(f.shap || 0)), 1e-9);
  const notes = [x.basis === "slow" ? "This was spread over hours. The model looks at five minutes at a time and saw nothing unusual, so a person must decide." : null,
    x.basis === "rule+model" && limits && score < limits.malicious ? "A rule matched, but the model does not agree, so a person must decide." : null,
    x.novel ? "This is unlike anything the model was trained on, so its score is not reliable here." : null].filter(Boolean);
  return h("section", null, h("h3", null, "Why Blue flagged it"), notes.map(n => h("p", { className: "warn" }, n)),
    limits ? meter(score, limits, i.automatic_from) : null,
    x.features.length ? h("div", { className: "scroll" }, h("table", { className: "effects" },
      h("thead", null, h("tr", null, h("th", null, "Measured"), h("th", { className: "n" }, "Value"), h("th", null, "Effect on the score"))),
      h("tbody", null, x.features.map(f => h("tr", null, h("td", null, f.meaning), h("td", { className: "n" }, String(f.value)),
        h("td", null, f.shap == null ? "Not used by the model" : effect(f.shap, most))))))) : null,
    fold(`${i.incident_id}-full`, "Full explanation, as recorded", h("p", null, x.reasoning)));
}

function effect(v, most) {
  const up = v > 0;
  return h("div", { className: `effect ${up ? "up" : "down"}` }, h("span", { className: "track", "aria-hidden": "true" }, h("i", { style: `width:${50 * Math.abs(v) / most}%` })),
    h("span", null, `${up ? "Raised" : "Lowered"} ${Math.abs(v).toFixed(2)}`));
}

function meter(score, limits, automatic) {
  const zones = [["Benign", 0, limits.uncertain], ["Uncertain", limits.uncertain, limits.malicious], ["Malicious", limits.malicious, 1]];
  return h("div", { className: "meter" },
    h("p", null, "Model score ", h("strong", null, score.toFixed(2)), h("span", { className: "soft" }, ` of 1. Malicious starts at ${limits.malicious}. Acting without a person needs ${automatic}.`)),
    h("div", { className: "zones", "aria-hidden": "true" }, zones.map(([name, from, to]) => h("span", { className: name.toLowerCase(), style: `width:${100 * (to - from)}%` }, name)), h("b", { style: `left:${100 * score}%` })));
}

function decisions(i) {
  const waiting = i.actions.filter(a => a.status === "pending_approval").length;
  return h("section", { className: waiting ? "wanted" : "" }, h("h3", null, waiting ? `Your decision (${waiting})` : "Actions"), i.actions.length ? i.actions.map((a, n) => action(i, a, n)) : h("p", null, "None."));
}

function recovery(i) {
  return h("section", null, h("h3", null, "Recovery"),
    i.recovery ? h("p", null, i.recovery.basis === "virtual_patch" ? i.recovery.reason : `Confirmed by ${i.recovery.by}: ${i.recovery.reason}`) :
    i.residual_status === "pending_approval" ? h("p", { className: "soft" }, "Decide on every proposed action first.") :
    [h("p", null, "Confirm only when the affected system is clean and back in service. This stops the time-to-recover clock."),
      form(`${i.incident_id}-recover`, [["Mark as recovered", `/api/v1/incidents/${encodeURIComponent(i.incident_id)}/recover`, {}]])],
    i.finding_ids.length ? h("p", null, "Red findings from the same exercise: ", i.finding_ids.map(id => [h("button", { type: "button", id: `l-${id}`, onclick: () => { filter = "findings"; choose(id); } }, id), " "])) : null);
}

function advice(i) {
  return h("section", null, h("h3", null, "What to do next"),
    i.brief.attack.length && !known(i).length ? h("p", { className: "warn" }, `No technique was identified. This is general advice for the closest match, ${i.brief.attack[0].name}.`) : null,
    i.brief.next_steps.length ? h("ul", null, i.brief.next_steps.map(s => h("li", null, s))) : h("p", null, "No guidance is recorded for this technique."));
}

const VENDOR = { fortigate: "FortiGate", cisco_asa: "Cisco ASA", linux: "Linux machine", windows: "Windows" };
function commands(text, calls) {
  if (!calls.length) return null;
  const groups = new Map();
  for (const c of calls) {
    const at = c.indexOf(": "), who = c.slice(0, at);
    groups.set(who, [...(groups.get(who) || []), c.slice(at + 2)]);
  }
  return [text ? h("p", { className: "soft" }, text) : null, h("dl", { className: "commands" }, [...groups].map(([who, list]) => h("div", null, h("dt", null, VENDOR[who] || who), h("dd", null, h("pre", null, list.join("\n"))))))];
}

function aiSummary(i) {
  const id = i.incident_id, s = i.ai_summary, working = writing.has(id);
  return [
    s ? [h("p", null, s.text), h("p", { className: "soft" }, `Written by ${s.outside ? `an outside AI service (${s.model} at ${s.outside})` : `a local AI model (${s.model})`}. It can be wrong: check it against the evidence below.`)] :
      h("p", { className: "soft" }, i.ai_outside ? `Optional. This sends the facts above to an outside service, ${i.ai_outside}, with addresses and machine names replaced. Use it only for synthetic data.` :
        "Optional. A local AI model rewrites the facts above in plain words. This can take a minute or more, and it changes nothing else."),
    h("button", { type: "button", id: `ai-${id}`, disabled: working, onclick: () => summarise(id) }, working ? "Writing the summary…" : s ? "Write it again" : "Write a summary"),
    h("p", { className: "bad", role: "alert" }, aiErrors[id] || ""),
  ].flat();
}

async function summarise(id) {
  const mine = session;
  writing.add(id); delete aiErrors[id]; draw();
  try {
    const updated = await call(`/api/v1/incidents/${encodeURIComponent(id)}/summary`, { analyst: store.name });
    if (mine === session) incidents = incidents.map(x => x.incident_id === id ? updated : x);
  } catch (e) { if (mine === session) aiErrors[id] = e.message; }
  writing.delete(id);
  if (mine === session) { draw(); checkAudit(); }
}

function finding(f) {
  const x = f.finding, path = `/api/v1/findings/${encodeURIComponent(x.finding_id)}/`, facts = { "Target": x.target_asset, "ATT&CK": x.mitre_technique_id, "STRIDE": x.stride_category, "CVSS": x.cvss_vector };
  const steps = x.chain_steps || [x], tone = t => t.ok === null ? "warn" : t.ok ? "good" : "bad";
  return [
    h("section", null, h("h2", null, `${x.finding_id}: ${x.cwe_id}`), h("p", null, tag(PATCH[f.status])), f.reason ? h("p", null, f.reason) : null,
      h("dl", null, Object.entries(facts).map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, v))))),
    h("section", null, h("h3", null, "Virtual patch"),
      f.rules.map(r => h("p", null, `Block ${r.weakness} patterns on ${r.path} (rule ${r.id})`)), f.skipped.map(s => h("p", { className: "warn" }, s)),
      f.active ? form(x.finding_id, [["Remove patch", `${path}unpatch`, {}]]) :
      f.rules.length ? [h("p", { className: "soft" }, "Approving replays Red's exploit in the lab, deploys the rule, then tests again. A patch that does not work is removed."),
        form(x.finding_id, [["Patch and re-test", `${path}patch`, {}]])] : null),
    f.tests.length ? h("section", null, h("h3", null, "Re-test"), h("div", { className: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, h("th", null, "When"), h("th", null, "Test"), h("th", null, "Result"))),
      h("tbody", null, f.tests.map(t => h("tr", null, h("td", null, { before: "Before patch", after: "After patch" }[t.phase] || "Error"), h("td", null, t.test), h("td", { className: tone(t) }, t.result))))))) : null,
    f.history.length ? h("section", null, h("h3", null, "Decisions"), f.history.map(d => h("p", null, `${when(d.at)}: ${d.by} chose to ${d.what === "patch" ? "patch" : "remove the patch"} (${d.reason}). Result: ${PATCH[d.result][0].toLowerCase()}.`))) : null,
    h("section", null, h("h3", null, `Red's exploit (${steps.length} step${steps.length > 1 ? "s" : ""})`), steps.map((s, n) =>
      h("div", null, h("span", { className: "soft" }, `Step ${n + 1} · ${s.cwe_id}`), h("pre", null, JSON.stringify(s.verified_poc.request, null, 2))))),
  ].filter(Boolean);
}

function action(i, a, n) {
  const key = `${i.incident_id}-${n}`, path = `/api/v1/incidents/${encodeURIComponent(i.incident_id)}/actions/${n}/`;
  const both = a.os || a.intent === "disable_user" || a.device ? "" : " The operating system is unknown, so Linux and Windows are both listed.";
  const minutes = drafts[`${key}-minutes`] || "60";
  return h("div", { className: "action" },
    h("p", null, h("strong", null, `${INTENT[a.intent] || a.intent} ${a.target}${a.address ? ` (${a.address})` : ""}`), " ", badge(state(a.status))), h("p", null, a.gate_reason),
    a.device && a.status === "pending_approval" ? h("p", { className: "warn" }, `Approving this changes a real machine: ${a.device}.`) : null,
    a.status === "enforced" ? h("p", null, `Ends by itself at ${clock(a.expires_at)}. Last confirmed on the machine at ${clock(a.confirmed_at)}. Packets stopped: ${a.packets}.`) : null,
    a.status === "enforced" && a.device_problem ? h("p", { className: "warn" }, `Cannot check it now: ${a.device_problem}.`) : null,
    a.status === "expired" ? h("p", null, `${a.release_reason} Packets stopped: ${a.packets}.`) : null,
    a.approved_by ? h("p", null, `Approved by ${a.approved_by}.`) : null,
    commands(a.device ? "Approving runs this on the real machine:" : `Approving would send this (simulated).${both}`, a.preview.map(c => c.replace("{minutes}", minutes))),
    a.vendor_calls.length ? fold(`${key}-sent`, a.device ? "Command sent" : "Commands it would send", commands(both.trim(), a.vendor_calls)) : null,
    a.released_by ? h("p", null, `Released by ${a.released_by}: ${a.release_reason}`) : null,
    a.release_calls.length ? fold(`${key}-undo`, a.device ? "Undo command sent" : "Commands to undo it", commands("", a.release_calls)) : null,
    a.status === "pending_approval" ? form(key, [["Approve", `${path}decision`, { approve: true }], ["Reject", `${path}decision`, { approve: false }]], a.device) : null,
    ["simulated", "enforced"].includes(a.status) ? h("details", { open: Boolean(drafts[key]) || opened.has(key), ontoggle: e => { opened[e.target.open ? "add" : "delete"](key); } }, h("summary", { id: `u-${key}` }, "Undo this action"),
      h("p", { className: "soft" }, "This lifts it for every incident with the same target. If the attack continues, you will be asked again."),
      form(key, [[UNDO[a.intent] || "Undo", `${path}release`, {}]])) : null);
}

// A reason and one button per choice. Each choice is [text, path, fields to send with the name and reason].
function form(key, choices, timed) {
  const span = `${key}-minutes`;
  const minutes = timed && h("select", { id: `m-${key}`, onchange: e => { drafts[span] = e.target.value; shown = ""; draw(); } }, [[15, "15 minutes"], [60, "1 hour"], [240, "4 hours"], [1440, "24 hours"]].map(([v, t]) =>
    h("option", { value: v, selected: String(v) === (drafts[span] || "60") }, t)));
  const reason = h("textarea", { id: `r-${key}`, rows: 2, maxLength: 1000, value: drafts[key] || "", oninput: e => { drafts[key] = e.target.value; } });
  const error = h("p", { className: "bad", role: "alert" });
  const buttons = choices.map(([text, path, fields], n) =>
    h("button", { type: "button", id: `b${n}-${key}`, className: n ? "" : "primary", onclick: () => send(path, fields) }, text));
  async function send(path, fields) {
    if (reason.value.trim().length < 3) { error.textContent = "Write a reason first (at least 3 characters)."; reason.focus(); return; }
    buttons.forEach(b => { b.disabled = true; }); error.textContent = "";
    try {
      const updated = await call(path, { ...fields, ...(timed && { minutes: Number(minutes.value) }), analyst: store.name, reason: reason.value.trim() });
      delete drafts[key]; delete drafts[span];
      if (updated.finding) findings = findings.map(x => x.finding.finding_id === updated.finding.finding_id ? updated : x);
      else incidents = incidents.map(x => x.incident_id === updated.incident_id ? updated : x);
      draw(); checkAudit(); refresh();
    } catch (e) { error.textContent = e.message; buttons.forEach(b => { b.disabled = false; }); refresh(); }
  }
  return h("div", null, h("label", { htmlFor: reason.id }, `Reason, recorded as ${store.name}`), reason, timed ? [h("label", { htmlFor: minutes.id }, "How long, if approved"), minutes] : null, h("div", { className: "buttons" }, buttons), error);
}

$("signin").onsubmit = e => {
  e.preventDefault();
  if (!$("name").value.trim()) { problem("Enter your name."); return; }
  session++; store.token = $("token").value.trim(); store.name = $("name").value.trim();
  problem(""); refresh();
};
$("search").oninput = draw;
$("signout").onclick = () => { problem(""); signOut(); };
window.onhashchange = () => { selected = location.hash.slice(1); if (!$("work").hidden) draw(); };
setInterval(() => { if (!document.hidden) refresh(); }, 5000);
setInterval(checkAudit, 30000);
checkAudit();
store.token ? refresh() : signOut();
