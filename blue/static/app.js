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
let findings = [], incidents = [], devices = [], quality = null, me = null, people = true, wanted = 100, asked = 0, page = "overview", selected = "", filter = "pending", shown = "", busy = false, session = 0;

// Show control and direction-changing characters instead of obeying them: they can disguise a log line.
const visible = s => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
  c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) k in el ? el[k] = v : el.setAttribute(k, v);
  el.append(...children.flat(Infinity).filter(c => c != null && c !== "").map(c => c instanceof Node ? c : visible(c)));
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
    throw new Error("You are signed out. Sign in again.");
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof data.detail === "string" ? `The server refused: ${data.detail}.` : `The server returned an error (${r.status}).`);
  return data;
}

// A correct password opens a session. The password itself is not kept.
async function signIn(username, password) {
  let r;
  try { r = await fetch("/api/v1/login", { method: "POST", cache: "no-store", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) }); }
  catch { throw new Error("Can't reach the server. Check that it is running, then try again."); }
  const got = await r.json().catch(() => ({}));
  if (r.status === 429) throw new Error(`Too many wrong tries. Try again in ${r.headers.get("Retry-After") || 60} seconds.`);
  if (r.status === 401 && String(got.detail).startsWith("your")) throw new Error("Your login has expired. Ask whoever runs the platform for a new one.");
  if (!r.ok) throw new Error(r.status === 401 ? "Wrong username or password." : `The server returned an error (${r.status}).`);
  return got.token;
}
const goodbye = token => token && fetch("/api/v1/logout", { method: "POST", headers: { Authorization: `Bearer ${token}` } }).catch(() => {});
const PAGES = ["overview", "quality", "sources", "activity"];
function signOut() {
  known_steps = null; arrived.clear(); Object.keys(counted).forEach(k => delete counted[k]);
  session++;
  store.clear(); me = null; $("me").textContent = ""; incidents = []; findings = []; devices = []; shown = "";
  for (const k in drafts) delete drafts[k];
  for (const k in aiErrors) delete aiErrors[k];
  $("detail").replaceChildren(); $("list").replaceChildren(); $("overview").replaceChildren(); $("quality").replaceChildren(); quality = null;
  $("sources").replaceChildren(); $("entries").replaceChildren(); $("find").value = ""; people = true; wanted = 100; asked++;
  $("who-people").setAttribute("aria-pressed", true); $("who-all").setAttribute("aria-pressed", false);
  for (const id of PAGES) $(id).hidden = true;
  $("work").hidden = $("menu").hidden = $("signout").hidden = true; $("signin").hidden = false; $("password").value = $("search").value = "";
  $($("user").value ? "password" : "user").focus();
}

async function refresh() {
  if (!store.token || busy) return;
  busy = true;
  const mine = session;
  try {
    if (!me) {      // the server says who the token belongs to
      const who = await call("/api/v1/me");
      if (mine !== session) return;
      me = who; $("me").textContent = visible(me.name); $("me").className = me.shared ? "warn" : "";
      $("me").title = me.shared ? "Everyone uses this login, so decisions cannot be traced to a person." : "";
    }
    const got = await Promise.all([call("/api/v1/incidents"), call("/api/v1/findings"), call("/api/v1/syslog")]);
    if (mine !== session) return;
    const first = $("menu").hidden;
    [incidents, findings, { devices }] = got;
    $("signin").hidden = true; $("menu").hidden = $("signout").hidden = false;
    news(); problem(""); first ? go() : draw();
  } catch (e) { problem(e.message); } finally { busy = false; }
}

async function checkAudit() {
  try {
    const ok = (await (await fetch("/health", { cache: "no-store" })).json()).audit_intact;
    $("audit").className = ok ? "good" : "bad";
    $("audit").textContent = ok ? "Audit log intact" : "Audit log has been altered";
  } catch { $("audit").className = "warn"; $("audit").textContent = "Audit log not checked"; }
}

const pending = i => i.residual_status === "pending_approval";
const malicious = i => i.label === "malicious";
const byUrgency = () => [...incidents].sort((a, b) => pending(b) - pending(a) || malicious(b) - malicious(a) || b.confidence - a.confidence || b.detected_at_utc.localeCompare(a.detected_at_utc));

// The address after # is a page, or the incident or finding to open.
function go() {
  const to = location.hash.slice(1);
  page = !to ? "overview" : PAGES.includes(to) ? to : "incidents";
  if (to === "incidents" && filter === "pending" && !incidents.some(pending)) filter = "all";      // an empty list helps nobody
  if (page === "incidents" && to !== "incidents") {
    selected = to;
    const i = incidents.find(x => x.incident_id === to);
    if (findings.some(f => f.finding.finding_id === to)) filter = "findings";
    else if (filter === "findings" || i && !pending(i)) filter = i && pending(i) ? "pending" : "all";      // so that the list shows it too
  }
  draw(); appear(page === "incidents" ? $("detail") : $(page));
}

function draw() {
  for (const id of PAGES) $(id).hidden = page !== id;
  $("work").hidden = page !== "incidents";
  for (const a of $("menu").children) a.hash === `#${page}` ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  if (page === "overview") { overview(); return; }
  if (page === "quality") { showQuality(); return; }
  if (page === "sources" || page === "activity") { load(); return; }
  const order = byUrgency();
  const words = $("search").value.toLowerCase().split(/\s+/).filter(Boolean), found = text => words.every(w => text.toLowerCase().includes(w));
  const list = order.filter(i => (filter === "all" || pending(i)) && found([title(i), i.actor, i.target_asset, i.label, i.incident_id, ...i.mitre_technique_ids].join(" ")));
  const reds = findings.filter(({ finding: f }) => found([f.finding_id, f.cwe_id, f.target_asset].join(" ")));
  if (!selected) selected = (filter === "findings" ? reds[0]?.finding.finding_id : list[0]?.incident_id) || "";      // open the most urgent one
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

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const middle = list => { const s = [...list].sort((a, b) => a - b), m = s.length >> 1; return !s.length ? null : s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };


// Numbers count up when they appear or change. The text that stays is always the exact number.
const counted = {};
function countUp(root) {
  for (const b of root.querySelectorAll("[data-n]")) {
    const n = Number(b.dataset.n), from = counted[b.dataset.k] ?? 0, start = performance.now();
    counted[b.dataset.k] = n;
    if (from === n || matchMedia("(prefers-reduced-motion: reduce)").matches) continue;
    const step = now => { const t = Math.min(1, (now - start) / 900); b.textContent = String(Math.round(from + (n - from) * (1 - (1 - t) ** 3))); if (t < 1 && b.isConnected) requestAnimationFrame(step); else b.textContent = String(n); };
    requestAnimationFrame(step);
  }
}
const appear = el => { el.classList.remove("enter"); void el.offsetWidth; el.classList.add("enter"); setTimeout(() => el.classList.remove("enter"), 1400); };
const icon = name => h("i", { className: `ico i-${name}`, "aria-hidden": "true" });
const figure = (key, v) => h("b", typeof v === "number" ? { "data-n": String(v), "data-k": key } : null, String(v));
// A bar whose parts are as wide as their share. Parts with nothing in them are named but take no room.
const spectrum = (title, parts) => { const all = parts.reduce((n, p) => n + p[1], 0);
  return h("section", { className: "spectrum" }, h("h3", null, title), h("div", { className: "band", "aria-hidden": "true" }, all ? parts.filter(p => p[1]).map(([, n, look]) => h("i", { className: look, style: `flex-grow:${n}` })) : h("i", { className: "empty" })),
    h("ul", null, parts.map(([name, n, look]) => h("li", { className: `${look}${n ? "" : " zero"}` }, h("strong", null, String(n)), h("span", null, name))))); };

// ---- live view: the newest attack as a path, and the alerts as they come in. Something moves only when it is new. ----
let known_steps = null, arrived = new Set();
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const alerts = () => incidents.flatMap(i => i.timeline.map(s => ({ key: `${i.incident_id} ${s.technique} ${s.what}`, at: s.last, i, s }))).sort((a, b) => b.at.localeCompare(a.at));

function news() {
  const now = alerts().map(a => a.key);
  const fresh = known_steps ? now.filter(k => !known_steps.has(k)) : [];
  known_steps = new Set(now);
  if (!fresh.length) return;
  fresh.forEach(k => arrived.add(k));
  setTimeout(() => fresh.forEach(k => arrived.delete(k)), 8000);
  document.body.classList.add("alarmed"); setTimeout(() => document.body.classList.remove("alarmed"), 2400);
}

function attackPath() {
  const i = [...incidents].sort((a, b) => pending(b) - pending(a) || b.detected_at_utc.localeCompare(a.detected_at_utc))[0];
  if (!i) return h("section", { className: "path-box quiet" }, h("h3", null, "Attack path"), h("p", { className: "soft" }, "No attack seen. When Blue raises an incident, its path from the source to the target appears here."));
  const [text, tone] = overall(i), patch = findings.find(f => f.finding.target_asset === i.target_asset && f.active), fresh = alerts().some(a => a.i === i && arrived.has(a.key));
  const stop = (name, value, note, look) => h("li", { className: look }, h("span", { className: "soft" }, name), h("strong", null, value), h("span", { className: "soft" }, note));
  const seen = i.timeline.reduce((n, s) => n + s.count, 0);
  return h("section", { className: `path-box${fresh ? " fresh" : ""}${pending(i) ? " open" : ""}` }, h("div", { className: "path-top" }, h("h3", null, incidents.length > 1 ? "Attack path, most urgent incident" : "Attack path"), h("a", { id: "path-open", href: `#${i.incident_id}` }, "Open incident")),
    h("ol", { className: "route" },
      stop("Source", i.actor, i.timeline[0]?.first ? `First seen ${time(i.timeline[0].first)} UTC` : "", "from"),
      stop("Technique", title(i), `${i.mitre_technique_ids.join(", ")}, ${plural(seen, "event")}`, "how"),
      stop("Target", i.target_asset, i.asset ? `Tier ${i.asset.criticality_tier}, can be down ${i.asset.mtd_minutes} min` : "Not in the inventory", patch ? "to patched" : "to"),
      stop("Blue", text, patch ? "The weakness is patched" : `Detected in ${i.mttd_sec < 1 ? "under 1 s" : lasting(i.mttd_sec)}`, `end ${tone}`)));
}

function hero(waiting) {
  const last = alerts()[0], blips = incidents.slice(0, 6);
  return h("header", { className: "hero" }, h("div", null, h("p", { className: "live" }, "VIGEX is watching"), h("h2", null, waiting.length ? `${plural(waiting.length, "incident")} ${waiting.length === 1 ? "needs" : "need"} your decision` : incidents.length ? "Nothing is waiting for you" : "No incidents yet"),
    h("p", null, last ? `Last alert at ${time(last.at)} UTC, from ${last.i.actor} to ${last.i.target_asset}.` : "Blue reads the logs as they arrive and raises an incident when it sees an attack."),
    waiting.length ? h("a", { id: "hero-go", className: "go", href: `#${waiting[0].incident_id}` }, "Review now", icon("arrow")) : null),
    h("div", { className: "radar", "aria-hidden": "true" }, h("i", { className: "sweep" }), blips.map((i, n) => h("i", { className: `blip b${n}${pending(i) ? " hot" : ""}` }))));
}

function liveTable() {
  const rows = byUrgency().slice(0, 6);
  return h("section", null, h("h3", null, "Live incidents"), rows.length ? h("div", { className: "scroll" }, h("table", { className: "live-table" }, h("thead", null, h("tr", null, ["Detected, UTC", "Attack", "From", "To", "Tier", "Model score", "Verdict", "Status"].map(t => h("th", { scope: "col" }, t)))),
    h("tbody", null, rows.map(i => h("tr", null, h("td", null, time(i.detected_at_utc)), h("td", null, h("a", { id: `l-${i.incident_id}`, href: `#${i.incident_id}` }, title(i))), h("td", null, i.actor), h("td", null, i.target_asset), h("td", null, i.asset ? h("span", { className: `pill t${i.asset.criticality_tier}` }, `Tier ${i.asset.criticality_tier}`) : "–"),
      h("td", null, h("span", { className: "pill score" }, i.confidence.toFixed(2))), h("td", null, badge(label(i.label))), h("td", null, badge(overall(i)))))))) : h("p", { className: "soft" }, "No incidents yet. They appear here as logs arrive."),
    incidents.length > 6 ? h("p", { className: "soft" }, `And ${incidents.length - 6} more under Incidents.`) : null);
}

function stream() {
  const list = alerts().slice(0, 6);
  return h("section", { className: "stream" }, h("h3", null, "Latest alerts, times in UTC"), list.length ? h("ol", null, list.map(a => h("li", { className: `${LABEL[a.i.label]?.[1] || ""}${arrived.has(a.key) ? " fresh" : ""}` },
    h("span", { className: "code" }, time(a.at)), h("a", { id: `s-${a.key.replace(/\W/g, "").slice(0, 90)}`, href: `#${a.i.incident_id}` }, a.s.what), h("span", { className: "soft" }, `${a.i.actor} → ${a.i.target_asset}`)))) : h("p", { className: "soft" }, "None yet. Alerts appear here as logs arrive."));
}

function overview() {
  const waiting = byUrgency().filter(pending), open = incidents.filter(i => i.residual_status === "open"), count = s => incidents.filter(i => i.residual_status === s).length;
  const patches = findings.filter(f => f.status === "open"), oldest = Math.min(...waiting.map(i => Date.parse(i.opened_at_utc)));
  const LOOK = { waiting: "rich g1", open: "rich g2", findings: "rich g3", mttd: "c1", mttc: "c2", mttr: "c3" }, SIGN = { waiting: "alert", open: "eye", findings: "bug", mttd: "clock", mttc: "lock", mttr: "heal" };
  const tile = (id, name, value, note, to) => h(to ? "a" : "div", { id: `t-${id}`, className: `tile ${LOOK[id]}${id === "waiting" && waiting.length ? " wanted" : ""}`, ...(to && { href: "#incidents", onclick: () => { filter = to; selected = ""; } }) },
    icon(SIGN[id]), h("span", null, name), figure(`t-${id}`, value), h("span", { className: "soft" }, note));
  const time = (id, name, key, none, what) => {
    const known = incidents.map(i => i[key]).filter(x => x != null);
    return tile(id, name, known.length ? lasting(middle(known)) : "–", known.length ? `Median of ${plural(known.length, "incident")}, ${what}` : none);
  };
  const names = new Map(incidents.flatMap(i => [...i.brief.attack.map(a => [a.id, a.name]), ...i.timeline.filter(s => s.technique && s.name).map(s => [s.technique, s.name])]));
  const tiers = new Map(incidents.filter(i => i.asset).map(i => [i.target_asset, i.asset.criticality_tier]));
  const body = [
    hero(waiting),
    h("div", { className: "tiles" },
      tile("waiting", "Waiting for a decision", waiting.length, waiting.length ? `${waiting.filter(malicious).length} malicious. Longest wait ${lasting(Math.max(0, (Date.now() - oldest) / 1000))}` : "All decided", "pending"),
      tile("open", "Open, not contained", open.length, `${count("contained")} contained, ${count("rejected")} rejected`, "all"),
      tile("findings", "Red findings to decide", patches.length, findings.length ? `${findings.filter(f => f.status === "mitigated").length} of ${findings.length} patched and proven` : "None received yet", "findings"),
      time("mttd", "Time to detect", "mttd_sec", "No incidents yet", "from the first sign"),
      time("mttc", "Time to contain", "mttc_sec", "Nothing contained yet", "from the alert"),
      time("mttr", "Time to recover", "mttr_sec", "Nothing recovered yet", "from the alert")),
    attackPath(),
    spectrum("Incidents by status", [["Need a decision", waiting.length, "s3"], ["Open, not contained", open.length, "s4"], ["Contained", count("contained"), "s1"], ["Rejected or ended", incidents.length - waiting.length - open.length - count("contained"), "s0"]]),
    liveTable(),
    stream(),
    h("div", { className: "halves" },
      ranked("Techniques seen", "Technique", incidents.flatMap(i => i.mitre_technique_ids), t => [names.get(t) || t, " ", h("span", { className: "code" }, t)]),
      ranked("Machines targeted", "Machine", incidents.map(i => i.target_asset), t => [t === "unknown" ? "Not in the inventory" : t, tiers.has(t) ? h("span", { className: "soft" }, ` Tier ${tiers.get(t)}`) : null])),
    h("section", null, h("h3", null, "Log sources"), h("p", null, tag(feedState()), " ", h("a", { id: "to-sources", href: "#sources" }, "See all sources"))),
  ];
  update($("overview"), body); countUp($("overview"));
}

// Replace only what changed, so that a refresh does not disturb reading or the keyboard.
function update(box, body) {
  const now = box.children;
  if (body.length === now.length && body.every((x, n) => x.isEqualNode(now[n]))) return;
  if (body.length === now.length) { body.forEach((x, n) => { if (!x.isEqualNode(box.children[n]) && !box.children[n].contains(document.activeElement)) box.children[n].replaceWith(x); }); if (body.every((x, n) => x === box.children[n] || x.isEqualNode(box.children[n]))) return; }      // one part at a time, so that a running movement elsewhere goes on
  const focus = document.activeElement?.id;
  box.replaceChildren(...body);
  if (focus && document.activeElement?.id !== focus) $(focus)?.focus({ preventScroll: true });
}

async function load() {
  const mine = ++asked, at = page;
  try {
    const got = await call(at === "sources" ? "/api/v1/sources" : `/api/v1/activity?${new URLSearchParams({ find: $("find").value, people, limit: wanted })}`);
    if (mine !== asked || at !== page) return;      // a newer question was asked meanwhile
    at === "sources" ? update($("sources"), sources(got)) : update($("entries"), activity(got));
  } catch (e) { if (mine === asked) problem(e.message); }
}

const amount = n => n.toLocaleString("en");
function sources(s) {
  const blind = s.machines.filter(m => !m.kept);
  return [
    h("h2", null, "Log sources"),
    h("section", null, h("h3", null, "Machines"), h("p", { className: blind.length ? "warn" : "" }, blind.length ? `${blind.length} of ${s.machines.length} machines in the inventory have sent no logs of their own. Blue can only see them through the network devices.` : "Every machine in the inventory has sent its own logs."),
      h("div", { className: "scroll" }, h("table", null, h("thead", null, h("tr", null, ["Machine", "Tier", "Own logs", "Newest log"].map(x => h("th", null, x)))),
        h("tbody", null, s.machines.map(m => h("tr", null, h("td", null, m.asset_id), h("td", null, String(m.tier)), h("td", null, m.kept ? amount(m.kept) : tag(["None", "warn"])), h("td", null, m.newest ? when(m.newest) : "–"))))))),
    feeds(),
    h("section", null, h("h3", null, "Types of log"), h("div", { className: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, h("th", null, "Type"), ["Kept for analysis", "Used", "Not used"].map(x => h("th", { className: "n" }, x)), h("th", null, "Newest log"))),
      h("tbody", null, s.types.map(t => h("tr", null, h("td", null, SOURCE[t.source] || t.source), [t.kept, t.used, t.not_used].map(n => h("td", { className: "n" }, amount(n))), h("td", null, t.newest ? when(t.newest) : "–")))))),
      h("p", { className: "soft" }, `Used and not used are counted since the service started, ${when(s.started_at_utc)}. The newest ${amount(s.limit)} events are kept. "Not used" lines are a kind Blue does not analyse, or damaged. Newest log is the time written in the log.`),
      s.types.filter(t => t.sample).map(t => fold(`sample-${t.source}`, `Last ${SOURCE[t.source] || t.source} line not used`, h("pre", null, t.sample)))),
  ];
}

const DID = { block_ip: "block address", disable_user: "disable account", isolate_host: "isolate host" };
const UNDID = { block_ip: "unblocked address", disable_user: "enabled account", isolate_host: "reconnected host" };
// [what happened, the reason given]
function story_of(e) {
  const what = `${DID[e.intent] || e.intent} ${e.target}`, who = e.analyst, id = (e.incident_id || "").slice(0, 8);
  switch (e.what) {
    case "human_decision": return [`${who} ${e.approved ? "approved" : "rejected"}: ${what}`, e.reason];
    case "human_release": return [`${who} ${UNDID[e.intent] || `undid ${e.intent} for`} ${e.target}`, e.reason];
    case "device_change": return [`${who} sent a change to the real machine ${e.device}: ${what}, ${e.minutes} minutes`];
    case "device_failed": return [`The change on ${e.device} was not confirmed: ${what}`, e.error];
    case "device_ended": return [`Ended on ${e.device}: ${what}`, e.reason];
    case "device_check_failed": return ["Checking the real machines failed", e.error];
    case "gate": return [e.status === "pending_approval" ? `Blue asked for a decision: ${what}` : e.status === "refused" ? `The safety gate refused: ${what}` : `Blue acted without a person${e.status === "simulated" ? " (simulated)" : ""}: ${what}`, e.reason];
    case "recovered": return [e.basis === "analyst" ? `${who} marked incident ${id} as recovered` : `Incident ${id} recovered, proven by re-test`, e.reason];
    case "reopened": return [`Incident ${id} was opened again`, e.reason];
    case "finding_received": return [`Red sent finding ${e.finding_id} on ${e.target}`];
    case "patch_approved": return [`${who} approved a virtual patch for ${e.finding_id}`, e.reason];
    case "patch_result": return [e.step === "remove" ? `${who || "Someone"} removed the patch for ${e.finding_id}` : `Patch for ${e.finding_id}: ${(PATCH[e.status] || [e.status])[0].toLowerCase()}`, e.step === "remove" ? e.analyst_reason : e.reason];
    case "export_failed": return [`Incident ${id} could not be sent to GRC and was kept locally`, e.error];
    case "ai_summary": return [`${who} asked for an AI summary of incident ${id}`, `Sent to ${e.sent_to || "the local model"}. Result: ${e.result}`];
    case "signed_in": return [`${who} signed in`];
    case "sign_in_blocked": return [`Too many wrong passwords for ${e.name}. That login was blocked for a minute`];
    default: return [e.what];
  }
}

// Decisions name the action, not the incident. Link only when a single incident can be meant.
function incident_of(e) {
  const able = e.finding_id ? findings.filter(f => f.finding.finding_id === e.finding_id).map(f => f.finding.finding_id) :
    incidents.filter(i => e.incident_id ? i.incident_id === e.incident_id : i.actions.some(a => a.intent === e.intent && a.target === e.target)).map(i => i.incident_id);
  return able.length === 1 ? able[0] : null;
}

function activity(a) {
  return [h("section", null,
    h("p", null, tag(a.intact ? ["No entry has been altered.", "good"] : ["The log has been altered. Do not rely on it.", "bad"]), h("span", { className: "soft" }, ` Each entry carries a fingerprint of the one before it. This cannot show that the newest entries were deleted.`)),
    h("p", { className: "soft" }, a.matching ? `Showing ${amount(a.entries.length)} of ${amount(a.matching)}, newest first. ${amount(a.total)} entries in the whole log.` : a.total ? "Nothing matches." : "Nothing has been recorded yet."),
    a.entries.length ? h("ul", { className: "log" }, a.entries.map(e => {
      const [text, reason] = story_of(e), to = incident_of(e), { n, ...record } = e;
      return h("li", null, h("span", { className: "soft" }, when(e.at)), h("div", null, h("p", null, h("strong", null, text)), reason ? h("p", null, reason) : null,
        to ? h("p", null, h("a", { id: `to-${n}`, href: `#${to}` }, e.finding_id ? "Open the finding" : "Open the incident")) : null,
        fold(`entry-${n}`, `Entry ${n}, as recorded`, h("pre", null, JSON.stringify(record, null, 2)))));
    })) : null,
    a.entries.length < a.matching && wanted < 1000 ? h("button", { id: "older", type: "button", onclick: () => { wanted = Math.min(1000, wanted + 100); load(); } }, "Show older") : null)];
}

const silence = d => d.last_seen == null ? null : Math.max(0, Date.now() / 1000 - d.last_seen);
function feedState() {
  if (!devices.length) return ["No device is registered to send logs directly.", ""];
  const quiet = devices.filter(d => silence(d) == null || silence(d) > QUIET).length;
  return quiet ? [`${quiet} of ${plural(devices.length, "device")} not heard in the last 10 minutes.`, "warn"] : [`All ${devices.length} devices were heard in the last 10 minutes.`, "good"];
}

function ranked(heading, column, keys, name) {
  const counts = new Map();
  for (const k of keys) counts.set(k, (counts.get(k) || 0) + 1);
  const rows = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])), top = rows[0]?.[1];
  return h("section", null, h("h3", null, heading), rows.length ? h("table", { className: "bars" },
    h("thead", null, h("tr", null, h("th", null, column), h("th", null, "Incidents, uncertain ones included"))),
    h("tbody", null, rows.slice(0, 8).map(([k, n]) => h("tr", null, h("td", null, name(k)), h("td", null, h("div", { className: "bar" }, h("i", { "aria-hidden": "true", style: `width:${80 * n / top}%` }), String(n))))))) : h("p", null, "None yet."),
    rows.length > 8 ? h("p", { className: "soft" }, `And ${rows.length - 8} more.`) : null);
}

// The figures only change when the service is replaced, so they are asked for once per sign-in.
async function showQuality() {
  if (quality) return;
  const mine = session;
  quality = {};
  $("quality").replaceChildren(h("p", { className: "soft" }, "Loading the measured results."));
  try {
    const got = await call("/api/v1/quality");
    if (mine !== session) return;
    quality = got;
    $("quality").replaceChildren(...measured(got));
  } catch (e) { if (mine === session) { quality = null; $("quality").replaceChildren(h("p", { className: "bad" }, e.message)); } }
}

const percent = (n, of) => `${(100 * n / of).toFixed(1)}%`;
const total = r => r.malicious + r.uncertain + r.benign;

function measured(q) {
  const { attack, normal } = q.matrix, attacks = total(attack), usual = total(normal), seen = attack.malicious + attack.uncertain, alarms = normal.malicious + normal.uncertain;
  const tile = (name, value, note) => h("div", { className: "tile" }, h("span", null, name), h("b", null, value), h("span", { className: "soft" }, note));
  const cell = (n, of, name) => h("td", null, h("b", null, String(n)), h("span", { className: "soft" }, `${percent(n, of)}. ${name}`));
  return [
    h("h2", null, "How well Blue detects attacks"),
    h("section", null, h("p", null, h("strong", null, "These are results on simulated logs, not on your live traffic. "), "We wrote both the attacks and the detector, so expect worse results on real attacks. The attacks Blue misses are listed below."),
      q.current ? null : h("p", { className: "warn" }, "These figures were measured on a different version of the detector than the one running now. Run blue.evaluate and blue.evaluate_slow again.")),
    h("div", { className: "tiles" },
      tile("Attacks noticed (recall)", percent(seen, attacks), `${seen} of ${attacks}, uncertain included`),
      tile("Normal activity flagged", percent(alarms, usual), `${alarms} of ${usual}, uncertain included`),
      tile("Right when it says malicious (precision)", percent(attack.malicious, attack.malicious + normal.malicious), `${attack.malicious} of ${attack.malicious + normal.malicious}`)),
    h("section", null, h("h3", null, "Confusion matrix"), h("div", { className: "scroll" }, h("table", { className: "matrix" },
      h("thead", null, h("tr", null, ["What it really was", "Blue said malicious", "Blue said uncertain", "Blue said nothing"].map(x => h("th", null, x)))),
      h("tbody", null, h("tr", null, h("td", null, `Attack (${attacks})`), cell(attack.malicious, attacks, "True positive"), cell(attack.uncertain, attacks, "A person decides"), cell(attack.benign, attacks, "Missed: false negative")),
        h("tr", null, h("td", null, `Normal activity (${usual})`), cell(normal.malicious, usual, "False positive"), cell(normal.uncertain, usual, "A person decides"), cell(normal.benign, usual, "True negative")))))),
    h("section", null, h("h3", null, "What each part contributes"), h("div", { className: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, h("th", null, "Method"), ["Attacks missed", "False alarms", "Precision", "Recall", "F1"].map(x => h("th", { className: "n" }, x)))),
      h("tbody", null, q.methods.map(m => h("tr", null, h("td", null, m.name), [m.FN, m.FP, m.precision.toFixed(3), m.recall.toFixed(3), m.f1.toFixed(3)].map(x => h("td", { className: "n" }, String(x)))))))),
      h("p", { className: "soft" }, `Each row covers ${attacks} attacks and ${usual} normal cases. The last row lets attacks start at a random moment, as real ones do.`)),
    tradeoff(q, attacks, usual),
    h("section", null, h("h3", null, "Results by type of activity"), h("p", { className: "legend soft" }, [["right", "Right"], ["person", "Sent to a person"], ["wrong", "Wrong"]].map(([c, text]) => h("span", null, h("i", { className: `key ${c}` }), text))),
      results("Attacks like those it was trained on", q.attacks, true), results("New variations it was never trained on, judged five minutes at a time", q.unseen, true),
      results("Attacks spread over hours, with the slow checks", q.slow, true), results("Normal activity", q.normal, false), results("Normal activity over hours or days", q.normal_days, false)),
  ];
}

function results(heading, rows, attack) {
  const wrong = r => attack ? r.benign : r.malicious, right = r => attack ? r.malicious : r.benign, share = (r, n) => `width:${100 * n / total(r)}%`;
  const order = [...rows].sort((a, b) => wrong(b) / total(b) - wrong(a) / total(a) || b.uncertain / total(b) - a.uncertain / total(a) || a.name.localeCompare(b.name));
  return h("div", { className: "scroll" }, h("table", { className: "results" }, h("caption", null, heading),
    h("thead", null, h("tr", null, h("th", null, "Type"), h("th", null, "Share"), (attack ? ["Malicious", "To a person", "Missed"] : ["Ignored", "To a person", "Called malicious"]).map(x => h("th", { className: "n" }, x)))),
    h("tbody", null, order.map(r => h("tr", null, h("td", null, r.name),
      h("td", null, h("div", { className: "split", "aria-hidden": "true" }, [["right", right(r)], ["person", r.uncertain], ["wrong", wrong(r)]].map(([c, n]) => n ? h("i", { className: c, style: share(r, n) }) : null))),
      [right(r), r.uncertain, wrong(r)].map(n => h("td", { className: "n" }, String(n))))))));
}

// Both errors of the model for every possible threshold. The slider reads the values, also with the keyboard.
function tradeoff(q, attacks, usual) {
  const { threshold: at, missed, false_alarms: alarms } = q.sweep, m = missed.map(n => 100 * n / attacks), f = alarms.map(n => 100 * n / usual);
  const low = at[0], high = at.at(-1), top = Math.ceil(Math.max(...m, ...f) / 10) * 10, x = t => 100 * (t - low) / (high - low), y = v => 100 * v / top;
  const line = (values, name) => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
    el.setAttribute("points", values.map((v, n) => `${x(at[n])},${100 - y(v)}`).join(" ")); el.setAttribute("class", name);
    return el;
  };
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 100 100"); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("aria-hidden", "true");
  svg.append(line(f, "false"), line(m, "missed"));
  const now = h("div", { className: "now" }), dots = [h("i", { className: "dot missed" }), h("i", { className: "dot false" })], text = h("p", { role: "status" });
  const slider = h("input", { id: "try", type: "range", min: 0, max: at.length - 1, step: 1, value: at.indexOf(q.thresholds.malicious), oninput: () => show(+slider.value) });
  const show = n => {
    now.style.left = `${x(at[n])}%`;
    [m, f].forEach((v, k) => { dots[k].style.left = `${x(at[n])}%`; dots[k].style.bottom = `${y(v[n])}%`; });
    slider.setAttribute("aria-valuetext", `Threshold ${at[n].toFixed(2)}`);
    text.replaceChildren(h("strong", null, `At ${at[n].toFixed(2)}: `), `${missed[n]} of ${attacks} attacks missed (${percent(missed[n], attacks)}), ${alarms[n]} of ${usual} normal cases flagged (${percent(alarms[n], usual)}).`);
  };
  const plot = h("div", { className: "plot", onpointermove: e => {
    const box = plot.getBoundingClientRect(), n = Math.round((at.length - 1) * (e.clientX - box.left) / box.width);
    slider.value = Math.min(at.length - 1, Math.max(0, n)); show(+slider.value);
  } }, [0, top / 2, top].flatMap(v => [h("hr", { style: `bottom:${y(v)}%` }), h("span", { className: "y", style: `bottom:${y(v)}%` }, `${v}%`)]), [.1, .3, .5, .7, .9].map(t => h("span", { className: "x", style: `left:${x(t)}%` }, String(t))),
    Object.values({ u: ["Uncertain", q.thresholds.uncertain], m: ["Malicious", q.thresholds.malicious], a: ["Acts alone", q.thresholds.automatic] }).map(([name, t], n) => h("div", { className: `limit${t > .7 ? " left" : ""}`, style: `left:${x(t)}%` }, h("span", { style: `top:${n * 16}px` }, `${name} ${t}`))),
    svg, now, dots);
  show(+slider.value);
  return h("section", null, h("h3", null, "The trade-off: missed attacks against false alarms"),
    h("p", null, "A lower threshold catches more attacks but flags more normal activity. This is the model alone; the rules catch some attacks that it misses."),
    h("p", { className: "legend soft" }, h("span", null, h("i", { className: "key wrong" }), "Attacks missed"), h("span", null, h("i", { className: "key right" }), "Normal activity flagged")),
    plot, h("label", { htmlFor: "try" }, "Try a score threshold. This changes nothing in Blue."), slider, text);
}

const QUIET = 600;      // seconds
function feeds() {
  return h("section", null, h("h3", null, "Devices sending logs"), devices.length ? h("div", { className: "scroll" }, h("table", null,
    h("thead", null, h("tr", null, ["Device", "Type", "Last heard"].map(x => h("th", null, x)), ["Lines received", "Lines lost"].map(x => h("th", { className: "n" }, x)))),
    h("tbody", null, devices.map(d => {
      const quiet = silence(d), lost = d.dropped + d.failed + d.too_long;
      return h("tr", null, h("td", null, d.address), h("td", null, SOURCE[d.source] || d.source),
        h("td", null, tag(quiet == null ? ["Never heard", "warn"] : quiet > QUIET ? [`Quiet for ${lasting(quiet)}`, "warn"] : ["In the last 10 minutes", "good"])),
        h("td", { className: "n" }, d.received.toLocaleString("en")), h("td", { className: "n" }, tag([lost.toLocaleString("en"), lost ? "bad" : ""])));
    })))) : h("p", null, "No device is registered to send logs directly. Logs can still arrive through the API."));
}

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
    s ? [h("p", null, s.text), h("p", { className: "soft" }, `Written by ${s.outside ? `an outside AI service (${s.model} at ${s.outside})` : `a local AI model (${s.model})`}. It can be wrong: check it against the evidence above.`)] :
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
    const updated = await call(`/api/v1/incidents/${encodeURIComponent(id)}/summary`, {});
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
      const updated = await call(path, { ...fields, ...(timed && { minutes: Number(minutes.value) }), reason: reason.value.trim() });
      delete drafts[key]; delete drafts[span];
      if (updated.finding) findings = findings.map(x => x.finding.finding_id === updated.finding.finding_id ? updated : x);
      else incidents = incidents.map(x => x.incident_id === updated.incident_id ? updated : x);
      draw(); checkAudit(); refresh();
    } catch (e) { error.textContent = e.message; buttons.forEach(b => { b.disabled = false; }); refresh(); }
  }
  return h("div", null, h("label", { htmlFor: reason.id }, `Reason, recorded as ${me.name}`), reason, timed ? [h("label", { htmlFor: minutes.id }, "How long, if approved"), minutes] : null, h("div", { className: "buttons" }, buttons), error);
}

const reveal = on => { $("password").type = on ? "text" : "password"; $("reveal").textContent = on ? "Hide" : "Show"; $("reveal").setAttribute("aria-pressed", on); };
$("reveal").onclick = () => { reveal($("password").type === "password"); $("password").focus(); };
$("signin").querySelector("form").onsubmit = e => {
  e.preventDefault();
  const button = $("signin").querySelector(".primary"), mine = ++session;
  button.disabled = true; reveal(false); problem(""); me = null;
  signIn($("user").value, $("password").value).then(token => { if (mine !== session) return; store.token = token; $("password").value = ""; refresh(); })
    .catch(e => { problem(e.message); $("password").select(); }).finally(() => { button.disabled = false; });
};
$("search").oninput = draw;
$("find").oninput = () => { wanted = 100; load(); };
for (const who of ["people", "all"]) $(`who-${who}`).onclick = () => {
  people = who === "people"; wanted = 100;
  $("who-people").setAttribute("aria-pressed", people); $("who-all").setAttribute("aria-pressed", !people);
  load();
};
$("signout").onclick = () => { problem(""); goodbye(store.token); $("user").value = ""; signOut(); };
window.onhashchange = () => { if (!$("menu").hidden) go(); };
setInterval(() => { if (!document.hidden) refresh(); }, 2000);
setInterval(checkAudit, 30000);
checkAudit();
store.token ? refresh() : signOut();

// Inside the integrated stack (purple-Ledger) Blue and GRC have these two fixed addresses, and the page links to the other systems.
if (location.hostname === "127.0.0.1" && ["8421", "8429"].includes(location.port)) {
  const to = (port, text, name, role) => h("a", { href: `http://127.0.0.1:${port}/`, className: name, ...(location.port === String(port) && { "aria-current": "true" }) }, text, role && h("small", null, role));
  document.body.prepend(h("nav", { className: "suite", "aria-label": "Systems" }, to(8400, "Command Center", ""), to(8787, "ARTEX", "red", "Red"), to(8421, "VIGEX", "blue", "Blue"), to(8429, "LEDGEX", "grc", "GRC")));
  document.body.classList.add("connected");
}
