// Plays the Blue (VIGEX) demo in a real browser and screenshots it. Started by demo/run.sh, which seeds a
// throwaway Blue, makes the video, the captions and the report screenshots. No burnt-in narration: the audio is recorded over it.
import { readFileSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
const [,, url, out, shots, user, password] = process.argv, sleep = ms => new Promise(r => setTimeout(r, ms)), FAST = process.env.FAST === "1";
const browser = spawn("chromium", ["--headless=new", "--remote-debugging-port=9379", `--user-data-dir=${out}/profile`, "--no-first-run", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
let page; for (let i = 0; i < 80 && !page; i++) { await sleep(200); try { page = (await (await fetch("http://127.0.0.1:9379/json")).json()).find(t => t.type === "page"); } catch { /* not up yet */ } }
const ws = new WebSocket(page.webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
let n = 0; const wait = new Map(), errors = [], frames = [], lines = [];
const cmd = (method, params = {}) => new Promise(r => { wait.set(++n, r); ws.send(JSON.stringify({ id: n, method, params })); });
ws.onmessage = m => {
  const d = JSON.parse(m.data);
  if (d.id) return wait.get(d.id)(d.result ?? d.error);
  if (d.method === "Page.screencastFrame") { const name = `${String(frames.length).padStart(6, "0")}.jpg`; writeFileSync(`${out}/frames/${name}`, Buffer.from(d.params.data, "base64")); frames.push([name, d.params.metadata.timestamp]); cmd("Page.screencastFrameAck", { sessionId: d.params.sessionId }); }
  if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description);
};
const js = async e => { const r = await cmd("Runtime.evaluate", { expression: e, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(`${r.exceptionDetails.exception?.description}\nin ${e}`); return r.result?.value; };
const until = async (e, seconds = 10) => { for (const end = Date.now() + seconds * 1000; Date.now() < end;) { if (await js(e).catch(() => false) === true) return; await sleep(80); } throw new Error(`never became true: ${e}`); };
const q = JSON.stringify, el = id => `document.getElementById(${q(id)})`;
const set = (id, v) => js(`${el(id)}.value=${q(v)};${el(id)}.dispatchEvent(new Event("input"))`);
const show = async sel => { await js(`document.querySelector(${q(sel)}).scrollIntoView({block:"start",behavior:"smooth"})`); await sleep(FAST ? 50 : 700); };
const signin = async () => { await set("user", user); await set("password", password); await js(`document.querySelector("#signin .primary").click()`); await until(`!${el("menu")}.hidden&&!${el("overview")}.hidden`, 20); };
const go = async (to, ready = "h2,h3,table") => { await js(`location.hash=${q(to)}`); const box = ["overview", "quality", "sources", "activity"].includes(to) ? to : "work"; await until(`!${el(box)}.hidden&&!!document.querySelector(${q(`#${box} ${ready}`)})`, 15); await js("scrollTo(0,0)"); await sleep(FAST ? 40 : 500); };
const shot = async (name, sel, most = 1100) => {      // a picture of one element, for the report
  await cmd("Emulation.setDeviceMetricsOverride", { width: 1000, height: 820, deviceScaleFactor: 2, mobile: false }); await sleep(200);
  const b = await js(`(()=>{const r=document.querySelector(${q(sel)}).getBoundingClientRect();return {x:r.x+scrollX,y:r.y+scrollY,width:r.width,height:r.height}})()`);
  const r = await cmd("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { ...b, height: Math.min(b.height, most), scale: 1 } }); writeFileSync(`${shots}/${name}.png`, Buffer.from(r.data, "base64"));
  await cmd("Emulation.setDeviceMetricsOverride", { width: 1280, height: 720, deviceScaleFactor: 1, mobile: false }); await sleep(120);
};
const say = async text => { const line = [Date.now() / 1000, text]; lines.push(line); console.log("-", text); await sleep(FAST ? 40 : 1700 + text.split(" ").length * 320); line.push(Date.now() / 1000); };
let failed = null;
try {
  for (const d of ["Runtime", "Page", "DOM"]) await cmd(`${d}.enable`);
  await cmd("Emulation.setDeviceMetricsOverride", { width: 1280, height: 720, deviceScaleFactor: 1, mobile: false });
  const { frameTree } = await cmd("Page.getFrameTree"), card = body => cmd("Page.setDocumentContent", { frameId: frameTree.frame.id, html: `<!DOCTYPE html><body style="margin:0;height:720px;display:grid;place-content:center;justify-items:center;text-align:center;background:linear-gradient(135deg,#0b2a4a,#17497f);font:22px Noto Sans,sans-serif;color:#fff">${body}` });
  if (!FAST) await cmd("Page.startScreencast", { format: "jpeg", quality: 88 });

  await card(`<h1 style="font-size:40px;margin:0 0 8px;letter-spacing:.04em">VIGEX</h1><p style="font-size:20px;margin:0 0 22px;opacity:.9">A vendor-agnostic, AI-augmented Blue Team pipeline &middot; CNC 411</p>`);
  await say("VIGEX is our Blue Team pipeline for CNC 411. It reads logs from five kinds of source, detects multi-stage attacks, explains every alert, and contains threats behind a safety gate.");
  await say("Everything here is synthetic lab data, and every action is simulated unless it is marked as a real machine.");

  await cmd("Page.navigate", { url }); await until(`!!${el("signin")}&&!${el("signin")}.hidden`, 20);
  await say("This is the VIGEX sign-in. Every analyst has their own login, so each decision is recorded under a real name.");
  await signin();
  await until(`typeof incidents!=="undefined"&&Array.isArray(incidents)&&incidents.length>0`, 25);
  const id = await js(`(()=>{const m=incidents.find(i=>(i.mitre_technique_ids||[]).includes("T1558.003"))||incidents.find(i=>i.label==="malicious")||incidents[0];return m&&m.incident_id})()`);
  await js(`void summarise(${q(id)})`);      // start the AI summary off-screen now, so it is ready (and the video does not stall) when we reach the incident
  await say("An analyst signs in and lands on the overview: what needs a decision first, and how fast the team is.");
  await show("#overview .hero"); await sleep(FAST ? 50 : 900);
  const ovh = await js(`(()=>{const o=document.getElementById("overview").getBoundingClientRect(),t=document.querySelector("#overview .tiles").getBoundingClientRect();return Math.ceil(t.bottom-o.top+18)})()`);
  await shot("overview", "#overview", ovh);
  await show("#overview .tiles"); await say("Incidents are waiting for a decision, and the tiles show the time to detect, contain and recover, each measured from the logs.");

  await go("sources", "table"); await say("The log sources page proves the aggregation. VIGEX parsed Windows and Active Directory, Linux, Cisco and FortiGate logs, on top of Suricata network traffic — each in its own vendor format.");
  await show("#sources"); await sleep(FAST ? 50 : 1200);

  await go(id, ".head"); await say("Open one incident. On the left, VIGEX tells the story: password spraying, then Kerberoasting, each step with its technique and the exact log lines.");
  await show("#detail .head"); await sleep(FAST ? 50 : 700); await show("#detail .timeline");
  await say("On the right is the decision. This action changes a real machine and the target is important, so the gate holds it for a person — and shows the exact command approval would run.");
  await show('#detail aside[aria-label="Decision"]'); await sleep(FAST ? 50 : 1200);

  await say("An analyst can ask a local AI model to summarise the incident in plain words. It runs on this computer and has no authority over the decision.");
  await until(`!!(incidents.find(x=>x.incident_id===${q(id)})||{}).ai_summary||!!aiErrors[${q(id)}]`, 240);
  if (await js(`!!aiErrors[${q(id)}]`)) throw new Error("AI summary failed: " + await js(`aiErrors[${q(id)}]`));
  await js(`shown="";draw&&draw()`); await until(`!!document.querySelector("#detail .more p")`, 10);
  await show("#detail .more"); await sleep(FAST ? 50 : 1500); await shot("summary", "#detail .more", 1000);
  await say("The summary is marked as AI-written, with next steps that come from our own notes, not from the model.");

  await go("quality", "table"); await say("Detection quality is measured, not claimed: a confusion matrix with precision, recall and F1 on a labelled test set, and the misses are shown too.");
  await show("#quality"); await sleep(FAST ? 50 : 1400);

  await go("activity", "h2"); await say("Every decision is in the activity log, and each entry seals the one before it, so a later change would show.");
  await show("#activity"); await sleep(FAST ? 50 : 1000);
  if (errors.length) throw new Error(`errors on the page: ${errors}`);      // check before the closing card replaces the document

  await card(`<h1 style="font-size:34px;margin:0 0 10px">Aggregate &middot; detect &middot; explain &middot; contain</h1><p style="font-size:19px;opacity:.9">VIGEX &mdash; Blue Team, CNC 411</p>`);
  await say("That is VIGEX: it aggregates many sources, detects the attack, explains it, and contains it with a person in the loop.");
} catch (e) { failed = e; } finally {
  if (!FAST) await cmd("Page.stopScreencast"); const end = Date.now() / 1000; ws.close(); browser.kill();
  if (!failed && !FAST) {
    writeFileSync(`${out}/frames/list.txt`, "ffconcat version 1.0\n" + frames.map(([f, t], i) => `file ${f}\nduration ${Math.max(.001, (frames[i + 1]?.[1] ?? end) - t).toFixed(3)}`).join("\n") + `\nfile ${frames.at(-1)[0]}\n`);
    writeFileSync(`${out}/seconds`, String((end - frames[0][1]).toFixed(1)));
    const start = frames[0][1], time = s => new Date(Math.max(0, s - start) * 1000).toISOString().slice(11, 23).replace(".", ",");
    writeFileSync(`${out}/captions.srt`, lines.map(([t, text, stop], i) => `${i + 1}\n${time(t)} --> ${time(stop ?? end)}\n${text}\n`).join("\n"));
  }
}
if (failed) { console.error("FAILED:", failed.message); process.exit(1); }
console.log(`The demo passed: ${lines.length} scenes.`);
