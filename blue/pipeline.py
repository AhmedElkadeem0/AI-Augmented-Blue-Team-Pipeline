"""Connects the stages: logs -> events -> verdicts -> incidents -> gate -> GRC record."""
import json
import os
import time
import uuid
from dataclasses import asdict
from pathlib import Path

import httpx
from jsonschema import Draft202012Validator, FormatChecker

from . import lateral, narrate, patch, responder, simulate, slow, timeline
from .detect import Detector, by_shell, extract, gives_root, outbound, rules, windows_of
from .normalize import PARSERS, PERSISTENCE, ParseError, attribute_actors, iso, normalize
from .soar import IN_FORCE, MINUTES, SYSTEMS, Action, Audit, Soar
from .store import Store
from .triage import brief
from datetime import datetime, timezone

ROOT = Path(__file__).parents[1]
GAP, MAX_EVENTS = 1800, 100_000     # join activity within 30 min; cap retained events for memory


def validator(name):
    return Draft202012Validator(json.loads((ROOT / "contracts" / name).read_text()), format_checker=FormatChecker())


def load_assets():
    """API-01 from GRC when GRC_URL is set, otherwise the local fixture. Invalid data stops startup."""
    url = os.getenv("GRC_URL")
    rows = httpx.get(f"{url}/api/v1/assets/profile", timeout=5).raise_for_status().json() if url \
        else json.loads((ROOT / "data/assets.json").read_text())
    validator("assets.schema.json").validate(rows)
    if len({r["asset_id"] for r in rows}) != len(rows):
        raise ValueError("duplicate asset_id")
    return rows


def load_trusted(path=ROOT / "data/trusted_domains.json"):
    """Domains a person reviewed. Invalid data stops startup, because a bad entry would hide attacks."""
    rows = json.loads(Path(path).read_text())
    validator("trusted_domains.schema.json").validate(rows)
    for r in rows:
        if slow.public_suffix(r["domain"]):
            raise ValueError(f"{r['domain']} is too broad to trust: anyone can register a name under it")
    return frozenset(r["domain"] for r in rows)


def vectors(seed, n, kinds=None):
    X, y, k, groups = [], [], [], []
    for label, kind, logs in simulate.dataset(seed, n, kinds):
        events = attribute_actors([normalize(*log) for log in logs])
        X.append(list(extract(events).values())); y.append(label); k.append(kind); groups.append(events)
    return X, y, k, groups


def train():
    X, y, *_ = vectors(1, 4800)
    detector = Detector().fit(X, y)
    X, y, *_ = vectors(2, 2400)
    detector.tune(X, y)
    return detector


class Pipeline:
    def __init__(self, detector, assets, out=ROOT / "out", trusted=None, persist=False):
        """`persist` keeps state in out/state.db and continues from it. Leave it off for one-off replays."""
        self.trusted = load_trusted() if trusted is None else frozenset(trusted)
        self.detector, self.out = detector, Path(out)
        self.assets = {a["asset_id"]: a for a in assets}
        self.lookup = {a[key].split(".invalid")[0].lower(): a for a in assets for key in ("asset_id", "hostname")}
        self.by_ip = {a["ip_or_url"]: a for a in assets}
        self.audit = Audit(self.out / "audit.jsonl")
        self.soar = Soar(self.audit, devices=responder.devices())
        self.events, self.incidents, self.batches = [], {}, {}
        self.started, self.intake = time.time(), {}      # source: lines used and not used since the start, and the last one not used
        self.systems = {}      # asset_id: the operating systems whose logs it has sent
        self.contract = validator("incident.schema.json")
        self.findings, self.finding_contract = {}, validator("findings.schema.json")
        self.ai = narrate.configured()
        self.waf, self.waf_rules = patch.targets(), self.out / "waf_rules.json"
        self.store = Store(self.out / "state.db") if persist else None
        if self.store:
            self.events, self.incidents, self.batches, self.findings = self.store.load()
            past = [(a.status, (a.intent, a.target)) for i in self.incidents.values() for a in i["actions"]]
            self.soar.enforced = {what for status, what in past if status in IN_FORCE}
            self.soar.released = {what for status, what in past if status == "released"} - self.soar.enforced

            self.learn_systems(self.events)
        if self.waf:
            self.deploy_patches()       # the saved findings decide what is in force, not whatever file was left behind

    def ingest(self, logs, batch_id=None):
        """A repeated batch_id returns the first result and changes nothing."""
        if batch_id and batch_id in self.batches:
            return self.batches[batch_id]
        new, rejected = [], []
        for i, (source, raw) in enumerate(logs):
            seen = self.intake.setdefault(source, {"used": 0, "not_used": 0, "sample": None})
            try:
                new.append(normalize(source, raw))
                seen["used"] += 1
            except ParseError as error:
                rejected.append({"index": i, "error": str(error)})
                seen["not_used"] += 1
                seen["sample"] = raw[:500]
        self.learn_systems(new)
        self.events = attribute_actors(self.events + new)
        fresh = {id(e) for e in new}
        touched = {e.actor for e in self.events if id(e) in fresh}
        # A new logon may complete a movement that started from another address, so judge that address again too.
        moves = {a: cs for a, cs in lateral.movements(self.events, self.name_of_ip, self.name_of_host).items()
                 if a in touched or any(id(e) in fresh for c in cs for e in c.evidence)}
        touched |= set(moves)
        changed, groups = [], windows_of([e for e in self.events if e.actor in touched])
        judged = list(zip(groups, self.detector.judge_many(groups)))
        campaigns = slow.campaigns(self.events, touched, self.trusted)
        for actor in sorted(touched):
            mine = [(w, v) for w, v in judged if w[0].actor == actor]
            found = [(w, v) for w, v in mine if v.label != "benign"]
            for c in campaigns.get(actor, []) + moves.get(actor, []):
                score = max(v.confidence for w, v in mine if w[-1].ts >= c.evidence[0].ts and w[0].ts <= c.evidence[-1].ts)
                found.append((c.evidence, slow.verdict(c, score)))
            found.sort(key=lambda f: f[0][0].ts)
            changed += self.correlate(actor, found)
        full = len(self.events) > MAX_EVENTS
        if full:        # bound memory without discarding a historical batch mid-analysis
            self.events = self.events[-MAX_EVENTS:]
        result = {"accepted": len(new), "rejected": rejected, "incidents": changed}
        if self.store:
            self.store.save([self.incidents[i] for i in dict.fromkeys(changed)], new, (batch_id, result) if batch_id else None, MAX_EVENTS if full else None)
        if batch_id:
            self.batches[batch_id] = result
        return result

    def sources(self):
        """Which kinds of logs arrive, and which machines of the inventory send none of their own: those are blind spots."""
        kinds, hosts = {}, {}
        for e in self.events:
            for table, key in ((kinds, e.source), (hosts, e.host_id.lower() if e.host_id and e.source in SYSTEMS else None)):
                if key:
                    n, newest = table.get(key, (0, ""))
                    table[key] = n + 1, max(newest, e.timestamp_utc)
        machines = {}
        for host, (n, newest) in hosts.items():
            if asset := self.lookup.get(host):
                before = machines.get(asset["asset_id"], (0, ""))
                machines[asset["asset_id"]] = before[0] + n, max(before[1], newest)
        nothing = {"used": 0, "not_used": 0, "sample": None}
        return {"started_at_utc": iso(datetime.fromtimestamp(self.started, timezone.utc)), "limit": MAX_EVENTS,
                "types": [{"source": k, "kept": kinds.get(k, (0, None))[0], "newest": kinds.get(k, (0, None))[1], **self.intake.get(k, nothing)} for k in PARSERS],
                "machines": [{"asset_id": k, "tier": a["criticality_tier"], "kept": machines.get(k, (0, None))[0], "newest": machines.get(k, (0, None))[1]} for k, a in self.assets.items()]}

    def learn_systems(self, events):
        for source, host in {(e.source, e.host_id) for e in events if e.source in SYSTEMS and e.host_id}:
            if asset := self.lookup.get(host.lower()):
                self.systems.setdefault(asset["asset_id"], set()).add(source)

    def system_of(self, asset):
        """The inventory decides. Without it, the kind of logs the machine itself sends, unless they disagree."""
        seen = self.systems.get(asset["asset_id"], ()) if asset else ()
        return asset and asset.get("os") or (next(iter(seen)) if len(seen) == 1 else None)

    def system_for(self, a, incident):
        return self.system_of(self.assets.get(a.target) if a.intent == "isolate_host" else incident["asset"])

    def correlate(self, actor, found):
        chains, end = [], 0       # a slow campaign can outlast the windows that start after it
        for window, verdict in found:
            if chains and window[0].ts - end <= GAP:
                chains[-1].append((window, verdict))
                end = max(end, window[-1].ts)
            else:
                chains.append([(window, verdict)])
                end = window[-1].ts
        return [self.open(actor, chain) for chain in chains]

    def asset_of(self, events):
        hits = [a for e in events for a in (self.lookup.get(e.host_id), self.by_ip.get(e.dst_ip)) if a]
        return min(hits, key=lambda a: a["criticality_tier"]) if hits else None

    def open(self, actor, chain):
        evidence = [e for _, v in chain for e in v.evidence]
        # Stages found by the model count too, or the time to detect would look shorter than it was.
        first, last = min(e.ts for _, v in chain for e in v.evidence + [e for s in v.stages for e in s[2]]), max(e.ts for e in evidence)
        same = next((i for i in self.incidents.values() if i["actor"] == actor and first <= i["last"] + GAP and last >= i["first"] - GAP), None)
        worst = max((v for _, v in chain), key=lambda v: (v.label == "malicious", v.confidence))
        asset = self.asset_of(evidence)
        techniques = list(dict.fromkeys(t for _, v in chain for t in v.techniques))
        if len(chain) > 1:
            worst.explanation["reasoning"] += f" Several overlapping or linked windows from this source were flagged."
        for _, v in chain:
            if v is not worst and v.explanation["basis"] == "slow":
                worst.explanation["reasoning"] += " " + v.explanation["reasoning"]
        runs = {e.correlation["exercise_run_id"] for e in evidence} - {None}
        incident = same or {"id": str(uuid.uuid4()), "actor": actor, "actions": [], "mttc": None, "opened": time.time(),
                            "detected": min(self.detected_at(*c) for c in chain)}
        incident.update(first=min(first, incident.get("first", first)), last=last, label=worst.label,
                        confidence=round(worst.confidence, 3), techniques=techniques, asset=asset,
                        timeline=timeline.build(chain), facts=list(dict.fromkeys(f for _, v in chain for f in v.facts)),
                        run=runs.pop() if len(runs) == 1 else None, explanation=worst.explanation,
                        brief=brief(techniques, worst.explanation, asset, actor))
        if incident.get("recovery") and last > incident["recovery"]["last_event"]:
            self.audit.write("reopened", incident_id=incident["id"], reason="new evidence after recovery")
            incident["recovery"] = None
        self.incidents[incident["id"]] = incident
        wanted = [("block_ip", actor)] if not actor.startswith("host:") else []
        wanted += [("disable_user", u) for u in sorted({e.user for e in evidence if e.source == "windows" and e.kind == "kerberos_tgs"})]
        # Ask once, but ask again if the attack went on after a person released the action.
        done = {(a.intent, a.target) for a in incident["actions"] if a.status != "released" or last <= a.released_at_event}
        for name, host in self.compromised(actor, evidence):
            if ("isolate_host", name) not in done:
                incident["actions"].append(self.soar.submit(Action("isolate_host", name, address=host and host["ip_or_url"], os=self.system_of(host)), host,
                                                            worst.label, worst.confidence, worst.explanation, self.by_ip))
        for want in wanted:
            if want not in done:
                incident["actions"].append(self.soar.submit(Action(*want, os=self.system_of(asset)), asset, worst.label, worst.confidence, worst.explanation, self.by_ip))
        self.settle(incident)
        self.export(incident)
        return incident["id"]

    def name_of_ip(self, ip):
        return self.by_ip[ip]["asset_id"] if ip in self.by_ip else ip

    def name_of_host(self, host):
        asset = self.lookup.get(host.lower())
        return asset["asset_id"] if asset else host

    def compromised(self, actor, evidence):
        """Machines that may be under an attacker's control, as {name: asset or None}: a company asset that is the
        source or was used to reach the next machine, a host acting without a known remote source, and a host where
        persistence was set up, root rights were handed out, an attack command ran or a shell called out. Not every target."""
        names = {e.host_id for e in evidence if e.kind in PERSISTENCE or gives_root(e) or e.kind == "process_start" and e.mitre_hint}
        names |= {e.host_id for e in outbound(evidence) if by_shell(e)}
        names |= {self.name_of_ip(e.src_ip) for e in evidence if e.kind == "auth_ok" and e.src_ip in self.by_ip}
        if actor.startswith("host:"):
            names.add(actor.removeprefix("host:"))
        found = {a["asset_id"]: a for a in [self.by_ip.get(actor)] if a}
        for name in sorted(names):
            asset = self.lookup.get(name.lower())
            found[asset["asset_id"] if asset else name] = asset
        return found.items()

    @staticmethod
    def detected_at(events, verdict):
        """Rules fire on the first event that completes them. The model scores the whole window."""
        if verdict.explanation["basis"] == "slow":
            return verdict.explanation["completed"]
        if verdict.explanation["basis"] == "rule+model":
            for i in range(1, len(events) + 1):
                if rules(events[:i]):
                    return events[i - 1].ts
        return events[-1].ts

    def decide(self, incident_id, index, approve, analyst, reason, minutes=MINUTES):
        incident = self.incidents[incident_id]
        a = incident["actions"][index]
        a.os = a.os or self.system_for(a, incident)      # may be known by now
        self.soar.decide(a, approve, analyst, reason, minutes)
        self.settle(incident)
        if self.store:
            self.store.save([incident])      # before the export, which can wait on the network
        self.export(incident)

    def release(self, incident_id, index, analyst, reason):
        """Undo an action in every incident that relies on it, so that none claims a block that is gone."""
        chosen = self.incidents[incident_id]["actions"][index]
        held = [(i, a) for i in self.incidents.values() for a in i["actions"]
                if a is chosen or (a.status in IN_FORCE and (a.intent, a.target, a.device) == (chosen.intent, chosen.target, chosen.device))]
        self.soar.release([chosen] + [a for _, a in held if a is not chosen], analyst, reason)
        for i, a in held:
            a.released_at_event = i["last"]
            self.settle(i)
        affected = list({i["id"]: i for i, _ in held}.values())
        if self.store:
            self.store.save(affected)
        for i in affected:
            self.export(i)

    def ask_devices(self):
        """What each real machine enforces now. Slow, so call it without the lock and pass the result to `check_devices`."""
        found, start = {}, time.time()
        for name, device in self.soar.devices.items():
            try:
                found[name] = device.run("status")
            except responder.DeviceError as error:
                found[name] = str(error)
        return start, found

    def check_devices(self, answer):
        """Compare our records with the machines. An action that ended there is no longer called contained, and a person is asked again.
        Only that is saved and sent to GRC: a new packet count is not news."""
        start, found = answer
        changed = {}
        for i in self.incidents.values():
            for a in [a for a in i["actions"] if a.status == "enforced" and a.confirmed_at < start]:      # not one that took effect while we were asking
                now, state = found.get(a.device, "this machine is no longer configured"), None
                over = start >= a.expires_at
                if isinstance(now, str):
                    a.device_problem = now
                    if not over:       # unknown, not gone: the machine keeps the rule without us
                        continue
                elif state := self.soar.devices[a.device].state(a, now):
                    a.confirmed_at, a.expires_at, a.packets, a.device_problem = start, start + state[0], state[1], ""
                    continue
                a.status = "expired"
                a.release_reason = "The approved time is over." if over else "The rule disappeared from the machine before its time, for example after a restart."
                self.soar.enforced.discard((a.intent, a.target))
                self.audit.write("device_ended", incident_id=i["id"], intent=a.intent, target=a.target, device=a.device, reason=a.release_reason, packets=a.packets)
                if not i.get("recovery"):
                    host = self.assets.get(a.target) if a.intent == "isolate_host" else i["asset"]
                    i["actions"].append(self.soar.submit(Action(a.intent, a.target, address=a.address, os=self.system_of(host)), host, i["label"], i["confidence"], i["explanation"], self.by_ip))
                changed[i["id"]] = i
        for i in changed.values():
            self.settle(i)
        if changed:
            self.keep(list(changed.values()))
        return len(changed)

    def recover(self, incident_id, analyst, reason):
        """A person confirms that the affected system is clean and back in service. This stops the MTTR clock."""
        incident = self.incidents[incident_id]
        if incident.get("recovery"):
            raise ValueError("the incident is already marked as recovered")
        if incident["residual"] == "pending_approval":
            raise ValueError("an action still needs a decision")
        if not reason.strip():
            raise ValueError("a reason is required")
        self.set_recovery(incident, "analyst", analyst, reason)
        self.keep([incident])

    def set_recovery(self, incident, basis, by, reason):
        incident["recovery"] = {"basis": basis, "by": by, "reason": reason, "last_event": incident["last"],
                                "mttr": round(max(0.0, time.time() - incident["opened"]), 4)}
        self.audit.write("recovered", incident_id=incident["id"], basis=basis, analyst=by, reason=reason)
        self.settle(incident)

    def keep(self, incidents, findings=()):
        if self.store:
            self.store.save(incidents, findings=findings)
        for i in incidents:
            self.export(i)

    def add_finding(self, finding):
        """Accept a verified finding from Red. Return False if the same one was already here."""
        self.finding_contract.validate(finding)
        key = finding["finding_id"]
        if key in self.findings:
            if self.findings[key]["finding"] != finding:
                raise ValueError(f"{key} was already received with different content")
            return False
        rules, skipped = patch.rules_for(finding)
        f = {"finding": finding, "status": "open" if rules else "needs_code_fix", "rules": rules, "skipped": skipped, "active": False, "reason": "",
             "tests": [], "history": []}
        self.findings[key] = f
        self.audit.write("finding_received", finding_id=key, exercise_run_id=finding["exercise_run_id"], target=finding["target_asset"])
        self.keep(self.review(f), [f])
        return True

    def patch_finding(self, finding_id, analyst, reason):
        """A person approves the virtual patch. It stays only if the re-test proves that it works."""
        f = self.findings[finding_id]
        if not f["rules"] or f["active"]:
            raise ValueError("the patch is already in force" if f["active"] else "this finding cannot be patched by a WAF")
        if not reason.strip():
            raise ValueError("a reason is required")
        url = self.waf.get(f["finding"]["target_asset"])
        if not url:
            raise ValueError(f"no WAF is configured for {f['finding']['target_asset']}")

        def switch(on):
            f["active"] = on
            self.deploy_patches()
        self.audit.write("patch_approved", finding_id=finding_id, analyst=analyst, reason=reason, rules=f["rules"])
        f["status"], f["reason"], f["tests"] = patch.retest(url, f["finding"], f["rules"], lambda: switch(True), lambda: switch(False))
        self.note_patch(f, "patch", analyst, reason)
        self.keep(self.review(f), [f])

    def unpatch_finding(self, finding_id, analyst, reason):
        f = self.findings[finding_id]
        if not f["active"]:
            raise ValueError("no patch is in force")
        if not reason.strip():
            raise ValueError("a reason is required")
        f["active"], f["status"], f["reason"], f["tests"] = False, "open", "The patch was removed, so the weakness is exposed again unless the code was fixed.", []
        self.deploy_patches()
        self.note_patch(f, "remove", analyst, reason)
        self.keep(self.review(f), [f])

    def note_patch(self, f, what, analyst, reason):
        f["history"].append({"at": iso(datetime.now(timezone.utc)), "what": what, "by": analyst, "reason": reason, "result": f["status"]})
        self.audit.write("patch_result", finding_id=f["finding"]["finding_id"], step=what, status=f["status"], reason=f["reason"], tests=f["tests"], analyst=analyst, analyst_reason=reason)

    def deploy_patches(self):
        patch.deploy(self.waf_rules, [r for f in self.findings.values() if f["active"] for r in f["rules"]])

    def linked(self, incident):
        """Findings from the same exercise run on the same asset."""
        asset = incident["asset"] and incident["asset"]["asset_id"]
        return [f for f in self.findings.values() if incident["run"] and f["finding"]["exercise_run_id"].lower() == incident["run"] and f["finding"]["target_asset"] == asset]

    def review(self, f):
        """Update recovery of the incidents a finding belongs to. A host that may be compromised is never declared clean by a patch."""
        changed = []
        for i in self.incidents.values():
            findings = self.linked(i)
            if f not in findings:
                continue
            fixed, recovery = all(x["status"] == "mitigated" for x in findings), i.get("recovery")
            if fixed and not recovery and not any(a.intent == "isolate_host" for a in i["actions"]):
                self.set_recovery(i, "virtual_patch", "re-test", "Every linked finding is patched and the re-test proved it.")
            elif not fixed and recovery and recovery["basis"] == "virtual_patch":
                i["recovery"] = None
                self.audit.write("reopened", incident_id=i["id"], reason="a linked finding is no longer mitigated")
                self.settle(i)
            else:
                continue
            changed.append(i)
        return changed

    def settle(self, incident):
        states = list({(a.intent, a.target): a.status for a in incident["actions"]}.values())      # the latest one counts
        incident["residual"] = ("pending_approval" if "pending_approval" in states else "contained" if incident.get("recovery") or states and set(states) <= IN_FORCE
                                else "rejected" if "rejected" in states and "released" not in states else "open")
        if incident["residual"] == "contained" and incident["mttc"] is None and not incident.get("recovery"):
            incident["mttc"] = round(max(0.0, time.time() - incident["opened"]), 4)

    def record(self, i):
        done = [a for a in i["actions"] if a.status in IN_FORCE | {"released", "expired"}]
        mode = "enforced" if any(a.device for a in done) else "simulated" if done else "none"
        r = {"incident_id": i["id"], "exercise_run_id": i["run"], "target_asset": i["asset"]["asset_id"] if i["asset"] else "unknown",
             "mitre_technique_id": i["techniques"][0] if i["techniques"] else "unknown", "mttd_sec": round(max(0, i["detected"] - i["first"]), 3),
             "mttc_sec": i["mttc"], "mttr_sec": (i.get("recovery") or {}).get("mttr"),
             "containment_action": "; ".join(f"{a.intent}:{a.target}={a.status}" for a in i["actions"]) or "none",
             "residual_status": i["residual"], "mitre_technique_ids": i["techniques"], "detected_at_utc": iso(datetime.fromtimestamp(i["detected"], timezone.utc)),
             "confidence": i["confidence"], "explanation": i["explanation"], "execution_mode": mode}
        self.contract.validate(r)
        return r

    def export(self, incident):
        """Send to GRC. If GRC is unset or down, keep the record in the outbox."""
        record, url = self.record(incident), os.getenv("GRC_URL")
        if url:
            try:
                httpx.post(f"{url}/api/v1/incidents", json=record, timeout=5).raise_for_status()
                return
            except httpx.HTTPError as error:
                self.audit.write("export_failed", incident_id=record["incident_id"], error=type(error).__name__)
        with (self.out / "outbox.jsonl").open("a") as f:
            f.write(json.dumps(record) + "\n")

    def keep_summary(self, incident_id, lines, analyst, text):
        """Save an AI summary, unless the incident changed while the model was writing."""
        incident = self.incidents[incident_id]
        current = narrate.facts(incident) == lines
        self.audit.write("ai_summary", incident_id=incident_id, analyst=analyst, model=self.ai.model, sent_to=self.ai.outside, result="kept" if current else "incident changed", text=text)
        if not current:
            raise ValueError("the incident changed while the summary was being written, so ask again")
        incident["ai"] = {"text": text, "model": self.ai.model, "outside": self.ai.outside, "asked_by": analyst, "facts": narrate.digest(lines)}
        if self.store:
            self.store.save([incident])

    def ai_summary(self, i):
        """A summary of older facts is not shown."""
        ai = i.get("ai")
        return ai if ai and ai["facts"] == narrate.digest(narrate.facts(i)) else None

    def view(self, i):
        return self.record(i) | {"actor": i["actor"], "label": i["label"], "brief": i["brief"], "timeline": i.get("timeline", []),
                                 "asset": i["asset"] and {k: i["asset"][k] for k in ("criticality_tier", "mtd_minutes")}, "automatic_from": self.soar.auto_confidence,
                                 "opened_at_utc": iso(datetime.fromtimestamp(i["opened"], timezone.utc)),      # real time; the other times come from the logs
                                 "actions": [asdict(a) | {"preview": self.soar.preview(a, self.system_for(a, i)) if a.status == "pending_approval" else []} for a in i["actions"]],
                                 "recovery": i.get("recovery"), "ai_available": bool(self.ai), "ai_outside": self.ai and self.ai.outside, "ai_summary": self.ai_summary(i), "finding_ids": [f["finding"]["finding_id"] for f in self.linked(i)]}
