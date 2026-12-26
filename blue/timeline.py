"""M06-03: the stages of one attack in the order they happened, each with its own log lines, for the analyst screen."""
import re

from .normalize import iso
from .triage import KB

NAMES = {k["id"]: k["name"] for k in KB}
# What the model counted when it, and no rule, suggested a technique.
COUNTED = {"T1110.001": ("auth_fail", "failed logons"), "T1110.003": ("auth_fail", "failed logons"), "T1558.003": ("kerberos_tgs", "service tickets requested"),
           "T1557.002": ("arp_invalid", "reports of forged ARP packets"), "T1071.004": ("dns_query", "DNS queries"), "T1059.004": ("connect", "outbound connections"),
           "T1548.003": ("sudo", "sudo commands")}
SAMPLES = 3


def own(technique, evidence):
    """A rule's evidence includes the logons that make it suspicious. Its stage is only what the technique itself left behind."""
    return ([e for e in evidence if technique and (e.mitre_hint == technique or technique == "T1548.001" and e.kind == "setuid_path")]
            or [e for e in evidence if e.kind not in ("auth_ok", "auth_fail")] or evidence)


def stages(events, hits, techniques):
    """[(technique, what was seen, its events, True if a rule matched)] for one judged window."""
    out = [(t, reason, own(t, evidence), True) for t, reason, evidence in hits]
    for t in techniques:
        if t not in {h[0] for h in hits}:
            kind, noun = COUNTED.get(t, (None, "matching events"))
            mine = [e for e in events if (e.kind == kind if kind else e.mitre_hint == t)] or events
            out.append((t, noun, mine, False))
    return out or [(None, "events that together look unusual", events, False)]


def excerpt(e, size=500):
    """The start of the raw log, or the part with the suspicious code when that lies further on, as it does in a long script."""
    raw = e.raw_log
    at = next((i for word in re.findall(r"[\w.-]{5,}", e.attrs.get("proof", "")) if (i := raw.lower().find(word.lower())) >= 0), 0)
    start = max(0, at - 100) if at > size - 100 else 0
    return raw[start:start + size]


def show(e):
    return {"timestamp_utc": e.timestamp_utc, "source": e.source, "kind": e.kind, "raw_log": excerpt(e)}


def spread(groups, limit=8):
    """Up to `limit` events, taken from every group in turn, so that no stage is left without proof."""
    picked, depth = {}, 0
    while len(picked) < limit and any(depth < len(g) for g in groups):
        for g in groups:
            if depth < len(g) and len(picked) < limit:
                picked[id(g[depth])] = g[depth]
        depth += 1
    return sorted(picked.values(), key=lambda e: e.ts)


def build(chain):
    """Join the stages of overlapping windows: `chain` is [(events, verdict)]."""
    ruled = {t for _, v in chain for t, _, _, rule in v.stages if rule}
    merged = {}
    for _, v in chain:
        for t, what, events, rule in v.stages:
            if t in ruled and not rule:
                continue
            name = events[0].attrs["signature"] if events[0].kind == "ids_alert" else re.sub(r"\d+", "#", what) if rule else ""
            same = next((s for s in merged.values() if t and s["technique"] == t and any(id(e) in s["events"] for e in events)), None)      # the quick and the slow rule can both find it
            s = same or merged.setdefault((t, name), {"technique": t, "what": what, "rule": rule, "most": 0, "events": {}})
            s["events"].update((id(e), e) for e in events)
            if len(events) > s["most"]:      # the window that saw most of it describes it best
                s["what"], s["most"] = what, len(events)
    used = {key for s in merged.values() for key in s["events"]}
    logons = {id(e): e for events, _ in chain for e in events if e.kind == "auth_ok" and e.src_ip and id(e) not in used}
    if logons:
        who, where = {e.user for e in logons.values()}, {e.host_id for e in logons.values()}
        merged["logon"] = {"technique": None, "rule": False, "events": logons, "what": "successful logon" + ("s" if len(logons) > 1 else "")
                           + (f" as {next(iter(who))}" if len(who) == 1 else f" by {len(who)} accounts") + (f" on {next(iter(where))}" if len(where) == 1 else f" on {len(where)} machines")}
    out = []
    for s in merged.values():
        events = sorted(s["events"].values(), key=lambda e: e.ts)
        what = s["what"] if s["rule"] else f"{len(events)} {s['what']}"
        out.append({"technique": s["technique"], "name": NAMES.get(s["technique"]), "what": what, "found_by": "rule" if s["rule"] else "logon" if s["what"].startswith("successful logon") else "model",
                    "first": events[0].timestamp_utc, "last": events[-1].timestamp_utc, "count": len(events), "sources": sorted({e.source for e in events}),
                    "samples": [show(e) for e in spread([events[:SAMPLES - 1] + events[-1:]], SAMPLES)]})
    return sorted(out, key=lambda s: (s["first"], s["last"]))
