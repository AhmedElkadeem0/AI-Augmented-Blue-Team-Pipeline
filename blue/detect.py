"""M06: rules for known signatures, ML for behaviour, SHAP for the reasons.

Each decision covers one actor in one five-minute window. Windows overlap. A score between the
two thresholds, or a window unlike the training data, is `uncertain`.
Uncertain results go to a person and can never trigger automatic containment.
"""
import math
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field

import numpy as np
import shap
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from . import timeline
from .normalize import PERSISTENCE, PRIVILEGE, RAN

WINDOW, STEP = 300, 60
# Shells and raw-socket tools rarely open network connections themselves. A reverse shell does exactly that.
SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat", "telnet"}
# Folders any user can write to. Installed software does not start from here.
WRITABLE = re.compile(r"\\users\\public\\|\\windows\\temp\\|\\appdata\\local\\temp\\|\\programdata\\[^\\]+\.(exe|dll|bat|ps1|vbs|js)\b|%(temp|tmp|public)%", re.I)
USUAL_PORTS = {22, 25, 53, 80, 123, 443, 587, 3306, 5432, 6379, 8080, 8443}
FEATURES = {
    "auth_failures": "failed logons",
    "failed_users": "distinct accounts with failed logons",
    "auth_successes": "successful logons",
    "rc4_spns": "distinct service accounts requested with RC4 tickets",
    "dns_queries": "DNS queries",
    "dns_entropy": "mean entropy of the leftmost DNS label (bits/char)",
    "dns_label_len": "mean length of the leftmost DNS label",
    "dns_unique_ratio": "share of DNS names never repeated",
    "arp_invalid": "invalid ARP packets",
    "sudo_commands": "sudo commands",
    "sudo_refused": "refused sudo requests",
    "privilege_changes": "steps that hand out root rights (setuid files, changed sudo rules, sudo commands that open a shell)",
    "persistence_changes": "changes that make code run again later (cron, systemd, Registry, WMI, tasks, services)",
    "suspicious_commands": "Windows command lines and scripts typical of attacks",
    "odd_outbound": "outbound connections by a shell or to an unusual port",
    "hosts_touched": "distinct hosts logged on to",
}


def entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values()) if text else 0.0


def by_shell(e):
    return e.process in SHELLS


def gives_root(e):
    return e.kind in PRIVILEGE or e.kind == "sudo" and bool(e.mitre_hint)


def outbound(events):
    """Connections that left the machine. The address is missing if auditd's second record was lost."""
    return [e for e in events if e.kind == "connect" and e.dst_ip and not e.dst_ip.startswith("127.")]


def extract(events):
    """The only input to the model. Reads named canonical fields, never tags or raw logs."""
    of = lambda kind: [e for e in events if e.kind == kind]
    fails = of("auth_fail")
    by_sensor = defaultdict(list)       # two sensors may report the same query, so use the fuller one
    for e in of("dns_query"):
        by_sensor[e.source].append(e.attrs["qname"])
    names = max(by_sensor.values(), key=len, default=[])
    labels = [n.split(".")[0] for n in names]
    mean = lambda xs: sum(xs) / len(xs) if xs else 0.0
    return dict(zip(FEATURES, map(float, (
        len(fails), len({e.user for e in fails}), len(of("auth_ok")),
        len({e.attrs["spn"] for e in of("kerberos_tgs") if e.attrs["rc4"]}),
        len(names), mean([entropy(x) for x in labels]), mean([len(x) for x in labels]),
        len(set(names)) / len(names) if names else 0.0,
        sum(e.attrs["count"] for e in of("arp_invalid")), len(of("sudo")), len(of("sudo_refused")), sum(map(gives_root, events)),
        sum(e.kind in PERSISTENCE for e in events), sum(e.kind in RAN and bool(e.mitre_hint) for e in events),
        sum(by_shell(e) or e.attrs["port"] not in USUAL_PORTS for e in outbound(events)),
        len({e.host_id for e in of("auth_ok") + fails})))))


def windows_of(events, step=STEP):
    """Split each actor's events into overlapping windows, one starting every `step` seconds, so that an attack is not cut
    in two by the clock: anything up to WINDOW - step seconds long is whole in at least one of them. A window whose
    events all appear in another one is left out. `events` must be in time order."""
    by_actor = defaultdict(list)
    for e in events:
        by_actor[e.actor].append(e)
    out = []
    for mine in by_actor.values():
        times = [e.ts for e in mine]
        starts = {n * step for t in times for n in range(int(t // step) - WINDOW // step + 1, int(t // step) + 1)}
        end = 0
        for start in sorted(starts):
            first, last = bisect_left(times, start), bisect_left(times, start + WINDOW)
            if last > end:      # it holds an event that no earlier window had
                if out and out[-1][0] is mine[first]:
                    out.pop()       # same first event, fewer events
                out.append(mine[first:last])
                end = last
    return out


def rules(events):
    """Return (technique, reason, evidence) for each known signature in one window."""
    hits = []
    fails = [e for e in events if e.kind == "auth_fail"]
    users = {e.user for e in fails}
    if len(users) >= 8 and len(fails) / len(users) <= 3:
        hits.append(("T1110.003", f"{len(users)} accounts failed from one source, at most 3 tries each on average", fails))
    tgs = [e for e in events if e.kind == "kerberos_tgs" and e.attrs["rc4"]]
    spns = {e.attrs["spn"] for e in tgs}
    if len(spns) >= 5:
        hits.append(("T1558.003", f"RC4 tickets requested for {len(spns)} different service accounts", tgs))
    arp = [e for e in events if e.kind == "arp_invalid"]
    if sum(e.attrs["count"] for e in arp) >= 5:
        hits.append(("T1557.002", f"switch rejected {sum(e.attrs['count'] for e in arp)} forged ARP packets", arp))
    remote = [e for e in events if e.kind == "auth_ok" and e.src_ip]
    for kind, (technique, name) in PERSISTENCE.items():
        changes = [e for e in events if e.kind == kind]
        if changes and remote and fails:
            hits.append((technique, f"{name} was modified in a remote session that followed failed logons",
                         fails[-1:] + remote + [e for e in events if e.kind == "sudo"] + changes))
        elif changes and kind == "wmi_persist":
            hits.append((technique, "a WMI event subscription was created, which honest software seldom does", changes))
        elif planted := [e for e in changes if WRITABLE.search(e.attrs.get("value", ""))]:
            hits.append((technique, f"{name} starts a program from a folder that any user can write to", planted))
    tricks = [e for e in events if e.kind == "sudo" and e.mitre_hint == "T1548.003"]
    if tricks:
        hits.append(("T1548.003", f"a command run with sudo can open a root shell or runs a program that any user can replace, {len(tricks)} time(s)", tricks))
    setuid = [e for e in events if e.kind in ("setuid_bit", "setuid_path") or e.kind == "sudo" and e.mitre_hint == "T1548.001"]
    if setuid:
        hits.append(("T1548.001", "a program file was given the setuid bit, so whoever runs it gets the rights of its owner", setuid))
    changed = [e for e in events if e.kind == "sudoers_write"]
    if changed and remote and fails:
        hits.append(("T1548.003", "the sudo rules were changed in a remote session that followed failed logons", fails[-1:] + remote + changed))
    refused = [e for e in events if e.kind == "sudo_refused"]
    if len(refused) >= 3:
        hits.append(("T1548.003", f"sudo refused {len(refused)} requests", refused))
    for technique in dict.fromkeys(e.mitre_hint for e in events if e.kind in RAN and e.mitre_hint):
        same = [e for e in events if e.kind in RAN and e.mitre_hint == technique]
        what = "PowerShell code" if any(e.kind == "script" for e in same) else "a command line"
        hits.append((technique, f"{what} typical of an attack was run {len(same)} time(s)", same))
    shells = [e for e in outbound(events) if by_shell(e)]
    if shells:
        hits.append(("T1059.004", f"{shells[0].process} itself opened a network connection to {shells[0].dst_ip} port {shells[0].attrs['port']}", shells))
    ids = [e for e in events if e.kind == "ids_alert" and e.attrs["severity"] <= 2]
    for name in dict.fromkeys(e.attrs["signature"] for e in ids):
        same = [e for e in ids if e.attrs["signature"] == name]
        hits.append((same[0].mitre_hint, f"Suricata raised '{name}' {len(same)} time(s)", same))
    return hits


# Averages mean nothing to most readers, and a small language model repeats them without explaining them.
PLAIN = {"dns_entropy": "the DNS names looked random", "dns_label_len": "the DNS names were unusually long", "dns_unique_ratio": "few DNS names were repeated"}
# Technique suggested by the feature that contributed most to an ML-only alert.
HINT = {"auth_failures": "T1110.003", "failed_users": "T1110.003", "rc4_spns": "T1558.003", "arp_invalid": "T1557.002",
        "dns_queries": "T1071.004", "dns_entropy": "T1071.004", "dns_label_len": "T1071.004",
        "dns_unique_ratio": "T1071.004", "odd_outbound": "T1059.004", "sudo_commands": "T1548.003", "sudo_refused": "T1548.003"}


def hint(feature, events):
    """Persistence and commands cover several techniques, so the event itself says which one."""
    kinds = {"persistence_changes": PERSISTENCE, "suspicious_commands": RAN, "privilege_changes": {*PRIVILEGE, "sudo"}}.get(feature)
    return next((e.mitre_hint for e in events if e.kind in kinds and e.mitre_hint), None) if kinds else HINT.get(feature)


@dataclass
class Verdict:
    label: str            # malicious | uncertain | benign
    confidence: float     # always the model score, never invented for a rule
    techniques: list
    explanation: dict
    evidence: list
    facts: list = field(default_factory=list)      # plain sentences for the AI summary, free of text an attacker can choose
    stages: list = field(default_factory=list)     # see timeline.py


class Detector:
    def __init__(self, seed=7):
        self.forest = RandomForestClassifier(300, min_samples_leaf=3, random_state=seed, n_jobs=1)
        self.novelty = IsolationForest(n_estimators=200, random_state=seed)
        self.low, self.high = 0.3, 0.7

    def fit(self, X, y):
        X, y = np.asarray(X), np.asarray(y)
        self.forest.fit(X, y)
        self.novelty.fit(X)
        self.novel_below = float(np.quantile(self.novelty.score_samples(X), 0.005))
        self.explainer = shap.TreeExplainer(self.forest)
        return self

    def tune(self, X, y, max_fpr=0.005, max_review=0.05):
        """On validation data only: the lowest thresholds whose false-alarm rates are within budget. `max_fpr` limits
        benign windows called malicious, `max_review` limits benign windows the score alone sends to a person."""
        benign = self.score(X)[np.asarray(y) == 0]
        lowest = lambda budget: next((round(float(t), 2) for t in np.arange(0.05, 1, 0.01) if (benign >= t).mean() <= budget), 0.99)
        self.high = lowest(max_fpr)
        self.low = min(lowest(max_review), self.high)
        return self.high

    def score(self, X):
        return self.forest.predict_proba(np.asarray(X))[:, 1]

    def judge(self, events):
        return self.judge_many([events])[0]

    def judge_many(self, groups):
        """Score all windows in one batch, then explain only those that are not benign."""
        if not groups:
            return []
        X = np.array([list(extract(g).values()) for g in groups])
        scores = self.score(X)
        novel = self.novelty.score_samples(X) < self.novel_below
        hits = [rules(g) for g in groups]
        labels = ["malicious" if s >= self.high and not n
                  else "uncertain" if h or n or s >= self.low else "benign" for s, n, h in zip(scores, novel, hits)]
        flagged = [i for i, label in enumerate(labels) if label != "benign"]
        impacts = dict(zip(flagged, self.explainer.shap_values(X[flagged])[:, :, 1])) if flagged else {}
        return [self.explain(groups[i], X[i], float(scores[i]), bool(novel[i]), hits[i], labels[i], impacts[i])
                if i in impacts else Verdict("benign", float(scores[i]), [], {}, []) for i in range(len(groups))]

    def explain(self, events, x, score, novel, hits, label, impact):
        names = list(FEATURES)
        top = [{"feature": names[i], "meaning": FEATURES[names[i]], "value": round(float(x[i]), 2),
                "shap": round(float(impact[i]), 3)} for i in np.argsort(-np.abs(impact))[:4] if abs(impact[i]) >= 0.005]
        suggested = [h for t in top if t["shap"] >= 0.03 and t["value"] > 0 and (h := hint(t["feature"], events))]
        if x[names.index("failed_users")] < 3:      # few accounts: guessing, not spraying
            suggested = ["T1110.001" if t == "T1110.003" else t for t in suggested]
        techniques = list(dict.fromkeys([h[0] for h in hits if h[0]] + (suggested if hits else suggested[:1])))
        evidence = list({id(e): e for h in hits for e in h[2]}.values()) or events
        stages = timeline.stages(events, hits, techniques)
        reasons = [f"Rule {h[0] or '(no ATT&CK tag)'}: {h[1]}." for h in hits]
        reasons.append("Model: " + "; ".join(
            f"{t['value']:g} {t['meaning']} {'raised' if t['shap'] > 0 else 'lowered'} the score" for t in top) + ".")
        if hits and score < self.high:
            reasons.append(f"The rule matched but the model score is only {score:.2f}, so a person must decide.")
        if novel:
            reasons.append("This window is unlike the training data, so the model score is unreliable.")
        facts = [f"Suricata raised an alert {len(h[2])} time(s)" if h[2][0].kind == "ids_alert" else h[1] for h in hits] or [
            PLAIN.get(t["feature"], f"measured: {t['value']:g} {t['meaning']}") for t in top if t["shap"] > 0 and t["value"]]
        return Verdict(label, score, techniques,
                       {"reasoning": " ".join(reasons), "features": top, "model_score": round(score, 3),
                        "thresholds": {"uncertain": self.low, "malicious": self.high}, "novel": novel,
                        "basis": "rule+model" if hits else "model",
                        "evidence": [timeline.show(e) for e in timeline.spread([s[2] for s in stages])],
                        "evidence_total": len(evidence)}, evidence, facts, stages)
