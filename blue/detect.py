"""M06: rules for known signatures, ML for behaviour, SHAP for the reasons.

Each decision covers one actor in one five-minute window. A score between the
two thresholds, or a window unlike the training data, is `uncertain`.
Uncertain results go to a person and can never trigger automatic containment.
"""
import math
from collections import Counter, defaultdict
from dataclasses import dataclass

import numpy as np
import shap
from sklearn.ensemble import IsolationForest, RandomForestClassifier

WINDOW = 300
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
    "cron_writes": "writes to cron directories",
    "hosts_touched": "distinct hosts logged on to",
}


def entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values()) if text else 0.0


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
        sum(e.attrs["count"] for e in of("arp_invalid")), len(of("sudo")), len(of("cron_write")),
        len({e.host_id for e in of("auth_ok") + fails})))))


def windows_of(events):
    groups = defaultdict(list)
    for e in events:
        groups[e.actor, int(e.ts // WINDOW)].append(e)
    return groups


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
    cron = [e for e in events if e.kind == "cron_write"]
    remote = [e for e in events if e.kind == "auth_ok" and e.src_ip]
    if cron and remote and fails:
        hits.append(("T1053.003", "cron was modified in a remote session that followed failed logons",
                     fails[-1:] + remote + [e for e in events if e.kind == "sudo"] + cron))
    ids = [e for e in events if e.kind == "ids_alert" and e.attrs["severity"] <= 2]
    for name in dict.fromkeys(e.attrs["signature"] for e in ids):
        same = [e for e in ids if e.attrs["signature"] == name]
        hits.append((same[0].mitre_hint, f"Suricata raised '{name}' {len(same)} time(s)", same))
    return hits


# Technique suggested by the feature that contributed most to an ML-only alert.
HINT = {"auth_failures": "T1110.003", "failed_users": "T1110.003", "rc4_spns": "T1558.003", "arp_invalid": "T1557.002",
        "dns_queries": "T1071.004", "dns_entropy": "T1071.004", "dns_label_len": "T1071.004",
        "dns_unique_ratio": "T1071.004", "cron_writes": "T1053.003", "sudo_commands": "T1548.003"}


@dataclass
class Verdict:
    label: str            # malicious | uncertain | benign
    confidence: float     # always the model score, never invented for a rule
    techniques: list
    explanation: dict
    evidence: list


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

    def tune(self, X, y, max_fpr=0.02):
        """On validation data only: the lowest alert threshold whose false-positive rate is within budget."""
        scores, y = self.score(X), np.asarray(y)
        for t in np.arange(0.05, 1, 0.01):
            if (scores[y == 0] >= t).mean() <= max_fpr:
                break
        self.high = round(float(t), 2)
        self.low = round(self.high / 2, 2)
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
        suggested = [HINT[t["feature"]] for t in top if t["shap"] >= 0.03 and t["value"] > 0 and t["feature"] in HINT]
        if x[names.index("failed_users")] < 3:      # few accounts: guessing, not spraying
            suggested = ["T1110.001" if t == "T1110.003" else t for t in suggested]
        techniques = list(dict.fromkeys([h[0] for h in hits if h[0]] + (suggested if hits else suggested[:1])))
        evidence = list({id(e): e for h in hits for e in h[2]}.values()) or events
        reasons = [f"Rule {h[0] or '(no ATT&CK tag)'}: {h[1]}." for h in hits]
        reasons.append("Model: " + "; ".join(
            f"{t['value']:g} {t['meaning']} {'raised' if t['shap'] > 0 else 'lowered'} the score" for t in top) + ".")
        if hits and score < self.high:
            reasons.append(f"The rule matched but the model score is only {score:.2f}, so a person must decide.")
        if novel:
            reasons.append("This window is unlike the training data, so the model score is unreliable.")
        return Verdict(label, score, techniques,
                       {"reasoning": " ".join(reasons), "features": top, "model_score": round(score, 3),
                        "thresholds": {"uncertain": self.low, "malicious": self.high}, "novel": novel,
                        "basis": "rule+model" if hits else "model",
                        "evidence": [{"timestamp_utc": e.timestamp_utc, "source": e.source, "kind": e.kind,
                                      "raw_log": e.raw_log[:500]} for e in evidence[:8]],
                        "evidence_total": len(evidence)}, evidence)
