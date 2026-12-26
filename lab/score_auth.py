"""Score the detector on the labelled logon dataset in /var/lib/purpleledger (synthetic, made by a different generator).

Usage: python3 -m lab.score_auth [dataset folder]
Diagnostic only: the dataset marks itself "eligible_for_scoring": false until its labels are reviewed.
Do not quote these numbers as results, and never choose thresholds from them.
"""
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from blue import slow
from blue.detect import windows_of
from blue.normalize import ParseError, attribute_actors, normalize
from blue.pipeline import train
try:
    from blue.lateral import movements
except ImportError:         # older versions have no logon graph
    movements = lambda *_: {}

FOLDER = Path("/var/lib/purpleledger/datasets/auth-v4/dataset")
FILES = {"windows": "heldout-windows-security.xml", "linux": "heldout-linux-auth.log"}
LENGTH = 600        # labelled windows last ten minutes, the detector's own last five
key = lambda host, user: (host.split(".")[0].lower(), user.split("\\")[-1].lower())


def main(folder=FOLDER):
    truth = json.loads((folder / "heldout.labels.v4.json").read_text())
    detector = train()
    for source, name in FILES.items():
        events, rejected = [], 0
        for line in (folder / name).read_text(errors="replace").splitlines():
            try:
                events.append(normalize(source, line))
            except ParseError:
                rejected += 1
        events = attribute_actors(events)
        level = Counter()                                    # event -> 0 benign, 1 uncertain, 2 malicious
        groups = windows_of(events)
        for group, v in zip(groups, detector.judge_many(groups)):
            for e in group:
                level[id(e)] = max(level[id(e)], ["benign", "uncertain", "malicious"].index(v.label))
        long = [c for found in (slow.campaigns(events, {e.actor for e in events}, frozenset()), movements(events, lambda ip: ip, lambda h: h))
                for cs in found.values() for c in cs]
        for e in (e for c in long for e in c.evidence):
            level[id(e)] = max(level[id(e)], 1)
        mine = defaultdict(list)
        for e in events:
            mine[key(e.host_id or "", e.user or "")].append(e)
        rows, table, missing, used = [w for w in truth["windows"] if w["source_os"] == source], defaultdict(Counter), 0, set()
        for w in rows:
            k, t = key(w["host_id"], w["account_id"]), datetime.fromisoformat(w["window_start"]).timestamp()
            inside = [e for e in mine[k] if t <= e.ts < t + LENGTH]
            used |= {id(e) for e in inside}
            missing += not inside
            if inside:
                table[truth["groups"][w["group_id"]]["scenario"], w["proposed_label"]][max(level[id(e)] for e in inside)] += 1
        print(f"\n{source}: {len(events)} events, {rejected} rejected, {len(rows)} labelled windows, {missing} without events, {len(events) - len(used)} events outside any window")
        total = defaultdict(Counter)
        for (scenario, label), n in sorted(table.items()):
            total[label] += n
            print(f"  {scenario:20}{label:12}malicious={n[2]:<4}uncertain={n[1]:<4}benign={n[0]}")
        for label, n in total.items():
            print(f"  ALL {label:28}malicious={n[2]:<4}uncertain={n[1]:<4}benign={n[0]:<5}flagged={(n[1] + n[2]) / sum(n.values()):.3f}")
        print(f"  long checks: {Counter(c.technique for c in long)}")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
