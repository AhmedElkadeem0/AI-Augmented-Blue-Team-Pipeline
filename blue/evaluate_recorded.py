"""E02-01: Windows attacks that other people recorded on real machines. Run: python -m blue.evaluate_recorded

These logs are for testing only: never train or tune on them. data/recorded/README.md says where they come from and how they were chosen.
There is no harmless activity to compare with, so this measures missed attacks and says nothing about false alarms.
"""
import gzip
import json
from collections import Counter
from io import BytesIO

from . import quality
from .detect import windows_of
from .lateral import movements
from .normalize import ParseError, attribute_actors, normalize
from .pipeline import train
from .slow import campaigns
from .syslog import EVENT, frames, longest, unwrap

RECORDINGS = quality.DATA / "recorded" / "windows_attacks.json.gz"
OUTCOMES = {"named": "flagged, right technique", "flagged": "flagged, another technique or none", "missed": "events read, nothing flagged", "unread": "no event of a kind Blue reads"}


def read(text):
    """The same path as a log that arrives over TCP. Returns the usable events and the number of all events."""
    events, total = [], 0
    for data in frames(BytesIO(text.encode() + b"\n"), "windows"):
        if not EVENT.search(data):       # some recordings hold a second copy of the log as plain text
            continue
        total += 1
        if len(data) > longest("windows"):          # the receiver refuses these too
            continue
        try:
            events.append(normalize("windows", unwrap("windows", data.decode("utf-8", "replace"), "recorded")))
        except ParseError:
            pass
    return attribute_actors(events), total


def judge(detector, events, technique):
    """(outcome, strongest label, techniques that Blue named)."""
    if not events:
        return "unread", None, []
    found = [(v.label, v.techniques) for v in detector.judge_many(windows_of(events)) if v.label != "benign"]
    found += [("uncertain", [c.technique]) for group in (campaigns(events), movements(events)) for cs in group.values() for c in cs]
    if not found:
        return "missed", "benign", []
    named = sorted({t for _, techniques in found for t in techniques})
    return "named" if technique in named else "flagged", "malicious" if any(label == "malicious" for label, _ in found) else "uncertain", named


def main():
    data, detector, rows = json.loads(gzip.decompress(RECORDINGS.read_bytes())), train(), []
    for path, text in data["files"].items():
        technique, name = path.split("/")[2], "/".join(path.split("/")[3:])
        events, total = read(text)
        outcome, label, named = judge(detector, events, technique)
        rows.append({"technique": technique, "recording": name, "events": total, "events_read": len(events), "outcome": outcome, "label": label, "named": named})
    by = {t: {o: sum(r["technique"] == t and r["outcome"] == o for r in rows) for o in OUTCOMES} for t in sorted({r["technique"] for r in rows})}
    totals = Counter(r["outcome"] for r in rows)
    quality.save("evaluation_recorded.json", {"data": f"{data['source']} at {data['commit']}", "outcomes": OUTCOMES, "recordings": len(rows),
                                              "totals": {o: totals[o] for o in OUTCOMES}, "malicious": sum(r["label"] == "malicious" for r in rows), "by_technique": by, "rows": rows})
    for t, row in [*by.items(), ("all", {o: totals[o] for o in OUTCOMES})]:
        print(f"{t:10}", *(f"{k}={v}" for k, v in row.items()))


if __name__ == "__main__":
    main()
