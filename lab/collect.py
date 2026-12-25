"""Copy new lab logs since a start time and run them through the pipeline.

    python3 -m lab.collect --since 2026-12-26T00:00:00+00:00 [--label normal]

Saves lab/captures/<label>.jsonl (git-ignored). Reads only; changes nothing on the VM.
"""
import argparse
import json
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path

from blue.normalize import ParseError, normalize
from blue.pipeline import Pipeline, load_assets, train

LAB = Path(__file__).parent
HOST = "labadmin@192.168.56.20"
SSH = ["ssh", "-i", LAB / "secrets/id_ed25519", "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={LAB / 'secrets/known_hosts'}",
       "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", HOST]


def lines(text):
    """Split on newlines only. splitlines() also splits on the 0x1D byte auditd puts before AUID=."""
    return [line for line in text.split("\n") if line]


def read_lab(eve="/var/log/suricata/eve.json"):
    # labadmin is in group adm, so no sudo is needed (sudo would add its own log lines).
    remote = subprocess.run([*SSH, "cat /var/log/auth.log /var/log/audit/audit.log"], capture_output=True, text=True, check=True, timeout=60)
    yield from (("linux", line) for line in lines(remote.stdout))
    with open(eve, errors="replace") as f:
        yield from (("suricata", line.rstrip("\n")) for line in f if '"event_type":"stats"' not in line)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--since", type=datetime.fromisoformat, required=True)
    a.add_argument("--label", default="capture")
    a = a.parse_args()
    if a.since.tzinfo is None:
        raise SystemExit("--since needs a time zone, for example +00:00")
    kept, kinds, skipped = [], Counter(), Counter()
    for source, raw in read_lab():
        try:
            e = normalize(source, raw)
        except ParseError:
            skipped[source] += 1        # whole file, any time: lines of types the pipeline does not use
            continue
        if e.ts >= a.since.timestamp():
            kept.append((source, raw)); kinds[source, e.kind] += 1
    out = LAB / "captures" / f"{Path(a.label).name}.jsonl"
    out.parent.mkdir(exist_ok=True)
    out.write_text("".join(json.dumps({"source": s, "raw": r}) + "\n" for s, r in kept))
    print(f"{len(kept)} events -> {out}"); print("kinds:", {f"{s}/{k}": n for (s, k), n in kinds.items()}); print("unused lines:", dict(skipped))
    # The lab VM plays the recon-db role. The published inventory is not changed.
    assets = [r | {"hostname": "blue-lab-ubuntu", "ip_or_url": "192.168.56.20"} if r["asset_id"] == "recon-db" else r for r in load_assets()]
    p = Pipeline(train(), assets, LAB / "captures" / "run")
    p.ingest(kept)
    for i in p.incidents.values():
        r = p.record(i)
        print(f"\n[{i['label'].upper()}] {i['actor']} -> {r['target_asset']} {r['mitre_technique_ids']} score={r['confidence']}\n  {r['explanation']['reasoning']}\n  {r['containment_action']}")
    if not p.incidents:
        print("\nNo incidents.")


if __name__ == "__main__":
    main()
