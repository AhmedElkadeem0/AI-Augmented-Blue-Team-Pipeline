"""Virtual patches end to end, over real HTTP on this machine. Run: python3 -m lab.patch_demo

Starts the vulnerable shop and the WAF, replays Red's mock findings, patches them, re-tests, and prints MTTR.
With --serve it keeps running with the analyst screen on port 8411, for a demo or video.
"""
import argparse
import json
import os
import tempfile
import threading
import time
from pathlib import Path

import uvicorn

from blue import api, waf
from blue.pipeline import ROOT, Pipeline, load_assets, train

from .vulnerable_app import app as shop


def serve(app, port=0):
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(.01)
    return f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--serve", action="store_true")
    a = a.parse_args()
    out = Path(tempfile.mkdtemp(prefix="blue-patch-"))
    front = serve(waf.build(out / "waf_rules.json", serve(shop)))
    os.environ["BLUE_WAF_TARGETS"] = f"merchant-portal={front}"
    p = Pipeline(train(), load_assets(), out)
    findings = json.loads((ROOT / "data/mock/findings.json").read_text())
    alert = {"timestamp": "2026-12-01T00:00:10+0000", "event_type": "alert", "src_ip": "10.20.0.9", "dest_ip": "10.10.0.20",
             "alert": {"signature": "Web attack on merchant-portal", "signature_id": 9, "severity": 1}}
    p.ingest([("suricata", json.dumps(alert) + f" X-Exercise-Run-ID={findings[0]['exercise_run_id']}")])
    for f in findings:
        p.add_finding(f)
    if a.serve:
        api.Pipeline = lambda *_, **__: p
        api.train = lambda: None
        print("Analyst screen: http://127.0.0.1:8411   Shop behind the WAF:", front, flush=True)
        uvicorn.run(api.app, host="127.0.0.1", port=8411, log_level="warning")
        return
    for key, f in p.findings.items():
        if f["rules"]:
            p.patch_finding(key, "demo", "confirmed exploit")
        print(f"\n{key} {f['finding']['cwe_id']}: {f['status'].upper()}. {f['reason'] or ' '.join(f['skipped'])}")
        for t in f["tests"]:
            print(f"  {t['phase']:7}{t['test']:38}{t['result']}")
    for i in p.incidents.values():
        r = p.record(i)
        print(f"\nIncident on {r['target_asset']}: MTTD {r['mttd_sec']} s, MTTC {r['mttc_sec']}, MTTR {r['mttr_sec']} s ({i['recovery'] and i['recovery']['basis']})")
    print("Audit chain intact:", p.audit.verify())


if __name__ == "__main__":
    main()
