"""Replay three multi-stage attacks mixed with benign noise. Run: python -m blue.demo"""
import tempfile

from .pipeline import Pipeline, load_assets, train
from .simulate import scenarios

RUN = "7b0c2f0e-5a0e-4d53-9d0a-0c4110000001"


def main():
    p = Pipeline(train(), load_assets(), tempfile.mkdtemp(prefix="blue-demo-"))
    attacks, noise = scenarios()
    logs = noise + [(s, f"{raw} X-Exercise-Run-ID={RUN}") for group in attacks.values() for s, raw in group]
    result = p.ingest(logs, "demo-1")
    print(f"{result['accepted']} logs accepted, {len(result['rejected'])} rejected, {len(p.incidents)} incidents\n")
    for i in p.incidents.values():
        r = p.record(i)
        print(f"[{i['label'].upper()}] {i['actor']} -> {r['target_asset']}  {' + '.join(i['techniques'])}  MTTD {r['mttd_sec']}s  {r['residual_status']}")
        print(f"  Why: {i['explanation']['reasoning']}")
        for a in i["actions"]:
            print(f"  {a.intent} {a.target}: {a.status}. {a.gate_reason}")
        print()
    print("Audit chain intact:", p.audit.verify(), "| Records:", p.out)


if __name__ == "__main__":
    main()
