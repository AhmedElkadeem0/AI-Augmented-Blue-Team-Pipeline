"""E02-01: slow campaigns, with and without the long-window checks. Run: python -m blue.evaluate_slow"""
import json
import random

from .detect import windows_of
from .normalize import attribute_actors, normalize
from .pipeline import ROOT, train
from .simulate import SLOW_ATTACKS, SLOW_BENIGN, START, campaign
from .slow import campaigns


def main(n=40):
    d, r, report = train(), random.Random(5), {}
    for kind in SLOW_ATTACKS + SLOW_BENIGN:
        row = {"campaigns": n, "short_windows_only": 0, "slow_checks": 0, "slow_checks_trusting_cdn": 0, "either": 0, "median_hours_to_detect": None}
        waits = []
        for _ in range(n):       # each campaign is judged alone, so domain rarity cannot leak between them
            ip = f"10.20.{r.randint(0, 9)}.{r.randint(2, 250)}"
            events = attribute_actors([normalize(*log) for log in campaign(r, START, ip, kind)])
            short = any(v.label != "benign" for v in d.judge_many(list(windows_of(events).values())))
            found = [c for cs in campaigns(events).values() for c in cs]
            row["slow_checks_trusting_cdn"] += bool(campaigns(events, trusted={"cdn.example"}))
            row["short_windows_only"] += short; row["slow_checks"] += bool(found); row["either"] += short or bool(found)
            waits += [min(c.completed for c in found) - START] if found else []
        if waits:
            row["median_hours_to_detect"] = round(sorted(waits)[len(waits) // 2] / 3600, 1)
        report[kind] = row
        print(f"{kind:18}", *(f"{k}={v}" for k, v in row.items()))
    (ROOT / "out").mkdir(exist_ok=True)
    (ROOT / "out/evaluation_slow.json").write_text(json.dumps({"data": "synthetic, seed 5; counts are campaigns flagged for a person", **report}, indent=2))


if __name__ == "__main__":
    main()
