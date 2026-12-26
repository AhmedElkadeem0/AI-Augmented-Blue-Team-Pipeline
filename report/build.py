"""Build report/CNC411_Report.pdf from report/report.html. Run: python3 -m blue.evaluate && python3 report/build.py

The measured figures come from data/evaluation.json and data/evaluation_recorded.json, so the report cannot drift from the evaluation. Needs Chromium.
"""
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).parent
E = json.loads((HERE.parent / "data/evaluation.json").read_text())
R = json.loads((HERE.parent / "data/evaluation_recorded.json").read_text())
FLAGGED = R["totals"]["named"] + R["totals"]["flagged"]


def matrix():
    rows = [("Rules only", E["test"]["rules_only"]), ("Model only", E["test"]["model_only"]), ("Rules + model: malicious", E["test"]["pipeline_malicious"]),
            ("Rules + model: malicious or uncertain", E["test"]["pipeline_malicious_or_uncertain"]), ("Random start: malicious", E["random_start"]["overlapping_windows"]["malicious"]),
            ("Random start: malicious or uncertain", E["random_start"]["overlapping_windows"]["malicious_or_uncertain"])]
    keys = ("TP", "TN", "FP", "FN", "precision", "recall", "f1", "accuracy")
    cell = lambda r, k: str(r[k]) if k.isupper() else f"{r[k]:.3f}"
    return "".join(f"<tr><td>{name}</td>" + "".join(f"<td class=n>{cell(r, k)}</td>" for k in keys) + "</tr>" for name, r in rows)


def kinds():
    names = {"spray": "Password spraying", "roast": "Kerberoasting", "arp": "ARP poisoning", "tunnel": "DNS tunnelling", "linux": "Linux cron backdoor", "winpersist": "Windows persistence", "shell": "Linux reverse shell", "privesc": "Linux privilege escalation"}
    out = ""
    for k, name in names.items():
        r = E["by_kind"][k]
        out += f"<tr><td>{name}</td><td class=n>{r['malicious']}</td><td class=n>{r['uncertain']}</td><td class=n>{r['benign']}</td></tr>"
    return out


def recorded():
    names = {"T1110.003": "Password spraying", "T1490": "Deleting backups", "T1003.001": "Password theft from memory", "T1546.003": "WMI persistence", "T1059.001": "PowerShell attacks",
             "T1047": "Remote start through WMI", "T1547.001": "Registry autostart", "T1558.003": "Kerberoasting", "T1136.001": "New local account", "T1053.005": "Scheduled task", "T1105": "Tool download", "T1543.003": "Malicious service"}
    assert set(names) == set(R["by_technique"])
    cells = lambda r: "".join(f"<td class=n>{r[k]}</td>" for k in ("named", "flagged", "missed", "unread"))
    rows = [f"<tr><td>{name} ({t})</td>{cells(R['by_technique'][t])}</tr>" for t, name in names.items()]
    return "".join(rows) + f"<tr><td><b>All {R['recordings']} recordings</b></td>{cells(R['totals'])}</tr>"


def chart():
    """Both errors against the threshold, on one axis: share of attacks missed and share of normal windows flagged."""
    W, H, L, B, T, R, top = 330, 190, 34, 34, 12, 14, 12
    x = lambda t: L + (t - .1) / .8 * (W - L - R)
    y = lambda v: H - B - v / top * (H - B - T)
    sweep = {float(t): r for t, r in E["threshold_sweep_model_only"].items()}
    missed = [(t, 100 * r["FN"] / (r["FN"] + r["TP"])) for t, r in sweep.items()]
    false = [(t, 100 * r["FP"] / (r["FP"] + r["TN"])) for t, r in sweep.items()]
    s = f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Missed attacks and false alarms by threshold">'
    for v in (0, 4, 8, 12):
        s += f'<line x1="{L}" x2="{W - R}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="{"#999" if v == 0 else "#e4e4e4"}" stroke-width="1"/><text x="{L - 5}" y="{y(v) + 3:.1f}" text-anchor="end">{v}%</text>'
    for t in (.1, .3, .5, .7, .9):
        s += f'<text x="{x(t):.1f}" y="{H - B + 13}" text-anchor="middle">{t}</text>'
    h = E["threshold"]
    s += f'<line x1="{x(h):.1f}" x2="{x(h):.1f}" y1="{T}" y2="{y(0):.1f}" stroke="#666" stroke-dasharray="3 3"/><text x="{x(h) + 5:.1f}" y="{T + 8}">chosen: {h}</text>'
    for points, colour in ((false, "#f47230"), (missed, "#257de0")):
        s += f'<polyline fill="none" stroke="{colour}" stroke-width="2" stroke-linejoin="round" points="{" ".join(f"{x(t):.1f},{y(v):.1f}" for t, v in points)}"/>'
        s += "".join(f'<circle cx="{x(t):.1f}" cy="{y(v):.1f}" r="4" fill="{colour}" stroke="#fff" stroke-width="1.5"/>' for t, v in points)
    s += f'<text x="{x(.2) + 8:.1f}" y="{y(8.3):.1f}" class="b">False alarms</text><text x="{x(.78):.1f}" y="{y(9):.1f}" text-anchor="end" class="b">Missed attacks</text>'
    return s + f'<text x="{(L + W - R) / 2}" y="{H - 5}" text-anchor="middle">Model score needed for "malicious"</text></svg>'


html = (HERE / "report.html").read_text()
for key, value in {"MATRIX": matrix(), "KINDS": kinds(), "CHART": chart(), "HIGH": str(E["threshold"]), "LOW": str(E["uncertain_from"]), "RECORDED": recorded(), "FLAGGED": str(FLAGGED), "RECORDINGS": str(R["recordings"]),
                   "RECORDED_MALICIOUS": str(R["malicious"]), "READ": str(R["recordings"] - R["totals"]["unread"])}.items():
    assert "{{" + key + "}}" in html, key
    html = html.replace("{{" + key + "}}", value)
built = HERE / "built.html"
built.write_text(html)
subprocess.run(["chromium", "--headless=new", "--no-pdf-header-footer", f"--print-to-pdf={HERE / 'CNC411_Report.pdf'}", built.as_uri()], check=True, capture_output=True, timeout=60)
built.unlink()
