"""M06-05: the measured detection quality, arranged for the analyst screen. The evaluations write the files; this only reads them."""
import hashlib
import json
from pathlib import Path

from .simulate import SLOW_ATTACKS, SLOW_BENIGN

HERE = Path(__file__).parent
DATA = HERE.parent / "data"
MEASURED = ("normalize", "detect", "slow", "lateral", "simulate", "evaluate", "evaluate_slow")      # files that can change the figures
# Taken at import, so it describes the code that is running, not a file edited since.
CODE = hashlib.sha256(b"".join((HERE / f"{name}.py").read_bytes() for name in MEASURED)).hexdigest()[:16]

NAMES = {
    "spray": "Password spraying", "roast": "Kerberoasting", "arp": "ARP cache poisoning", "tunnel": "DNS tunnelling", "linux": "Linux break-in with a cron backdoor",
    "winpersist": "Windows persistence", "shell": "Linux reverse shell", "privesc": "Linux privilege escalation",
    "drift_tunnel": "DNS tunnel with short, ordinary words", "drift_spray": "Spraying a few accounts slowly", "drift_persist": "Valid password, then one autostart entry",
    "drift_shell": "Reverse shell with another tool on port 443", "drift_privesc": "Root shell opened inside an editor",
    "slow_tunnel": "DNS tunnel over 8 hours", "held_out_tunnel": "DNS tunnel, disguised names", "floor_tunnel": "DNS tunnel, slower than the check's limit",
    "slow_spray": "Spraying over hours", "held_out_spray": "Spraying over SSH, one account cracked", "floor_spray": "Spraying, slower than the check's limit",
    "lateral": "Moving from machine to machine", "held_out_lateral": "Moving between Windows machines", "floor_lateral": "Moving, slower than the check's limit",
    "quiet": "One person, a few logons", "office": "Shared office", "nat": "Many people behind one address", "admin": "Administrator over SSH", "cdn": "Website with coded names",
    "web": "Web browsing", "legacy": "Old application using RC4", "arp_glitch": "Network glitch", "winadmin": "Installing Windows software", "linuxops": "Deploying Linux services",
    "day_nat": "A day behind one shared address", "day_stale": "Service with an old password", "day_web": "A day of web browsing", "day_reverse": "Mail server looking up senders",
    "day_cdn_shared": "Coded website names, several visitors", "day_cdn_alone": "Coded website names, one visitor", "day_users": "People using their servers", "day_jump": "Administrator through a jump host",
}


def save(name, results):
    """Replace the file in one step, so that a reader never sees half of it."""
    part = DATA / f"{name}.part"
    part.write_text(json.dumps({"code": CODE, **results}, indent=1) + "\n")
    part.replace(DATA / name)


def report(detector, automatic_from):
    fast, slow = (json.loads((DATA / name).read_text()) for name in ("evaluation.json", "evaluation_slow.json"))
    sure, any_flag, start = fast["test"]["pipeline_malicious"], fast["test"]["pipeline_malicious_or_uncertain"], fast["random_start"]["overlapping_windows"]
    kinds = fast["by_kind"]
    row = lambda kind, counts: {"kind": kind, "name": NAMES[kind], **counts}
    # A slow check never says malicious: it always asks a person.
    hours = lambda kind: row(kind, {"malicious": 0, "uncertain": slow[kind]["either"], "benign": slow[kind]["campaigns"] - slow[kind]["either"]})
    return {
        "current": fast["code"] == slow["code"] == CODE and (fast["threshold"], fast["uncertain_from"]) == (detector.high, detector.low),
        "thresholds": {"uncertain": fast["uncertain_from"], "malicious": fast["threshold"], "automatic": automatic_from},
        "matrix": {"attack": {"malicious": sure["TP"], "uncertain": any_flag["TP"] - sure["TP"], "benign": any_flag["FN"]},
                   "normal": {"malicious": sure["FP"], "uncertain": any_flag["FP"] - sure["FP"], "benign": any_flag["TN"]}},
        "methods": [{"name": name, **counts} for name, counts in (
            ("Rules alone", fast["test"]["rules_only"]), ("Model alone", fast["test"]["model_only"]), ("Blue, malicious only", sure), ("Blue, uncertain included", any_flag),
            ("Same, starting at any moment", start["malicious_or_uncertain"]))],
        "sweep": fast["sweep"],
        "attacks": [row(k, v) for k, v in kinds.items() if k in fast["attacks"]],
        "unseen": [row(k, v) for k, v in fast["unseen_variants"].items()],
        "slow": [hours(k) for k in SLOW_ATTACKS],
        "normal": [row(k, v) for k, v in kinds.items() if k not in fast["attacks"]],
        "normal_days": [hours(k) for k in SLOW_BENIGN],
    }
