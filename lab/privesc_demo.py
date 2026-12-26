"""Real privilege escalation (T1548) on the lab VM, to test detection. Run: python3 -m lab.privesc_demo

The throwaway attacker guesses passwords, logs on, opens a root shell through `sudo find`, makes a copy of /usr/bin/true setuid
and writes a sudo rule file. All harmless: the file name has a dot, so sudo ignores it, and both files are removed at once.
"""
import tempfile
import time

from blue.pipeline import Pipeline, load_assets, train

from .collect import LAB
from .contain_demo import ATTACKER, VM, Attacker, admin, collect, report

FILE, RULE = "/tmp/blue-lab-setuid", "/etc/sudoers.d/blue-lab.demo"
STEPS = {"normal": "sudo systemctl status ssh >/dev/null; sudo find /etc -name '*.sh' >/dev/null; sudo ls /root >/dev/null; mkdir /tmp/blue-lab-d; chmod 2775 /tmp/blue-lab-d; rmdir /tmp/blue-lab-d",
         "attack": f"sudo find /etc/hostname -exec /bin/sh -c id ';'; cp /usr/bin/true {FILE}; chmod u+s {FILE}; echo '# harmless demo file' | sudo tee {RULE} >/dev/null"}


def main():
    assets = [r | {"hostname": "blue-lab-ubuntu", "ip_or_url": VM} if r["asset_id"] == "recon-db" else r for r in load_assets()]
    detector, good, begin = train(), [], float(admin("date +%s").stdout) - 0.5

    def judge(name, since):
        p = Pipeline(detector, assets, tempfile.mkdtemp(prefix="blue-privesc-"))
        p.ingest(collect(since))
        mine = [i for i in p.incidents.values() if i["actor"] == ATTACKER]
        for i in mine:
            print(f"{name}: {i['label']}, {', '.join(i['techniques'])}, score {i['confidence']}\n  {i['explanation']['reasoning']}")
            print("  " + "; ".join(f"{a.intent} {a.target}: {a.status}" for a in i["actions"]))
        return mine

    with Attacker() as attacker:
        try:
            for name in ("normal", "attack"):
                since = float(admin("date +%s").stdout) - 0.5
                if name == "attack":
                    for guess in ("letmein", "Summer2026", "admin123"):
                        attacker.ssh(guess, "true").wait(30)
                out, _ = attacker.ssh(LAB / "secrets/password", STEPS[name]).communicate(timeout=30)
                time.sleep(1)
                mine = judge(name, since)
                if name == "normal":
                    good.append(report("ordinary sudo work raises no incident", not mine))
                    time.sleep(3)
                else:
                    good.append(report("the attacker really got root", "uid=0(root)" in out))
                    good.append(report("detected as T1548.001 and T1548.003", bool(mine) and {"T1548.001", "T1548.003"} <= set(mine[0]["techniques"])))
                    good.append(report("nothing is done to the machine without a person", bool(mine) and {a.status for a in mine[0]["actions"]} == {"pending_approval"}))
            whole = judge("the same attack hidden behind ordinary work", begin)
            good.append(report("still malicious when both are judged together", bool(whole) and whole[0]["label"] == "malicious"))
        finally:
            admin(f"sudo rm -f {FILE} {RULE}")
    good.append(report("both files are gone", admin(f"sudo ls {FILE} {RULE}").stdout == ""))
    raise SystemExit(0 if all(good) else 1)


if __name__ == "__main__":
    main()
