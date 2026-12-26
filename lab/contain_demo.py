"""Real containment on the lab VM, end to end: attack, detect, approve, prove, undo. Run: python3 -m lab.contain_demo

The attacker is a throwaway container with its own address on the isolated lab network. It guesses SSH passwords, logs on and
writes a harmless cron file. Needs the lab VM, Docker and lab/install_responder.sh. With --serve the attack is followed by the
analyst screen on port 8411 (or --port), where a person decides; the attacker's connection is printed every few seconds.
"""
import argparse
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .collect import LAB, SSH, lines
from blue.normalize import ParseError, normalize
from blue.pipeline import Pipeline, load_assets, train

VM, ATTACKER, NAME = "192.168.56.20", "192.168.56.66", "blue-attacker"
RELAY = """import os,socket,sys,threading
s=socket.create_connection((sys.argv[1],22),4)
s.settimeout(None)
def up():
    while d:=os.read(0,65536): s.sendall(d)
    os._exit(0)
threading.Thread(target=up,daemon=True).start()
while d:=s.recv(65536): os.write(1,d)"""
CRON = "/etc/cron.d/blue-lab-demo"
quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}


class Attacker:
    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="blue-attacker-")
        self.stop()
        subprocess.run(["docker", "network", "create", "-d", "ipvlan", "--internal", "-o", "parent=vboxnet0", "--subnet", "192.168.56.0/24", "--ip-range", "192.168.56.64/28", f"{NAME}-net"], check=True, **quiet)
        subprocess.run(["docker", "run", "-d", "--rm", "--name", NAME, "--network", f"{NAME}-net", "--ip", ATTACKER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                        "blue-soc-411-blue", "sleep", "7200"], check=True, **quiet)
        return self

    def __exit__(self, *_):
        self.stop()
        self.tmp.cleanup()

    @staticmethod
    def stop():
        subprocess.run(["docker", "rm", "-f", NAME], **quiet)
        subprocess.run(["docker", "network", "rm", f"{NAME}-net"], **quiet)

    def ssh(self, password, command, **kw):
        """Our own SSH client, with its traffic leaving from the container's address."""
        ask, relay = Path(self.tmp.name) / f"ask{abs(hash(password))}", Path(self.tmp.name) / "relay"
        ask.write_text(f"#!/bin/sh\ncat {password}\n" if isinstance(password, Path) else f"#!/bin/sh\necho {password}\n")
        relay.write_text(f"#!/bin/sh\nexec docker exec -i {NAME} python3 -c '{RELAY}' {VM}\n")
        ask.chmod(0o700)
        relay.chmod(0o700)
        return subprocess.Popen(["ssh", "-o", f"ProxyCommand={relay}", "-o", f"UserKnownHostsFile={LAB / 'secrets/known_hosts'}", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
                                 "-o", "ServerAliveInterval=2", "-o", "ServerAliveCountMax=2", f"labadmin@{VM}", command],
                                env=os.environ | {"SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, **kw)

    def reaches(self):
        code = f"import socket; socket.create_connection(('{VM}', 22), 3).recv(4)"
        return subprocess.run(["docker", "exec", NAME, "python3", "-c", code], **quiet).returncode == 0


def admin(command):
    return subprocess.run([*SSH, command], capture_output=True, text=True, timeout=30)


def collect(since):
    out = []
    for raw in lines(admin("cat /var/log/auth.log /var/log/audit/audit.log").stdout):
        try:
            if normalize("linux", raw).ts >= since:
                out.append(("linux", raw))
        except ParseError:
            pass
    return out


def report(what, ok):
    print(f"  {'PASS' if ok else 'FAIL'}  {what}", flush=True)
    return ok


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--port", type=int, default=8411, help="for --serve, if 8411 is taken")
    options = parser.parse_args()
    serve = options.serve
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))      # so that cleaning up also happens when the program is stopped
    os.environ["BLUE_RESPONDERS"] = f"recon-db={VM}"
    # The lab VM plays the recon-db role, as in lab.collect.
    assets = [r | {"hostname": "blue-lab-ubuntu", "ip_or_url": VM} if r["asset_id"] == "recon-db" else r for r in load_assets()]
    p = Pipeline(train(), assets, tempfile.mkdtemp(prefix="blue-contain-"))
    device, good = p.soar.devices["recon-db"], []
    if device.run("status"):
        raise SystemExit("The VM still enforces an earlier action. Undo it first.")
    since = float(admin("date +%s").stdout) - 1
    with Attacker() as attacker:
        try:
            print("Attack: guess passwords, log on, plant a cron file, stay connected", flush=True)
            for guess in ("letmein", "Summer2026", "admin123"):
                attacker.ssh(guess, "true").wait(30)
            session = attacker.ssh(LAB / "secrets/password", f"echo '# harmless demo file' | sudo tee {CRON} >/dev/null; while echo alive; do sleep 1; done")
            good.append(report("the attacker is logged on", session.stdout.readline() == "alive\n"))
            time.sleep(2)
            p.ingest(collect(since))
            incident = next(i for i in p.incidents.values() if i["actor"] == ATTACKER)
            print(f"Detected: {incident['label']}, {', '.join(incident['techniques'])}")
            for a in incident["actions"]:
                print(f"  proposed: {a.intent} {a.target}: {a.status} on {a.device}")
            good.append(report("nothing real happens before a person decides", {a.status for a in incident["actions"]} == {"pending_approval"} and attacker.reaches()))
            if serve:
                return screen(p, attacker, options.port)
            which = lambda intent: next(n for n, a in enumerate(incident["actions"]) if a.intent == intent and a.status in ("pending_approval", "enforced"))

            print("Approve: block the attacker for 5 minutes", flush=True)
            n, start = which("block_ip"), time.time()
            p.decide(incident["id"], n, True, "demo", "confirmed attack", 5)
            took = time.time() - start
            good.append(report(f"in force on the VM after {took:.1f} s", incident["actions"][n].status == "enforced"))
            good.append(report("the attacker cannot open a new connection", not attacker.reaches()))
            try:
                session.wait(20)
            except subprocess.TimeoutExpired:
                pass
            good.append(report("the attacker's open session is dead", session.poll() is not None))
            good.append(report("Blue still reaches the VM", admin("true").returncode == 0))
            p.check_devices(p.ask_devices())
            good.append(report(f"the VM counted the packets it stopped ({incident['actions'][n].packets})", incident["actions"][n].packets > 0))
            p.release(incident["id"], n, "demo", "test of the undo")
            good.append(report("after the undo the attacker can connect again", attacker.reaches()))

            print("Approve: isolate the VM for 1 minute, then wait for it to end by itself", flush=True)
            n, ping = which("isolate_host"), f"ping -c 2 -W 1 {ATTACKER}"
            good.append(report("before isolation the VM can reach the attacker", " 0% packet loss" in admin(ping).stdout))
            p.decide(incident["id"], n, True, "demo", "cron was changed", 1)
            good.append(report("the attacker is cut off", not attacker.reaches()))
            good.append(report("the VM cannot reach the attacker either", "100% packet loss" in admin(ping).stdout))
            good.append(report("Blue still reaches the VM", admin("true").returncode == 0))
            time.sleep(max(0, incident["actions"][n].expires_at - time.time()) + 1)
            good.append(report("one minute later the VM is back, with no command from Blue", attacker.reaches()))
            p.check_devices(p.ask_devices())
            good.append(report("Blue noticed and asks a person again", [a.status for a in incident["actions"] if a.intent == "isolate_host"] == ["expired", "pending_approval"]))
            good.append(report("audit chain intact", p.audit.verify()))
        finally:
            for command in ("reconnect", f"unblock {ATTACKER}"):
                device.run(command)
            admin(f"sudo rm -f {CRON}; sudo pkill -u labadmin -f 'while echo [a]live'")
    print(f"\n{sum(good)} of {len(good)} passed")
    raise SystemExit(not all(good))


def screen(p, attacker, port):
    import threading
    import uvicorn
    from blue import api
    api.Pipeline, api.train = lambda *_, **__: p, lambda: None

    def watch():
        last = None
        while True:
            now = attacker.reaches()
            if now != last:
                print(time.strftime("%H:%M:%S"), "attacker", "CAN reach the VM" if now else "is CUT OFF", flush=True)
            last = now
            time.sleep(2)
    threading.Thread(target=watch, daemon=True).start()
    print(f"Analyst screen: http://127.0.0.1:{port}   Ctrl+C stops and cleans up", flush=True)
    uvicorn.run(api.app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
