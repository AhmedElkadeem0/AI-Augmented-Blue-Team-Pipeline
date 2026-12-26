"""What Blue's audit rules cost on the lab VM. Run: python3 -m lab.measure_load     (about a minute)

Runs the same work with Blue's rules and with auditing off, in alternating order, and compares CPU and elapsed time. Auditing
is off on the VM for part of that minute. The rules are put back at the end, also after an error or a lost connection.
"""
import json
import subprocess

from .collect import SSH

REMOTE = r'''
import json, os, resource, signal, socket, statistics, subprocess, sys, time
run = lambda *a: subprocess.run(a, check=True, capture_output=True, text=True).stdout
for s in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT): signal.signal(s, lambda *_: sys.exit(1))
pid = run("pidof", "auditd").split()[0]
LOG, TICK = "/var/log/audit/audit.log", os.sysconf("SC_CLK_TCK")
def daemon():
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / TICK
def lost(): return int(next(l.split()[1] for l in run("auditctl", "-s").splitlines() if l.startswith("lost ")))
def programs():
    for _ in range(300): subprocess.run(["/usr/bin/true"])
def files():
    run("sh", "-c", "tar -cf - /usr/share/doc 2>/dev/null | gzip -1 > /dev/null; find /usr/share -type f | wc -l")
def modes():
    for _ in range(40000): os.chmod("/tmp/blue-load", 0o644)
def connections():
    srv = socket.create_server(("127.0.0.1", 0), backlog=512)
    for _ in range(300):
        c = socket.create_connection(srv.getsockname()); a, _ = srv.accept(); c.close(); a.close()
    srv.close()
WORK = {"start 300 programs": programs, "archive and search files": files, "40,000 chmod calls (none recorded)": modes, "300 connections (all recorded)": connections}
def measure(f):
    use = lambda: sum(sum(resource.getrusage(w)[:2]) for w in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN))
    c, t = use(), time.perf_counter(); f(); return use() - c, time.perf_counter() - t
def on(): run("augenrules", "--load"); run("auditctl", "-e", "1")
def off(): run("auditctl", "-D"); run("auditctl", "-e", "0")
before, out = run("auditctl", "-l"), {n: {"on": [], "off": []} for n in WORK}
open("/tmp/blue-load", "w").close()
lost0 = lost()
try:
    on()
    for f in WORK.values(): f()                    # warm the caches
    time.sleep(.5); s, c = os.stat(LOG), daemon()
    for _ in range(10): connections()
    time.sleep(1.5); e = os.stat(LOG)
    per = {"log_bytes_per_connection": round((e.st_size - s.st_size) / 3000) if e.st_ino == s.st_ino else None, "auditd_cpu_us_per_connection": round((daemon() - c) / 3000 * 1e6)}
    start = time.time(); n = 0
    while time.time() - start < 48 or n % 2:
        for state in (("on", "off") if n % 2 else ("off", "on")):
            (on if state == "on" else off)(); time.sleep(.2)
            for name, f in WORK.items(): out[name][state].append(measure(f))
        n += 1
finally:
    on(); os.remove("/tmp/blue-load")
rss = next(int(l.split()[1]) for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS"))
print(json.dumps({"rounds": n, "work": out, "auditd_memory_mb": round(rss / 1024, 1), "records_lost": lost() - lost0, "rules_restored": run("auditctl", "-l") == before, **per}))
'''


def main():
    r = json.loads(subprocess.run([*SSH, "sudo python3 -"], input=REMOTE, capture_output=True, text=True, check=True, timeout=150).stdout)
    from statistics import median, quantiles
    print(f"{r['rounds']} rounds. Extra time with Blue's rules, median of the rounds (middle half in brackets):")
    for name, v in r["work"].items():
        line = f"  {name:38}"
        for i, what in enumerate(("CPU", "elapsed")):
            extra = [100 * (a[i] / b[i] - 1) for a, b in zip(v["on"], v["off"])]
            low, _, high = quantiles(extra, n=4)
            line += f"{what} {median(extra):+5.1f}% [{low:+.1f} to {high:+.1f}]   "
        print(line + f"{median(b[1] for b in v['off']) * 1000:.0f} ms without")
    print({k: r[k] for k in r if k not in ("work", "rounds")})


if __name__ == "__main__":
    main()
