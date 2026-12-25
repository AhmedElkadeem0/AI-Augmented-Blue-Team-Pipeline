"""Synthetic raw logs only: nothing here sends traffic. Benign and malicious cases overlap on purpose."""
import json
import random
import string
from datetime import datetime, timezone

START = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()
USERS = [f"user{i:02d}" for i in range(40)]
SPNS = [f"svc_{n}" for n in ("sql", "web", "backup", "sap", "crm", "print", "mail", "wiki", "git", "ci", "erp", "bi")]
at = lambda t: datetime.fromtimestamp(t, timezone.utc)


def win(t, event_id, host="dc01", **data):
    return "windows", json.dumps({"TimeCreated": at(t).isoformat(), "EventID": event_id, "Computer": f"{host}.lab.local", "EventData": data})


def logon(t, user, ip, ok, host="dc01"):
    return win(t, 4624 if ok else 4625, host, TargetUserName=user, IpAddress=ip)


def tgs(t, user, ip, spn, rc4=True):
    return win(t, 4769, TargetUserName=f"{user}@LAB.LOCAL", IpAddress=f"::ffff:{ip}", ServiceName=spn, TicketEncryptionType="0x17" if rc4 else "0x12")


def ssh(t, user, ip, ok, host):
    return "linux", f"{at(t).isoformat()} {host} sshd[811]: {'Accepted' if ok else 'Failed'} password for {user} from {ip} port 50222 ssh2"


def sudo(t, user, host, cmd):
    return "linux", f"{at(t).isoformat()} {host} sudo: {user} : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND={cmd}"


def cron(t, user, host):
    return "linux", f'node={host} type=SYSCALL msg=audit({t:.3f}:991): arch=c000003e syscall=257 success=yes auid=1001 comm="tee" exe="/usr/bin/tee" key="cron_persist" AUID="{user}"'


def dns(t, ip, name):
    d = at(t)
    return "fortigate", f'date={d:%Y-%m-%d} time={d:%H:%M:%S} tz="+0000" devname="fgt-lab" type="utm" subtype="dns" srcip={ip} dstip=10.10.0.2 qname="{name}"'


def arp(t, ip, victim, n=1):
    d = at(t)
    return "cisco", f"{d:%b %d %Y %H:%M:%S} UTC: sw-lab %SW_DAI-4-DHCP_SNOOPING_DENY: {n} Invalid ARPs (Res) on Gi1/0/5, vlan 10.([0050.56aa.0001/{ip}/0050.56aa.0002/{victim}/{d:%H:%M:%S} UTC])"


def junk(r, n, alphabet=string.ascii_lowercase + "234567"):
    return "".join(r.choices(alphabet, k=n))


def benign(r, t, ip):
    times = lambda n: sorted(t + r.uniform(0, 290) for _ in range(n))
    u, kind = r.choice(USERS), r.choice(["office", "nat", "admin", "cdn", "web", "legacy", "arp_glitch"])
    if kind == "office":
        out = [logon(x, u, ip, r.random() > .35) for x in times(r.randint(1, 7))]
        return kind, out + [tgs(x, u, ip, r.choice(SPNS), False) for x in times(r.randint(0, 5))]
    if kind == "nat":       # shared address: several people mistype after a password change
        return kind, [logon(x, r.choice(USERS), ip, r.random() > .3) for x in times(r.randint(8, 28))]
    if kind == "admin":
        ts, host = times(7), r.choice(["recon-db", "support-assistant"])
        out = [ssh(ts[0], u, ip, r.random() > .3, host), ssh(ts[1], u, ip, True, host)]
        out += [sudo(x, u, host, "/usr/bin/systemctl restart app") for x in ts[2:2 + r.randint(1, 4)]]
        return kind, out + ([cron(ts[6], u, host)] if r.random() < .3 else [])
    if kind == "cdn":       # hashed asset names look a little like tunnelling
        return kind, [dns(x, ip, f"{junk(r, r.randint(10, 26), '0123456789abcdef')}.cdn.example") for x in times(r.randint(4, 35))]
    if kind == "web":
        return kind, [dns(x, ip, f"{r.choice(['www', 'mail', 'api', 'static', 'login'])}.site{r.randint(1, 9)}.example") for x in times(r.randint(5, 80))]
    if kind == "legacy":    # old application still using RC4
        return kind, [tgs(x, u, ip, s) for x, s in zip(times(4), r.sample(SPNS, r.randint(1, 4)))]
    return kind, [arp(x, ip, "10.10.0.20") for x in times(r.randint(1, 3))]


def malicious(r, t, ip, kind=None):
    times = lambda n: sorted(t + r.uniform(0, 290) for _ in range(n))
    u, kind = r.choice(USERS), kind or r.choice(["spray", "roast", "arp", "tunnel", "linux"])
    if kind == "spray":
        n = r.randint(5, 30)
        return kind, [logon(x, v, ip, False) for x, v in zip(times(n), r.sample(USERS, n))]
    if kind == "roast":
        n = r.randint(3, 12)
        return kind, [tgs(x, u, ip, s) for x, s in zip(times(n), r.sample(SPNS, n))]
    if kind == "arp":
        return kind, [arp(x, ip, "10.10.0.20", r.randint(1, 4)) for x in times(r.randint(2, 15))]
    if kind == "tunnel":
        return kind, [dns(x, ip, f"{junk(r, r.randint(22, 55))}.t.evil.example") for x in times(r.randint(12, 90))]
    if kind == "linux":
        n, host = r.randint(2, 12), r.choice(["recon-db", "support-assistant"])
        looks = r.randint(0, 3)      # varied, so the model cannot learn an exact sudo count
        ts = times(n + looks + 3)
        return kind, ([ssh(x, u, ip, False, host) for x in ts[:n]] + [ssh(ts[n], u, ip, True, host),
                *(sudo(x, u, host, "/usr/bin/id") for x in ts[n + 1:n + 1 + looks]),
                sudo(ts[-2], u, host, "/usr/bin/tee /etc/cron.d/sync"), cron(ts[-1], u, host)])
    if kind == "drift_tunnel":     # unseen variant: short dictionary words, slow
        words = "blue river stone cloud maple tiger lunar piano amber delta ocean vivid".split()
        return kind, [dns(x, ip, f"{r.choice(words)}{r.choice(words)}{r.randint(1, 99)}.news.example") for x in times(r.randint(8, 16))]
    if kind == "drift_spray":      # unseen variant: low and slow
        n = r.randint(2, 4)
        return kind, [logon(x, v, ip, False) for x, v in zip(times(n), r.sample(USERS, n))]
    raise ValueError(kind)


def dataset(seed, n, kinds=None):
    """n windows, half malicious. Each has its own time slot, so none can leak into another."""
    r = random.Random(seed)
    for i in range(n):
        t, ip = START + i * 300 + 1, f"10.20.{r.randint(0, 9)}.{r.randint(2, 250)}"
        bad = bool(kinds) or i % 2 == 1
        kind, logs = malicious(r, t, ip, r.choice(kinds) if kinds else None) if bad else benign(r, t, ip)
        yield int(bad), kind, logs


def campaign(r, t, ip, kind):
    """Hours of activity from one source. `held_out_*` were written before the slow checks were first run and must
    not be used to tune them. `floor_*` are slower than the checks can see, to show where they stop working."""
    def every(low, high, hours):       # event times with a random gap, in minutes
        x, out = t, []
        while x < t + hours * 3600:
            out.append(x); x += r.uniform(low, high) * 60
        return out
    words = "blue river stone cloud maple tiger lunar piano amber delta ocean vivid".split()
    syllable = lambda: r.choice("bdfgklmnprstvz") + r.choice("aeiou")
    if kind == "slow_tunnel":
        return [dns(x, ip, f"{r.choice(words)}{r.choice(words)}{r.randint(1, 99)}.news.example") for x in every(3, 12, 8)]
    if kind == "held_out_tunnel":      # pronounceable names, two levels deep, some repeated, normal browsing on top
        out = [dns(x, ip, f"{syllable()}{syllable()}{syllable()}.{r.choice(['img', 'eu', 'api'])}.parcel-status.example") for x in every(6, 16, 10)]
        return out + r.sample(out, len(out) // 10) + [dns(x, ip, f"www.site{r.randint(1, 9)}.example") for x in every(2, 20, 10)]
    if kind == "floor_tunnel":
        return [dns(x, ip, f"{r.choice(words)}{r.randint(1, 999)}.quiet.example") for x in every(20, 60, 24)]
    if kind == "slow_spray":
        return [logon(x, u, ip, False) for x, u in zip(every(10, 40, 12), r.sample(USERS, 40))]
    if kind == "held_out_spray":       # SSH over two hosts, several passwords per account, one account cracked
        users = r.sample(USERS, 12)
        out = [ssh(x, users[i % 12], ip, False, r.choice(["recon-db", "support-assistant"])) for i, x in enumerate(every(20, 70, 30))]
        return out + [ssh(t + 30 * 3600, users[0], ip, True, "recon-db")]
    if kind == "floor_spray":
        return [logon(x, u, ip, False) for x, u in zip(every(200, 300, 72), r.sample(USERS, 40))]
    if kind == "day_nat":              # shared address: most people get in, about one in ten gives up
        out = []
        for u in r.sample(USERS, r.randint(15, 40)):
            x = t + r.uniform(0, 9 * 3600)
            out += [logon(x + i * 20, u, ip, False) for i in range(r.randint(0, 3))] + ([logon(x + 90, u, ip, True)] if r.random() < .9 else [])
        return out
    if kind == "day_stale":            # a service keeps using an old password for a few accounts
        return [logon(x, u, ip, False) for u in r.sample(USERS, r.randint(1, 4)) for x in every(10, 20, 12)]
    if kind == "day_web":
        return [dns(x, ip, f"{r.choice(['www', 'mail', 'api', 'static', 'login'])}.site{r.randint(1, 9)}.example") for x in every(1, 10, 9)]
    if kind == "day_reverse":          # mail server looking up every sender
        return [dns(x, ip, f"{r.randint(1, 250)}.{r.randint(0, 250)}.0.203.in-addr.arpa") for x in every(1, 10, 9)]
    if kind in ("day_cdn_shared", "day_cdn_alone"):      # hashed asset names; the second is a site only one person visits
        near = [f"{ip.rsplit('.', 1)[0]}.{i}" for i in (251, 252, 253)] if kind == "day_cdn_shared" else []
        return [dns(x, a, f"{junk(r, 16, '0123456789abcdef')}.cdn.example") for a in [ip, *near] for x in every(1, 15, 9)]
    raise ValueError(kind)


SLOW_ATTACKS = ("slow_tunnel", "held_out_tunnel", "floor_tunnel", "slow_spray", "held_out_spray", "floor_spray")
SLOW_BENIGN = ("day_nat", "day_stale", "day_web", "day_reverse", "day_cdn_shared", "day_cdn_alone")


def scenarios(t=START + 3000):
    """Three multi-stage attacks for the demo, mixed with benign noise."""
    r = random.Random(3)
    net = [arp(t + 5 + i * 4, "10.20.1.66", "10.10.0.20", 2) for i in range(6)] + \
          [dns(t + 60 + i * 3, "10.20.1.66", f"{junk(r, 40)}.t.evil.example") for i in range(50)]
    ad = [logon(t + 10 + i * 5, u, "10.20.2.77", False) for i, u in enumerate(USERS[:18])] + \
         [logon(t + 110, "user18", "10.20.2.77", True)] + \
         [tgs(t + 130 + i * 3, "user18", "10.20.2.77", s) for i, s in enumerate(SPNS[:9])]
    h = "support-assistant"
    lin = [ssh(t + 20 + i * 4, "user05", "10.20.3.88", False, h) for i in range(9)] + \
          [ssh(t + 70, "user05", "10.20.3.88", True, h), sudo(t + 90, "user05", h, "/usr/bin/tee /etc/cron.d/sync"), cron(t + 92, "user05", h)]
    noise = [log for i in range(12) for log in benign(r, t, f"10.20.9.{10 + i}")[1]]
    return {"network": net, "windows_ad": ad, "linux": lin}, noise
