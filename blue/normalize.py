"""M05: turn vendor logs into one canonical event. One small parser per source.

DEP-02: exercise tags are cut from the line before parsing and stored in
Event.correlation. Detection code never reads correlation or raw_log.
"""
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone

RUN = re.compile(r"\s*X-Exercise-Run-ID=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})", re.I)
STAGE = re.compile(r"\s*X-Attack-Stage=(\d{1,3})", re.I)
TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


@dataclass
class Event:
    timestamp_utc: str
    src_ip: str | None
    dst_ip: str | None
    host_id: str | None
    user: str | None
    process: str | None
    mitre_hint: str | None
    raw_log: str
    source: str
    kind: str
    attrs: dict = field(default_factory=dict)
    correlation: dict = field(default_factory=dict)
    actor: str | None = None      # filled by attribute_actors

    @property
    def ts(self):
        return datetime.fromisoformat(self.timestamp_utc).timestamp()


class ParseError(ValueError):
    pass


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def fields(line):
    return {k: v.strip('"') for k, v in KV.findall(line)}


def fortigate(line):
    f = fields(line)
    if f.get("eventtime", "").isdigit():
        digits = f["eventtime"]                       # epoch; FortiOS 7.x uses nanoseconds (19 digits)
        scale = {19: 1e9, 16: 1e6, 13: 1e3}.get(len(digits), 1.0)
        when = datetime.fromtimestamp(int(digits) / scale, timezone.utc)
    else:                                             # older FortiOS: fall back to date/time/tz
        when = datetime.strptime(f"{f['date']} {f['time']} {f.get('tz', '+0000')}", "%Y-%m-%d %H:%M:%S %z")
    dns = f.get("subtype") == "dns"
    return dict(when=when, src_ip=f.get("srcip"), dst_ip=f.get("dstip"), host_id=f.get("devname"),
                kind="dns_query" if dns else f"net_{f.get('action', 'unknown')}",
                attrs={"qname": f["qname"].lower()} if dns else {})


CISCO = re.compile(r"^(\w{3} +\d+ \d{4} [\d:]{8}) UTC: (\S+) %([A-Z_]+)-(\d)-(\w+): (.*)$")
DAI = re.compile(r"(\d+) Invalid ARPs .*\(\[[0-9a-f.]+/([\d.]+)/[0-9a-f.]+/([\d.]+)", re.I)
ASA_DENY = re.compile(r"Deny \w+ src \w+:([\d.]+)/\d+ dst \w+:([\d.]+)/\d+")


def cisco(line):
    m = CISCO.match(line)
    when = datetime.strptime(m[1], "%b %d %Y %H:%M:%S").replace(tzinfo=timezone.utc)
    base = dict(when=when, host_id=m[2])
    if m[3] == "SW_DAI":
        d = DAI.search(m[6])
        return base | dict(src_ip=d[2], dst_ip=d[3], kind="arp_invalid", hint="T1557.002", attrs={"count": int(d[1])})
    d = ASA_DENY.search(m[6])
    return base | dict(src_ip=d[1], dst_ip=d[2], kind="net_deny")


WINDOWS = {4624: "auth_ok", 4625: "auth_fail", 4769: "kerberos_tgs", 4688: "process_start"}


WINEVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def windows(line):
    """Accept the real Windows event XML (one <Event> per line, as Get-WinEvent .ToXml()
    or `wevtutil ... /f:xml` produce) and the simulator's JSON. Same fields downstream."""
    line = line.lstrip()
    if line.startswith("<"):
        e = ET.fromstring(line)
        system = e.find(f"{WINEVENT_NS}System")
        when = system.find(f"{WINEVENT_NS}TimeCreated").get("SystemTime")
        return windows_event(int(system.findtext(f"{WINEVENT_NS}EventID")), system.findtext(f"{WINEVENT_NS}Computer"), when,
                             {d.get("Name"): (d.text or "") for d in e.findall(f"{WINEVENT_NS}EventData/{WINEVENT_NS}Data")})
    e = json.loads(line)
    return windows_event(int(e["EventID"]), e["Computer"], e["TimeCreated"], e["EventData"])


def windows_event(event_id, computer, when, data):
    user = (data.get("TargetUserName") if event_id != 4688 else data.get("SubjectUserName")) or ""
    ip = (data.get("IpAddress") or "").removeprefix("::ffff:")
    # Windows stamps 100-ns precision (7+ fractional digits); fromisoformat wants at most 6.
    moment = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", when))
    attrs = {}
    if event_id == 4769:
        attrs = {"spn": data["ServiceName"], "rc4": data["TicketEncryptionType"].lower() == "0x17"}
    return dict(when=moment, src_ip=ip if ip not in ("", "-") else None,
                host_id=computer.split(".")[0].lower(), user=user.split("@")[0].lower() or None,
                process=data.get("NewProcessName"), kind=WINDOWS[event_id], attrs=attrs)


SYSLOG = re.compile(r"^(\S+) (\S+) (\w+)(?:\[\d+\])?: (.*)$")
SSH = re.compile(r"^(Failed|Accepted) \w+ for (?:invalid user )?(\S+) from ([\d.]+)")
SUDO = re.compile(r"^\s*(\S+) : .*COMMAND=(.*)$")
AUDIT = re.compile(r"msg=audit\((\d+\.\d+):\d+\)")


def linux(line):
    if "msg=audit(" in line:
        f = fields(line)
        persist = f.get("key") == "cron_persist"
        return dict(when=datetime.fromtimestamp(float(AUDIT.search(line)[1]), timezone.utc), host_id=f["node"],
                    user=f.get("AUID"), process=f.get("comm"), kind="cron_write" if persist else "audit_other",
                    hint="T1053.003" if persist else None)
    m = SYSLOG.match(line)
    base = dict(when=datetime.fromisoformat(m[1]), host_id=m[2].split(".")[0], process=m[3])
    if m[3] == "sudo":
        s = SUDO.match(m[4])
        return base | dict(user=s[1], kind="sudo", attrs={"command": s[2]})
    s = SSH.match(m[4])
    return base | dict(user=s[2], src_ip=s[3], kind="auth_ok" if s[1] == "Accepted" else "auth_fail")


def suricata(line):
    """One EVE JSON record. Types with no detection value here (stats, tls, mdns...) are rejected."""
    e = json.loads(line)
    base = dict(when=datetime.fromisoformat(e["timestamp"]), src_ip=e["src_ip"], dst_ip=e["dest_ip"], host_id=e.get("host") or "suricata")
    if e["event_type"] == "alert":
        a = e["alert"]
        # Rule authors may tag a technique. EVE metadata values are lists: ["T1071_004"].
        tag = (a.get("metadata", {}).get("mitre_technique_id") or [""])[0].replace("_", ".")
        return base | dict(kind="ids_alert", hint=tag if TECHNIQUE.fullmatch(tag) else None,
                           attrs={"signature": str(a["signature"]), "sid": int(a["signature_id"]), "severity": int(a["severity"])})
    if e["event_type"] == "dns":
        d = e["dns"]
        if d["type"] not in ("query", "request"):       # Suricata 7 / 8 names; answers would double count
            raise ValueError("DNS answer")
        name = d.get("rrname") or d["queries"][0]["rrname"]
        return base | dict(kind="dns_query", attrs={"qname": name.lower()})
    if e["event_type"] == "flow":
        return base | dict(kind="net_flow", attrs={"port": e.get("dest_port"), "proto": e.get("proto")})
    raise ValueError("unused event type")


PARSERS = {"suricata": suricata, "fortigate": fortigate, "cisco": cisco, "windows": windows, "linux": linux}


def normalize(source, raw):
    if source not in PARSERS:
        raise ParseError(f"unknown source {source!r}")
    run, stage = RUN.search(raw), STAGE.search(raw)
    clean = STAGE.sub("", RUN.sub("", raw)).strip()
    try:
        p = PARSERS[source](clean)
        if p["when"].tzinfo is None:
            raise ValueError("no time zone")
        when = iso(p["when"])
    except (KeyError, IndexError, TypeError, ValueError, AttributeError, ET.ParseError) as error:
        raise ParseError(f"{source}: unsupported or malformed log ({type(error).__name__})") from error
    return Event(when, p.get("src_ip"), p.get("dst_ip"), p.get("host_id"), p.get("user"), p.get("process"),
                 p.get("hint"), raw, source, p["kind"], p.get("attrs", {}),
                 {"exercise_run_id": run[1].lower() if run else None, "attack_stage": int(stage[1]) if stage else None})


def attribute_actors(events):
    """Sort by event time (tolerates late arrival) and tie host-only activity to
    the address that opened the user's most recent session on that host."""
    sessions = {}
    ordered = sorted(events, key=lambda e: e.ts)
    for e in ordered:
        if e.kind == "auth_ok" and e.src_ip:
            sessions[e.host_id, e.user] = e.src_ip
        e.actor = e.src_ip or sessions.get((e.host_id, e.user)) or f"host:{e.host_id}"
    return ordered
