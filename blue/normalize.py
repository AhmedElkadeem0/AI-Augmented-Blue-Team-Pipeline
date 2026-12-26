"""M05: turn vendor logs into one canonical event. One small parser per source.

DEP-02: exercise tags are cut from the line before parsing and stored in
Event.correlation. Detection code never reads correlation or raw_log.
"""
import html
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


SECURITY, SYSMON, SERVICES = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon", "Service Control Manager"
POWERSHELL, KEPT = "Microsoft-Windows-PowerShell", 2000
# Event IDs repeat between providers, so both are needed. Sysmon IDs need Sysmon; 4688 needs command-line auditing switched on.
WINDOWS = {(SECURITY, 4624): "auth_ok", (SECURITY, 4625): "auth_fail", (SECURITY, 4769): "kerberos_tgs",
           (SECURITY, 4688): "process_start", (SYSMON, 1): "process_start",
           (SECURITY, 4657): "registry_run", (SYSMON, 13): "registry_run",
           (SYSMON, 19): "wmi_persist", (SYSMON, 20): "wmi_persist", (SYSMON, 21): "wmi_persist",
           (SECURITY, 4698): "task_create", (SECURITY, 4697): "service_install", (SERVICES, 7045): "service_install",
           (POWERSHELL, 4104): "script"}
# Changes that let code run again later. All are also made by honest administrators and installers.
PERSISTENCE = {"cron_write": ("T1053.003", "cron"), "systemd_write": ("T1543.002", "a systemd unit"), "registry_run": ("T1547.001", "a Registry autostart key"),
               "wmi_persist": ("T1546.003", "a WMI event subscription"), "task_create": ("T1053.005", "a scheduled task"), "service_install": ("T1543.003", "a Windows service")}
AUTOSTART = re.compile(r"\\currentversion\\(run|runonce|policies\\explorer\\run)(\\|$)|\\winlogon(\\(shell|userinit))?$|\\image file execution options\\", re.I)
SERVICE_IMAGE = re.compile(r"\\services\\[^\\]+\\imagepath$", re.I)
# Folders any user can write to. Installed software does not start from here.
WRITABLE = (r"\\users\\public\\|\\windows\\temp\\|\\appdata\\local\\temp\\|\\programdata\\[^\\]+\.(exe|dll|bat|ps1|vbs|js)\b|%(temp|tmp|public)%"
            r"|(?<![\w\\])[a-z]:\\(temp|tmp|perflogs)\\")
ENCODED = r"\s[-/]e(c|n|nc|nco\w*)?\s+[a-z0-9+/=]{16,}"
# Ways to start code that honest tasks and services have little use for. An ordinary `powershell -File` or `cmd /c` task is not here.
TRICK = ENCODED + r"|\bmshta(\.exe)?\s|downloadstring|downloadfile|invoke-expression|\biex\b|frombase64string|\bscrobj\b|javascript:|[-/]urlcache|\\\\\.\\pipe\\|\\(admin|c)\$\\"
# A service must answer Windows, which a command interpreter cannot do. Attack tools use one anyway, to run a single command as SYSTEM.
INTERPRETER = r"\b(cmd|powershell|pwsh|mshta|wscript|cscript|regsvr32)(\.exe)?(?![\w.\\])|%comspec%"
ODD_STARTS = [(why, kinds, re.compile(p, re.I)) for why, kinds, p in (
    ("starts a program from a folder that any user can write to", None, WRITABLE),
    ("starts code in a way that honest software seldom uses", None, TRICK),
    ("starts a command interpreter, which is not a real service", {"service_install"}, r"^\s*([a-z]:\\[^/]*\\|%\w+%\\[^/]*\\|\\\S*\\)?(" + INTERPRETER + ")"),
    ("belongs to a tool that runs commands on other machines", {"service_install"}, r"\b(psexesvc|remcomsvc|paexec|csexecsvc|winexesvc)"))]


def odd_start(kind, value):
    """Why the program that a task, service or autostart entry runs is suspicious, or None."""
    plain = re.sub(r"[\^\"']", "", value)
    return next((why for why, kinds, p in ODD_STARTS if (not kinds or kind in kinds) and p.search(plain)), None)


def task_action(content):
    """The programs a scheduled task starts. Its XML also holds free text and settings, which say nothing about that."""
    found = re.findall(r"<(?:Command|Arguments)>([^<]*)", content)
    return html.unescape(" ".join(found)) if found else content


# Command lines with few honest uses, each with its technique. The parts must follow each other on one line.
# Compared after removing ^ and quotes, which cmd.exe ignores.
COMMANDS = [(technique, [re.compile(p, re.I) for p in parts]) for technique, *parts in (
    ("T1053.005", r"\bschtasks(\.exe)?\b", r"\s/tr\s", WRITABLE + "|" + TRICK),
    ("T1053.005", r"\bschtasks(\.exe)?\b", r"\s/create\b", r"\s/s\s"),
    ("T1053.005", r"\bschtasks(\.exe)?\b", r"\s/s\s", r"\s/create\b"),
    ("T1053.005", r"\bnew-scheduledtaskaction\b", WRITABLE + "|" + TRICK),
    ("T1543.003", r"\bsc(\.exe)?\s+(\\\\\S+\s+)?(create|config)\b", r"\bbinpath\s*=", WRITABLE + "|" + TRICK + "|" + INTERPRETER),
    ("T1543.003", r"\bsc(\.exe)?\s+\\\\\S+\s+create\b"),
    ("T1543.003", r"\bnew-service\b", r"\s-b\w*\s", WRITABLE + "|" + TRICK + "|" + INTERPRETER),
    ("T1059.001", r"\b(powershell|pwsh)(\.exe)?\b", ENCODED),
    ("T1059.001", r"\b(powershell|pwsh)(\.exe)?\b", r"downloadstring|downloadfile|invoke-expression|\biex\b"),
    ("T1003.001", r"comsvcs(\.dll)?\W+(minidump|#\+?24)"),
    ("T1003.001", r"\blsass\b", r"\.dmp"),
    ("T1003.001", r"procdump", r"\blsass\b"),
    ("T1490", r"\bvssadmin(\.exe)?\s+delete\s+shadows|\bwmic(\.exe)?\s+shadowcopy\s+delete"),
    ("T1490", r"\bbcdedit\b", r"recoveryenabled\s+no"),
    ("T1047", r"\bwmic(\.exe)?\b", r"\bprocess\s+call\s+create"),
    ("T1105", r"\bcertutil(\.exe)?\b", r"[-/]urlcache"),
    ("T1105", r"\bbitsadmin(\.exe)?\b", r"/transfer"),
    ("T1136.001", r"\bnet1?(\.exe)?\s+user\b", r"\s/add\b"))]


def in_order(line, parts):
    """The last match if every part is found after the one before it. One pass: joining the parts with .* would let a long hostile line take minutes."""
    at, m = 0, None
    for p in parts:
        if not (m := p.search(line, at)):
            return None
        at = m.end()
    return m


def command_hint(text):
    """(technique, the words that gave it away) or (None, None)."""
    lines = text.split("\n")
    return next(((t, m[0][:200]) for t, parts in COMMANDS for line in lines if (m := in_order(line, parts))), (None, None))


RUNS_TEXT = r"\b(iex|invoke-expression)\b"
FETCH_OR_RUN = re.compile(RUNS_TEXT + r"|\b(downloadstring|downloaddata|downloadfile|invoke-webrequest|iwr|invoke-restmethod|irm)\b", re.I)
# PowerShell writes down the code it is about to run (event 4104), already decoded. Every part of an entry must be in the same piece of code.
# Compared after removing quotes, backticks and joined strings, which are used to hide words.
SCRIPTS = [(technique, [re.compile(p, re.I) for p in parts]) for technique, *parts in (
    ("T1003.001", r"minidumpwritedump|invoke-mimikatz|\bsekurlsa\b|out-minidump"),
    ("T1558.003", r"invoke-kerberoast|kerberosrequestorsecuritytoken"),
    ("T1110.003", r"invoke-(domain)?passwordspray"),
    ("T1562.001", r"amsiinitfailed|amsiscanbuffer|amsiutils"),
    ("T1562.001", r"set-mppreference\b[^\n;|]{0,200}-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)[\s:]+(\$true|1)\b"),
    ("T1490", r"win32_shadowcopy", r"\.delete\(|remove-wmiobject|remove-ciminstance"),
    ("T1546.003", r"__eventfilter|__filtertoconsumerbinding", r"set-wmiinstance|new-ciminstance|\.put\("),
    ("T1047", r"win32_process\b", r"invoke-wmimethod|invoke-cimmethod|\[wmiclass\]", r"\bcreate\b"),
    ("T1136.001", r"\bnew-localuser\s+[-$\w]"),
    ("T1059.001", r"assembly\]::load\(", r"frombase64string"),
    ("T1059.001", r"\bvirtualalloc", r"createthread|createremotethread|getdelegateforfunctionpointer|writeprocessmemory"),
    ("T1059.001", r"net\.sockets\.tcpclient", RUNS_TEXT))]
RAN = {"process_start", "script"}      # kinds whose hint means that code typical of an attack was run


def runs_download(text, close=300):
    """The place where code is downloaded and run at once: the two words stand close together, in either order. One pass."""
    before = None
    for m in FETCH_OR_RUN.finditer(text):
        if before and bool(m[1]) != bool(before[1]) and m.start() - before.end() <= close:
            return text[before.start():m.end()]
        before = m
    return None


def script_hint(text):
    """(technique, the words that gave it away) or (None, None)."""
    plain = re.sub(r"[\"']\s*\+\s*[\"']|[`^\"']", "", text)
    for technique, parts in SCRIPTS:
        found = [p.search(plain) for p in parts]
        if all(found):
            return technique, found[0][0][:200]
    if proof := runs_download(plain):
        return "T1059.001", proof[:200]
    return command_hint(plain)


WINEVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def windows(line):
    """Accept the real Windows event XML (one <Event> per line, as Get-WinEvent .ToXml()
    or `wevtutil ... /f:xml` produce) and the simulator's JSON. Same fields downstream."""
    line = line.lstrip()
    if line.startswith("<"):
        e = ET.fromstring(line)
        system = e.find(f"{WINEVENT_NS}System")
        when = system.find(f"{WINEVENT_NS}TimeCreated").get("SystemTime")
        provider = system.find(f"{WINEVENT_NS}Provider")
        return windows_event(int(system.findtext(f"{WINEVENT_NS}EventID")), system.findtext(f"{WINEVENT_NS}Computer"), when,
                             {d.get("Name"): (d.text or "") for d in e.findall(f"{WINEVENT_NS}EventData/{WINEVENT_NS}Data")},
                             SECURITY if provider is None else provider.get("Name"))
    e = json.loads(line)
    return windows_event(int(e["EventID"]), e["Computer"], e["TimeCreated"], e["EventData"], e.get("Provider", SECURITY))


def windows_event(event_id, computer, when, data, provider):
    kind = WINDOWS[provider, event_id]
    who = "User" if provider == SYSMON else "TargetUserName" if kind in ("auth_ok", "auth_fail", "kerberos_tgs") else "SubjectUserName"
    user = (data.get(who) or "").split("\\")[-1]
    ip = (data.get("IpAddress") or "").removeprefix("::ffff:")
    # Windows stamps 100-ns precision (7+ fractional digits); fromisoformat wants at most 6.
    moment = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", when))
    attrs, hint = {}, PERSISTENCE.get(kind, (None,))[0]
    if kind == "process_start":
        command = data.get("CommandLine") or ""
        plain = re.sub(r"[\^\"']", "", command)
        hint, proof = command_hint(plain)
        parent, image = (data.get("ParentImage") or data.get("ParentProcessName") or "").lower(), data.get("NewProcessName") or data.get("Image") or ""
        if not hint and parent.endswith("\\services.exe") and odd_start("service_install", image):
            hint, proof = "T1543.003", image      # Windows itself starts services, so this command is one
        attrs = {"command": command[:2000]} | ({"proof": proof} if hint else {})
    elif kind == "script":
        text = data["ScriptBlockText"]
        hint, proof = script_hint(text)
        attrs = {"path": data.get("Path") or "", "size": len(text)} | ({"proof": proof} if hint else {})
    elif kind == "registry_run":
        key = data.get("TargetObject") or f"{data['ObjectName']}\\{data.get('ObjectValueName', '')}"
        attrs = {"key": key, "value": (data.get("Details") or data.get("NewValue") or "")[:2000]}
        if SERVICE_IMAGE.search(key) and odd_start("service_install", attrs["value"]):
            kind, hint = "service_install", PERSISTENCE["service_install"][0]      # only the odd ones: Windows changes these keys often
        elif not AUTOSTART.search(key):
            kind, hint = "registry_other", None
    elif kind in ("wmi_persist", "task_create", "service_install"):
        attrs = {"name": data.get("Name") or data.get("TaskName") or data.get("ServiceName") or data.get("Consumer") or "",
                 "value": (data.get("Destination") or data.get("Query") or task_action(data.get("TaskContent") or "") or data.get("ServiceFileName") or data.get("ImagePath") or "")[:8000]}
        if kind == "task_create":
            attrs["proof"] = "Command"      # the analyst should see this part of the long record
    elif kind == "kerberos_tgs":
        attrs = {"spn": data["ServiceName"], "rc4": data["TicketEncryptionType"].lower() == "0x17"}
    return dict(when=moment, src_ip=ip if ip not in ("", "-") else None,
                host_id=computer.split(".")[0].lower(), user=user.split("@")[0].lower() or None,
                process=data.get("NewProcessName") or data.get("Image") or data.get("ProcessName"), kind=kind, hint=hint, attrs=attrs)


SYSLOG = re.compile(r"^(\S+) (\S+) (\w+)(?:\[\d+\])?: (.*)$")
SSH = re.compile(r"^(Failed|Accepted) \w+ for (?:invalid user )?(\S+) from ([\d.]+)")
SUDO = re.compile(r"^\s*(\S+) : (.*?)\bUSER=(\S+) ;.*?COMMAND=(.*)$")
REFUSED = re.compile(r"NOT in sudoers|command not allowed|incorrect password|password is required|not allowed to")
SH = r"(\S*/)?(ba|da|z|k|c)?sh(?=\s|$)"
# Ways to turn one permitted sudo command into a root shell, and ways to leave one behind. Compared after removing quotes.
# A plain `sudo bash` is not here: administrators do it all day, and it needs full sudo rights already.
ROOT_TRICKS = [(technique, re.compile(pattern)) for technique, pattern in (
    ("T1548.001", r"^\S*/chmod\s(.*\s)?([ugoa]*u[ugoa]*[+=][rwxXt]*s|a?\+[rwxXt]*s|0*[4-7][0-7]{3})(\s|,|$)"),
    ("T1548.001", r"^\S*/install\s(.*\s)?(-m\s*|--mode[= ])(0*[4-7][0-7]{3}|u[+=][rwxXt]*s)"),
    ("T1548.003", r"^\S*/find\s.*-(exec|execdir|ok|okdir)\s+" + SH),
    ("T1548.003", r"^\S*/(vim?|vim\.\w+|nvim|view|less|more|man|ed|ex|nano|gdb|ftp|mysql|psql|sqlite3)\s.*!\s*" + SH),
    ("T1548.003", r"^\S*/[gmn]?awk\s.*\bsystem\s*\("),
    ("T1548.003", r"^\S*/(python|perl|ruby|lua|node|php)[\d.]*\s.*(-[cer]|--eval)\s*.*(\bexec|\bsystem|\bspawn|\bpty\b)"),
    ("T1548.003", r"^\S*/(env|nice|ionice|nohup|timeout|stdbuf|setsid|strace|time|xargs|flock|unshare|nsenter|chroot)\s(.*\s)?" + SH + r"(\s+-[ip])?$"),
    ("T1548.003", r"^\S*/tar\s.*--(checkpoint-action|to-command|use-compress-program)[= ].*" + SH),
    ("T1548.003", r"^\S*/apt(-get)?\s.*Pre-Invoke"),
    ("T1548.003", r"^(/tmp|/var/tmp|/dev/shm)/"))]
AUDIT = re.compile(r"msg=audit\(((\d+\.\d+):\d+)\)")
AUDIT_KEYS = {"cron_persist": "cron_write", "systemd_persist": "systemd_write", "outbound": "connect",
              "setuid_bit": "setuid_bit", "sudoers_write": "sudoers_write"}
PRIVILEGE = {"setuid_bit": "T1548.001", "sudoers_write": "T1548.003"}


def linux(line):
    if "msg=audit(" in line:
        f, stamp = fields(line), AUDIT.search(line)
        base = dict(when=datetime.fromtimestamp(float(stamp[2]), timezone.utc), host_id=f["node"])
        if f.get("type") == "SOCKADDR":      # the address half of a connect call; attribute_actors joins the two halves
            if f.get("saddr_fam") != "inet":
                raise ValueError("not an IPv4 address")
            return base | dict(dst_ip=f["laddr"], kind="connect_address", attrs={"audit_id": stamp[1], "port": int(f["lport"])})
        if f.get("type") == "PATH":          # the file name of a setuid change; joined the same way
            return base | dict(kind="audit_path", attrs={"audit_id": stamp[1], "path": f["name"]})
        kind = AUDIT_KEYS.get(f.get("key"), "audit_other") if f.get("type") == "SYSCALL" else "audit_other"
        if (kind in PERSISTENCE or kind == "sudoers_write") and f.get("SYSCALL", "").startswith("unlink"):
            kind = "audit_other"             # removing a job is not persistence
        return base | dict(user=f.get("AUID"), process=f.get("comm"), kind=kind, hint=PRIVILEGE.get(kind) or PERSISTENCE.get(kind, (None,))[0],
                           attrs={"audit_id": stamp[1]} if kind in ("connect", "setuid_bit") else {})
    m = SYSLOG.match(line)
    base = dict(when=datetime.fromisoformat(m[1]), host_id=m[2].split(".")[0], process=m[3])
    if m[3] == "sudo":
        s = SUDO.match(m[4])
        if REFUSED.search(s[2]):
            return base | dict(user=s[1], kind="sudo_refused", attrs={"command": s[4]})
        plain = re.sub(r"[\\\"']", "", s[4])
        hint = next((t for t, p in ROOT_TRICKS if p.search(plain)), None) if s[3] == "root" else None
        return base | dict(user=s[1], kind="sudo", hint=hint, attrs={"command": s[4]})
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
    if p["kind"] == "script" and not p.get("hint"):
        raw = raw[:KEPT]      # scripts are long and nearly all are harmless
    return Event(when, p.get("src_ip"), p.get("dst_ip"), p.get("host_id"), p.get("user"), p.get("process"),
                 p.get("hint"), raw, source, p["kind"], p.get("attrs", {}),
                 {"exercise_run_id": run[1].lower() if run else None, "attack_stage": int(stage[1]) if stage else None})


def attribute_actors(events):
    """Sort by event time (tolerates late arrival) and tie host-only activity to
    the address that opened the user's most recent session on that host."""
    sessions = {}
    ordered = sorted(events, key=lambda e: e.ts)
    calls = {(e.host_id, e.attrs["audit_id"]): e for e in ordered if e.kind in ("connect", "setuid_bit")}
    for e in ordered:
        if e.kind == "audit_path" and (call := calls.get((e.host_id, e.attrs["audit_id"]))) and call.kind == "setuid_bit":
            e.kind, e.user = "setuid_path", call.user
        if e.kind == "connect_address" and (call := calls.get((e.host_id, e.attrs["audit_id"]))):
            call.dst_ip, call.attrs["port"], e.user = e.dst_ip, e.attrs["port"], call.user
    for e in ordered:
        if e.kind == "auth_ok" and e.src_ip:
            sessions[e.host_id, e.user] = e.src_ip
        e.actor = e.src_ip or sessions.get((e.host_id, e.user)) or f"host:{e.host_id}"
    return ordered
