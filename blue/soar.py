"""M07: vendor-neutral containment behind a safety gate.

Most actions are simulated: `execute` records them and returns the vendor calls it WOULD make. An action on a machine
listed in BLUE_RESPONDERS is carried out there for real (see responder.py) and says "enforced". It always needs a person.
"""
import hashlib
import ipaddress
import json
import re
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

LAB = [ipaddress.ip_network("10.10.0.0/24"), ipaddress.ip_network("10.20.0.0/16"),
       ipaddress.ip_network("192.168.56.0/24")]      # the last one is the real VirtualBox lab
PROTECTED = {"10.10.0.1": "gateway", "10.10.0.2": "DNS resolver", "10.10.0.5": "domain controller",
             "10.10.0.50": "SIEM", "10.10.0.51": "GRC server",
             "192.168.56.1": "lab host and SIEM", "192.168.56.10": "lab firewall"}
PROTECTED_USERS = {"administrator", "krbtgt", "root"}
USER = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")      # nothing a shell or PowerShell could interpret

IN_FORCE = {"simulated", "enforced"}
MINUTES = 60      # how long a real action lasts unless the analyst chooses otherwise


@dataclass
class Action:
    intent: str                    # block_ip | disable_user | isolate_host
    target: str
    status: str = "proposed"       # simulated | enforced | expired | pending_approval | refused | rejected | released
    gate_reason: str = ""
    approved_by: str | None = None
    vendor_calls: list = field(default_factory=list)
    address: str | None = None     # isolate_host only: the inventory address of the target
    released_by: str | None = None
    release_reason: str = ""
    release_calls: list = field(default_factory=list)
    released_at_event: float | None = None      # log time of the newest evidence when it was released
    device: str | None = None      # the asset on which this is carried out for real, or None if it is simulated
    expires_at: float | None = None
    confirmed_at: float | None = None      # when the machine last showed that the action is in force
    packets: int = 0               # packets the machine has stopped because of it
    device_problem: str = ""
    os: str | None = None          # of the machine whose own firewall is changed; None if unknown


def siem_for(address):
    """An isolated host may still reach the SIEM, so that its logs keep arriving."""
    siems = [ip for ip, role in PROTECTED.items() if "SIEM" in role]
    near = [ip for ip in siems for net in LAB if ipaddress.ip_address(ip) in net and ipaddress.ip_address(address) in net]
    return ipaddress.ip_address((near or siems)[0])


# Each driver returns the calls that apply an action or, with undo=True, the calls that take the same action back.
def fortigate(a, undo=False):
    if a.intent == "isolate_host":
        return [f'POST /api/v2/monitor/user/banned/clear_users {{"ip_addresses":["{a.address}"]}}' if undo else
                f'POST /api/v2/monitor/user/banned/add_users {{"ip_addresses":["{a.address}"],"expiry":0}}']
    if a.intent == "block_ip":
        name = f"blue-{a.target}"
        if undo:        # the group first: an address still in use cannot be deleted
            return [f"DELETE /api/v2/cmdb/firewall/addrgrp/BLUE_BLOCKED/member/{name}", f"DELETE /api/v2/cmdb/firewall/address/{name}"]
        return [f'POST /api/v2/cmdb/firewall/address {{"name":"{name}","subnet":"{a.target}/32"}}',
                f'POST /api/v2/cmdb/firewall/addrgrp/BLUE_BLOCKED/member {{"name":"{name}"}}']


def cisco_asa(a, undo=False):
    if a.intent in ("block_ip", "isolate_host"):
        return [f"{'no ' if undo else ''}shun {a.address or a.target}"]


def linux(a, undo=False):
    if a.intent == "isolate_host":
        siem = siem_for(a.address)
        rules = [("INPUT", 1, f"-s {siem} -j ACCEPT"), ("INPUT", 2, "! -i lo -j DROP"),
                 ("OUTPUT", 1, f"-d {siem} -j ACCEPT"), ("OUTPUT", 2, "! -o lo -j DROP")]
        return [f"on {a.address}: iptables " + (f"-D {chain} {rule}" if undo else f"-I {chain} {n} {rule}") for chain, n, rule in rules]
    if a.intent == "block_ip":
        return [f"iptables {'-D' if undo else '-I'} INPUT -s {a.target} -j DROP"]


def windows(a, undo=False):
    if a.intent == "isolate_host":      # a block rule beats every allow rule, so the SIEM is left out of its range
        siem = siem_for(a.address)
        others = f"0.0.0.0-{siem - 1},{siem + 1}-255.255.255.255"
        return [f"on {a.address}: " + (f"Remove-NetFirewallRule -DisplayName blue-isolate-{way}" if undo else
                f"New-NetFirewallRule -DisplayName blue-isolate-{way} -Direction {way} -RemoteAddress {others} -Action Block")
                for way in ("Inbound", "Outbound")]
    if a.intent == "block_ip":
        return [f"Remove-NetFirewallRule -DisplayName blue-{a.target}" if undo else
                f"New-NetFirewallRule -DisplayName blue-{a.target} -Direction Inbound -RemoteAddress {a.target} -Action Block"]
    if a.intent == "disable_user":
        return [f"{'Enable' if undo else 'Disable'}-ADAccount -Identity {a.target}"]


DRIVERS = {"fortigate": fortigate, "cisco_asa": cisco_asa, "linux": linux, "windows": windows}
SYSTEMS = {"linux", "windows"}


def calls_for(a, undo=False):
    """Network devices always, and the host commands for the machine's system. If that is unknown, both kinds.
    Accounts live in Active Directory, whatever system was attacked."""
    fits = lambda name: name not in SYSTEMS or a.os in (None, name) or a.intent == "disable_user"
    return [f"{name}: {call}" for name, driver in DRIVERS.items() if fits(name) for call in driver(a, undo) or []]


class Audit:
    """Append-only log in which each entry carries the hash of the one before it."""
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = self.path.read_text().splitlines() if self.path.exists() else []
        self.last = json.loads(lines[-1])["hash"] if lines else "0" * 64

    def write(self, what, **details):
        entry = {"at": datetime.now(timezone.utc).isoformat(), "what": what, **details, "previous": self.last}
        entry["hash"] = self.last = self.digest(entry)
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    @staticmethod
    def digest(entry):
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def read(self, find="", people=False, limit=100):
        """The newest entries first, with their line numbers. `people` leaves out what Blue did by itself."""
        lines, words, found, total = self.path.read_text().splitlines() if self.path.exists() else [], find.lower().split(), [], 0
        for n in range(len(lines), 0, -1):
            entry = json.loads(lines[n - 1])
            text = " ".join(str(v) for k, v in entry.items() if k not in ("hash", "previous")).lower()
            if people and entry.get("analyst") in (None, "re-test") or not all(w in text for w in words):
                continue
            total += 1
            if len(found) < limit:
                found.append({"n": n, **entry})
        return {"entries": found, "matching": total, "total": len(lines)}

    def verify(self):
        previous = "0" * 64
        for line in self.path.read_text().splitlines() if self.path.exists() else []:
            entry = json.loads(line)
            if entry["previous"] != previous or self.digest(entry) != entry["hash"]:
                return False
            previous = entry["hash"]
        return True


class Soar:
    def __init__(self, audit, auto_confidence=0.9, devices=None):
        self.devices = devices or {}
        self.audit, self.auto_confidence = audit, auto_confidence
        self.enforced = set()
        self.released = set()      # targets a person set free: only a person may act on them again

    def refuse_reason(self, a):
        """Hard limits. Human approval cannot override these."""
        if a.intent == "disable_user":
            if not USER.fullmatch(a.target):
                return "account name has unsafe characters"
            return "protected account" if a.target in PROTECTED_USERS else None
        address = a.address if a.intent == "isolate_host" else a.target
        if address is None:
            return "the host is not in the asset inventory"
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return "not an IP address"
        if not any(ip in net for net in LAB):
            return "outside the lab networks"
        return f"protected infrastructure: {PROTECTED[address]}" if address in PROTECTED else None

    def device_for(self, a, asset):
        """The real machine this action is carried out on. A source address is blocked on the machine it attacked."""
        name = asset and asset["asset_id"]
        device = self.devices.get(name)
        if not device or a.intent == "isolate_host" and a.address != device.host or a.intent not in ("block_ip", "isolate_host"):
            return None
        return name

    def submit(self, a, asset, label, confidence, explanation, assets_by_ip):
        refused = self.refuse_reason(a)
        a.device = self.device_for(a, asset)
        waits = [why for bad, why in (
            (label != "malicious", "the detection is uncertain"),
            (confidence < self.auto_confidence, f"confidence {confidence:.2f} is below {self.auto_confidence}"),
            (not explanation.get("evidence"), "no evidence is attached"),
            (asset is None, "the affected asset is unknown"),
            (asset is not None and asset["criticality_tier"] <= 2, f"{asset and asset['asset_id']} is a Tier {asset and asset['criticality_tier']} asset"),
            (a.intent == "disable_user", "disabling an account is high impact"),
            (a.intent == "isolate_host", "isolating a host can cause an outage"),
            (a.device is not None, "it changes a real machine"),
            ((a.intent, a.target) in self.released, "a person released it earlier"),
            (a.target in assets_by_ip, "the source address belongs to a company asset")) if bad]
        if refused:
            a.status, a.gate_reason = "refused", refused
        elif waits:
            a.status, a.gate_reason = "pending_approval", "Needs a person: " + "; ".join(waits) + "."
        else:
            a.gate_reason = f"Automatic: Tier {asset['criticality_tier']} asset, confidence {confidence:.2f}, evidence attached."
            self.execute(a)
        self.audit.write("gate", intent=a.intent, target=a.target, status=a.status, reason=a.gate_reason, explanation=explanation.get("reasoning"))
        return a

    def execute(self, a, minutes=MINUTES):
        if why := self.refuse_reason(a):
            raise PermissionError(why)
        if a.device:
            if a.device not in self.devices:
                raise ValueError(f"no connection to {a.device} is configured")
            command, left = self.devices[a.device].apply(a, minutes)
            a.vendor_calls, a.status, a.device_problem = [f"{a.device}: blue-contain {command}"], "enforced", ""
            a.confirmed_at = time.time()
            a.expires_at = a.confirmed_at + left
            self.enforced.add((a.intent, a.target))
            self.released.discard((a.intent, a.target))
            return
        a.vendor_calls = calls_for(a)
        self.enforced.add((a.intent, a.target))
        self.released.discard((a.intent, a.target))
        a.status = "simulated"

    def preview(self, a, system=None):
        """What approval would run. "{minutes}" stands for the time the analyst chooses."""
        if a.device:
            return [f"{a.device}: blue-contain {self.devices[a.device].command(a, '{minutes}')}"] if a.device in self.devices else []
        return calls_for(replace(a, os=a.os or system))

    def decide(self, a, approve, analyst, reason, minutes=MINUTES):
        if a.status != "pending_approval":
            raise ValueError(f"action is {a.status}, not pending")
        if not reason.strip():
            raise ValueError("a reason is required")
        if approve and a.device:       # on record before the machine changes, in case the answer never comes
            self.audit.write("device_change", intent=a.intent, target=a.target, device=a.device, minutes=minutes, analyst=analyst)
        if approve:
            try:
                self.execute(a, minutes)
            except ValueError as error:
                self.audit.write("device_failed", intent=a.intent, target=a.target, device=a.device, error=str(error))
                raise
            a.approved_by = analyst
        else:
            a.status = "rejected"
        self.audit.write("human_decision", intent=a.intent, target=a.target, approved=approve, analyst=analyst, reason=reason)

    def release(self, actions, analyst, reason):
        """Take one enforced action back. `actions` are all records of it: the device holds one block, however many incidents asked."""
        first = actions[0]
        if any(a.status not in IN_FORCE for a in actions):
            raise ValueError(f"action is {first.status}, not in force")
        if not reason.strip():
            raise ValueError("a reason is required")
        if first.device:
            if first.device not in self.devices:
                raise ValueError(f"no connection to {first.device} is configured")
            calls = [f"{first.device}: blue-contain {self.devices[first.device].undo(first)}"]
        else:
            calls = list(dict.fromkeys(call for a in actions for call in calls_for(a, undo=True)))      # incidents may have changed different systems
        for a in actions:
            a.status, a.released_by, a.release_reason, a.release_calls = "released", analyst, reason, list(calls)
        self.enforced.discard((first.intent, first.target))
        self.released.add((first.intent, first.target))
        self.audit.write("human_release", intent=first.intent, target=first.target, analyst=analyst, reason=reason)
