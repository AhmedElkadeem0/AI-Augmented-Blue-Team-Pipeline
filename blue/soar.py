"""M07: vendor-neutral containment behind a safety gate.

This version changes no real device. `execute` updates a simulated enforcement
table and returns the vendor calls it WOULD make, so the output says "simulated".
"""
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

LAB = [ipaddress.ip_network("10.10.0.0/24"), ipaddress.ip_network("10.20.0.0/16"),
       ipaddress.ip_network("192.168.56.0/24")]      # the last one is the real VirtualBox lab
PROTECTED = {"10.10.0.1": "gateway", "10.10.0.2": "DNS resolver", "10.10.0.5": "domain controller",
             "10.10.0.50": "SIEM", "10.10.0.51": "GRC server",
             "192.168.56.1": "lab host and SIEM", "192.168.56.10": "lab firewall"}
PROTECTED_USERS = {"administrator", "krbtgt", "root"}
USER = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")      # nothing a shell or PowerShell could interpret


@dataclass
class Action:
    intent: str                    # block_ip | disable_user | isolate_host
    target: str
    status: str = "proposed"       # simulated | pending_approval | refused | rejected | released
    gate_reason: str = ""
    approved_by: str | None = None
    vendor_calls: list = field(default_factory=list)
    address: str | None = None     # isolate_host only: the inventory address of the target
    released_by: str | None = None
    release_reason: str = ""
    release_calls: list = field(default_factory=list)
    released_at_event: float | None = None      # log time of the newest evidence when it was released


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

    def verify(self):
        previous = "0" * 64
        for line in self.path.read_text().splitlines() if self.path.exists() else []:
            entry = json.loads(line)
            if entry["previous"] != previous or self.digest(entry) != entry["hash"]:
                return False
            previous = entry["hash"]
        return True


class Soar:
    def __init__(self, audit, auto_confidence=0.9):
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

    def submit(self, a, asset, label, confidence, explanation, assets_by_ip):
        refused = self.refuse_reason(a)
        waits = [why for bad, why in (
            (label != "malicious", "the detection is uncertain"),
            (confidence < self.auto_confidence, f"confidence {confidence:.2f} is below {self.auto_confidence}"),
            (not explanation.get("evidence"), "no evidence is attached"),
            (asset is None, "the affected asset is unknown"),
            (asset is not None and asset["criticality_tier"] <= 2, f"{asset and asset['asset_id']} is a Tier {asset and asset['criticality_tier']} asset"),
            (a.intent == "disable_user", "disabling an account is high impact"),
            (a.intent == "isolate_host", "isolating a host can cause an outage"),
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

    def execute(self, a):
        if why := self.refuse_reason(a):
            raise PermissionError(why)
        a.vendor_calls = [f"{name}: {call}" for name, driver in DRIVERS.items() for call in driver(a) or []]
        self.enforced.add((a.intent, a.target))
        self.released.discard((a.intent, a.target))
        a.status = "simulated"

    def decide(self, a, approve, analyst, reason):
        if a.status != "pending_approval":
            raise ValueError(f"action is {a.status}, not pending")
        if not reason.strip():
            raise ValueError("a reason is required")
        a.approved_by = analyst if approve else None
        if approve:
            self.execute(a)
        else:
            a.status = "rejected"
        self.audit.write("human_decision", intent=a.intent, target=a.target, approved=approve, analyst=analyst, reason=reason)

    def release(self, actions, analyst, reason):
        """Take one enforced action back. `actions` are all records of it: the device holds one block, however many incidents asked."""
        first = actions[0]
        if any(a.status != "simulated" for a in actions):
            raise ValueError(f"action is {first.status}, not in force")
        if not reason.strip():
            raise ValueError("a reason is required")
        calls = [f"{name}: {call}" for name, driver in DRIVERS.items() for call in driver(first, undo=True) or []]
        for a in actions:
            a.status, a.released_by, a.release_reason, a.release_calls = "released", analyst, reason, list(calls)
        self.enforced.discard((first.intent, first.target))
        self.released.add((first.intent, first.target))
        self.audit.write("human_release", intent=first.intent, target=first.target, analyst=analyst, reason=reason)
