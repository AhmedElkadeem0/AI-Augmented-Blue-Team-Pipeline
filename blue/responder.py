"""M07: carries out approved actions on real lab machines, through an account that can run only lab/blue-contain.

Only addresses in the isolated VirtualBox network are accepted, whatever the settings say. Each action ends by itself
on the machine after the approved time, and counts as done only once the machine's own firewall shows it.
"""
import ipaddress
import json
import os
import subprocess
from pathlib import Path

NET, TIMEOUT = ipaddress.ip_network("192.168.56.0/24"), 12
SECRETS = Path(__file__).parents[1] / "lab/secrets"


class DeviceError(ValueError):
    """The machine did not do what was asked. The message is for the analyst."""


class Device:
    def __init__(self, host):
        if ipaddress.ip_address(host) not in NET:
            raise RuntimeError(f"BLUE_RESPONDERS may only name machines in {NET}, not {host}")
        self.host = host

    def run(self, command):
        """Run one command and return what the machine's firewall holds afterwards: {("block_ip" | "isolate_host", value): (seconds left, packets stopped)}."""
        ssh = ["ssh", "-i", str(SECRETS / "responder_ed25519"), "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={SECRETS / 'known_hosts'}", "-o", "StrictHostKeyChecking=yes",
               "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", f"blue-responder@{self.host}", command]
        try:
            r = subprocess.run(ssh, capture_output=True, text=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL)
        except (subprocess.TimeoutExpired, OSError) as error:
            raise DeviceError(f"{self.host} did not answer") from error
        if r.returncode:
            said = (r.stderr.strip().splitlines() or ["no reason given"])[-1][:200]
            raise DeviceError(f"{self.host} did not answer" if r.returncode == 255 else f"{self.host} refused: {said}")
        try:
            return self.read(json.loads(r.stdout))
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise DeviceError(f"{self.host} gave an answer that could not be read") from error

    @staticmethod
    def read(ruleset):
        """A set entry stops nothing without its rule, so entries count only while the drop rules are there."""
        items = ruleset["nftables"]
        rules = [json.dumps(x["rule"]["expr"]) for x in items if "rule" in x]
        found = {}
        for s in (x["set"] for x in items if "set" in x):
            kind = {"blocked": "block_ip", "isolated": "isolate_host"}.get(s["name"])
            if kind and sum(f"@{s['name']}" in r and "drop" in r for r in rules) == 2:
                for e in (x["elem"] for x in s.get("elem", [])):
                    found[kind, e["val"]] = (e["expires"], e["counter"]["packets"])
        return found

    @staticmethod
    def state(a, found):
        """(seconds left, packets stopped) for one action, or None if the machine does not enforce it."""
        mine = [v for (kind, value), v in found.items() if kind == a.intent and (kind == "isolate_host" or value == a.target)]
        return (min(left for left, _ in mine), sum(n for _, n in mine)) if mine else None

    @staticmethod
    def command(a, minutes):
        return f"block {a.target} {minutes}" if a.intent == "block_ip" else f"isolate {minutes}"

    def apply(self, a, minutes):
        """Return (command, seconds left). If the result is unclear, take the action back before reporting the failure."""
        command = self.command(a, minutes)
        try:
            state = self.state(a, self.run(command))
            if state is None:
                raise DeviceError(f"{self.host} did not confirm the action")
        except DeviceError as error:
            try:
                self.undo(a)
            except DeviceError:
                raise DeviceError(f"{error}. If it did take effect, it ends by itself within {minutes} minutes") from error
            raise
        return command, state[0]

    def undo(self, a):
        command = f"unblock {a.target}" if a.intent == "block_ip" else "reconnect"
        if self.state(a, self.run(command)):
            raise DeviceError(f"{self.host} still enforces the action")
        return command


def devices():
    """{asset_id: Device} from BLUE_RESPONDERS, for example recon-db=192.168.56.20. Empty means every action is simulated."""
    pairs = [p.split("=", 1) for p in os.getenv("BLUE_RESPONDERS", "").replace(" ", "").split(",") if p]
    if any(len(p) != 2 for p in pairs):
        raise RuntimeError("BLUE_RESPONDERS must look like asset=address,asset=address")
    return {asset: Device(host) for asset, host in pairs}
