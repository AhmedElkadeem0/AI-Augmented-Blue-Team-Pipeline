"""Real containment with a stand-in for the machine. lab/contain_demo.py tests the real one."""
import json
import os
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from blue import responder, simulate as s
from blue.pipeline import Pipeline, load_assets
from blue.soar import Action
from tests.common import detector

VM, BAD = "192.168.56.20", "192.168.56.66"


class Machine:
    """Behaves like lab/blue-contain, seen through ssh."""
    def __init__(self):
        self.sets, self.calls, self.down, self.deaf, self.rules = {"blocked": {}, "isolated": {}}, [], False, False, True

    def __call__(self, args, **_):
        self.calls.append(args[-1])
        if self.down:
            return subprocess.CompletedProcess(args, 255, "", "timed out")
        what, *rest = args[-1].split()
        if not self.deaf:
            if what == "block":
                self.sets["blocked"][rest[0]] = int(rest[1]) * 60
            elif what == "isolate":
                self.sets["isolated"]["enp0s8"] = int(rest[0]) * 60
            elif what == "unblock":
                self.sets["blocked"].pop(rest[0], None)
            elif what == "reconnect":
                self.sets["isolated"].clear()
        rules = [{"rule": {"expr": [{"match": {"right": f"@{name}"}}, {"drop": None}]}} for name in self.sets for _ in range(2 * self.rules)]
        return subprocess.CompletedProcess(args, 0, json.dumps({"nftables": rules + [
            {"set": {"name": name, "elem": [{"elem": {"val": v, "expires": left, "counter": {"packets": 7}}} for v, left in held.items()]}} for name, held in self.sets.items()]}), "")


class Real(unittest.TestCase):
    def setUp(self):
        self.vm = Machine()
        for p in (patch.dict(os.environ, BLUE_RESPONDERS=f"recon-db={VM}"), patch.object(responder.subprocess, "run", self.vm)):
            p.start()
            self.addCleanup(p.stop)
        self.out = tempfile.mkdtemp()
        self.p = self.build()
        t = s.START
        self.p.ingest([s.ssh(t + n, "labadmin", BAD, n == 4, "blue-lab-ubuntu") for n in range(5)] + [s.unit(t + 9, "labadmin", "blue-lab-ubuntu")])
        self.i, = self.p.incidents.values()

    def build(self, persist=False):
        assets = [r | {"hostname": "blue-lab-ubuntu", "ip_or_url": VM} if r["asset_id"] == "recon-db" else r for r in load_assets()]
        return Pipeline(detector(), assets, self.out, persist=persist)

    def index(self, intent):
        return max(n for n, a in enumerate(self.i["actions"]) if a.intent == intent)

    def approve(self, intent, minutes=60):
        n = self.index(intent)
        self.p.decide(self.i["id"], n, True, "ana", "confirmed", minutes)
        return self.i["actions"][n]

    def test_approve_confirm_undo(self):
        self.assertEqual([(a.status, a.device) for a in self.i["actions"]], [("pending_approval", "recon-db")] * 2)
        shown = self.p.view(self.i)["actions"][self.index("block_ip")]["preview"]
        self.assertEqual(self.vm.calls, [])      # looking at the commands sends nothing
        a = self.approve("block_ip", 15)
        self.assertEqual([c.replace("{minutes}", "15") for c in shown], a.vendor_calls)
        self.assertEqual((a.status, a.vendor_calls), ("enforced", [f"recon-db: blue-contain block {BAD} 15"]))
        self.assertAlmostEqual(a.expires_at, time.time() + 900, delta=5)
        self.assertEqual(self.p.record(self.i)["execution_mode"], "enforced")
        self.approve("isolate_host")
        self.assertEqual(self.i["residual"], "contained")
        self.p.release(self.i["id"], self.index("block_ip"), "bo", "clean")
        self.assertEqual((a.status, a.release_calls, self.vm.sets["blocked"]), ("released", [f"recon-db: blue-contain unblock {BAD}"], {}))
        self.assertTrue(self.vm.sets["isolated"])
        self.assertEqual(self.i["residual"], "open")
        self.assertTrue(self.p.audit.verify())

    def test_never_automatic(self):
        a = self.p.soar.submit(Action("block_ip", BAD), self.p.assets["recon-db"] | {"criticality_tier": 3}, "malicious", 1.0, {"evidence": [1]}, {})
        self.assertEqual((a.status, self.vm.calls), ("pending_approval", []))
        self.assertIn("real machine", a.gate_reason)
        other = self.p.soar.submit(Action("block_ip", BAD), self.p.assets["support-assistant"], "malicious", 1.0, {"evidence": [1]}, {})
        self.assertEqual((other.status, other.device, self.vm.calls), ("simulated", None, []))

    def test_failure_is_never_called_contained(self):
        for fault, why in (("down", "ends by itself within 60"), ("deaf", "did not confirm"), ("rules", "did not confirm")):
            setattr(self.vm, fault, fault != "rules")
            with self.assertRaisesRegex(ValueError, why):
                self.approve("block_ip")
            setattr(self.vm, fault, fault == "rules")
            a = self.i["actions"][self.index("block_ip")]
            self.assertEqual((a.status, a.approved_by, self.vm.sets["blocked"], self.i["residual"]), ("pending_approval", None, {}, "pending_approval"), fault)
        a = self.approve("block_ip")
        self.vm.down = True
        with self.assertRaises(ValueError):
            self.p.release(self.i["id"], self.index("block_ip"), "bo", "clean")
        self.assertEqual(a.status, "enforced")
        self.assertIn("device_failed", self.p.audit.path.read_text())

    def test_watch(self):
        a = self.approve("block_ip")
        early = self.p.ask_devices()
        a.confirmed_at = time.time() + 1                       # took effect while the question was under way
        self.vm.sets["blocked"].clear()
        self.p.check_devices((early[0], {"recon-db": {}}))
        self.assertEqual(a.status, "enforced")
        a.confirmed_at = 0
        self.vm.sets["blocked"][BAD] = 100
        sent = (self.p.out / "outbox.jsonl").read_text()
        self.p.check_devices(self.p.ask_devices())
        self.assertEqual((a.status, a.packets), ("enforced", 7))
        self.assertEqual((self.p.out / "outbox.jsonl").read_text(), sent)
        self.vm.down, a.confirmed_at = True, 0
        self.p.check_devices(self.p.ask_devices())
        self.assertEqual((a.status, "did not answer" in a.device_problem), ("enforced", True))
        self.vm.down = False
        self.vm.sets["blocked"].clear()                         # the machine restarted
        self.p.check_devices(self.p.ask_devices())
        self.assertEqual((a.status, "restart" in a.release_reason, self.i["residual"]), ("expired", True, "pending_approval"))
        self.assertEqual([x.status for x in self.i["actions"] if x.intent == "block_ip"], ["expired", "pending_approval"])
        self.assertEqual(self.p.check_devices(self.p.ask_devices()), 0)
        self.approve("isolate_host")
        self.assertEqual((self.approve("block_ip").status, self.i["residual"]), ("enforced", "contained"))

    def test_time_over_while_unreachable(self):
        a = self.approve("block_ip")
        self.vm.down, a.confirmed_at, a.expires_at = True, 0, time.time() - 1
        self.p.check_devices(self.p.ask_devices())
        self.assertEqual((a.status, a.release_reason), ("expired", "The approved time is over."))

    def test_survives_a_restart_of_blue(self):
        self.approve("block_ip")
        p = self.build(persist=True)
        p.store.save(self.p.incidents.values(), self.p.events)
        p.store.close()
        again = self.build(persist=True)
        self.addCleanup(again.store.close)
        again.release(self.i["id"], self.index("block_ip"), "bo", "clean")
        self.assertFalse(self.vm.sets["blocked"])

    def test_settings(self):
        for bad in ("recon-db", "recon-db=192.168.1.5", "recon-db=8.8.8.8", "recon-db=example.com"):
            with patch.dict(os.environ, BLUE_RESPONDERS=bad), self.assertRaises((RuntimeError, ValueError), msg=bad):
                responder.devices()
        with patch.dict(os.environ, BLUE_RESPONDERS=""):
            self.assertEqual(responder.devices(), {})


if __name__ == "__main__":
    unittest.main()
