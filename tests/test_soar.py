import tempfile
import unittest
from pathlib import Path

from blue.pipeline import load_assets
from blue.soar import Action, Audit, Soar

WHY = {"reasoning": "test", "evidence": [1]}


class Gate(unittest.TestCase):
    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / "audit.jsonl"
        self.soar = Soar(Audit(self.path))
        self.assets = {a["criticality_tier"]: a for a in load_assets()}
        self.ips = {a["ip_or_url"]: a for a in load_assets()}

    def submit(self, target="10.20.0.9", intent="block_ip", tier=3, label="malicious", confidence=.95, why=WHY):
        return self.soar.submit(Action(intent, target), self.assets.get(tier), label, confidence, why, self.ips)

    def test_only_low_impact_is_automatic(self):
        self.assertEqual(self.submit().status, "simulated")
        for case in (dict(tier=1), dict(tier=2), dict(tier=None), dict(label="uncertain"), dict(confidence=.89), dict(why={}),
                     dict(intent="disable_user", target="user01"), dict(target="10.10.0.40")):
            with self.subTest(case):
                self.assertEqual(self.submit(**case).status, "pending_approval")
        self.assertEqual(self.soar.enforced, {("block_ip", "10.20.0.9")})

    def test_hard_limits_hold_even_for_a_person(self):
        for target in ("10.10.0.5", "10.10.0.1", "192.168.56.1", "8.8.8.8", "10.20.0.0/16", "x; reboot"):
            with self.subTest(target):
                a = self.submit(target)
                self.assertEqual(a.status, "refused")
                with self.assertRaises(ValueError):
                    self.soar.decide(a, True, "ana", "try")
                with self.assertRaises(PermissionError):
                    self.soar.execute(a)
        for user in ("krbtgt", "a;reboot", "$(id)", "-Filter"):
            self.assertEqual(self.submit(user, "disable_user").status, "refused")
        self.assertFalse(self.soar.enforced)

    def isolate(self, address, name="support-assistant", tier=3):
        return self.soar.submit(Action("isolate_host", name, address=address), self.assets[tier], "malicious", 1.0, WHY, self.ips)

    def test_isolation_always_waits_for_a_person(self):
        for tier, address in ((3, "10.10.0.40"), (2, "10.10.0.30"), (1, "10.10.0.10")):
            a = self.isolate(address, tier=tier)
            self.assertEqual((a.status, a.vendor_calls), ("pending_approval", []))
            self.assertIn("outage", a.gate_reason)
        self.assertFalse(self.soar.enforced)
        self.soar.decide(a, True, "ana", "confirmed")
        self.assertEqual((a.status, a.approved_by), ("simulated", "ana"))

    def test_isolation_has_hard_limits_too(self):
        for address in ("10.10.0.5", "10.10.0.1", "10.10.0.50", "192.168.56.1", "8.8.8.8", "https://portal.example", "1.1.1.1; reboot", None):
            a = self.isolate(address)
            self.assertEqual(a.status, "refused", address)
            with self.assertRaises(PermissionError):
                self.soar.execute(a)

    def test_isolated_host_can_still_reach_its_own_siem(self):
        for address, siem, before, after in (("10.10.0.40", "10.10.0.50", "10.10.0.49", "10.10.0.51"), ("192.168.56.20", "192.168.56.1", "192.168.56.0", "192.168.56.2")):
            a = self.isolate(address)
            self.soar.decide(a, True, "ana", "confirmed")
            calls = "\n".join(a.vendor_calls)
            self.assertIn(f"INPUT 1 -s {siem} -j ACCEPT", calls)
            self.assertIn(f"-RemoteAddress 0.0.0.0-{before},{after}-255.255.255.255 -Action Block", calls)
            self.assertEqual({c.split(":")[0] for c in a.vendor_calls}, {"fortigate", "cisco_asa", "linux", "windows"})

    def test_host_commands_fit_the_operating_system(self):
        used = lambda calls: {c.split(":")[0] for c in calls}
        for system, other in (("linux", "windows"), ("windows", "linux")):
            for intent, target, address in (("isolate_host", "support-assistant", "10.10.0.40"), ("block_ip", "10.20.0.9", None)):
                a = self.soar.submit(Action(intent, target, address=address, os=system), self.assets[1], "malicious", 1.0, WHY, self.ips)
                self.soar.decide(a, True, "ana", "confirmed")
                self.assertEqual(used(a.vendor_calls), {"fortigate", "cisco_asa", system})
                self.soar.release([a], "ana", "clean")
                self.assertEqual(used(a.release_calls), {"fortigate", "cisco_asa", system})
        a = self.soar.submit(Action("disable_user", "user01", os="linux"), self.assets[1], "malicious", 1.0, WHY, self.ips)
        self.soar.decide(a, True, "ana", "confirmed")
        self.assertEqual(used(a.vendor_calls), {"windows"})      # the account is in Active Directory

    def test_undo_covers_every_system_that_was_changed(self):
        both = [self.soar.submit(Action("block_ip", "10.20.0.9", os=system), self.assets[3], "malicious", 1.0, WHY, self.ips) for system in ("linux", "windows")]
        self.soar.release(both, "ana", "clean")
        calls = both[0].release_calls
        self.assertEqual({c.split(":")[0] for c in calls}, {"fortigate", "cisco_asa", "linux", "windows"})
        self.assertEqual(len(calls), len(set(calls)))

    def test_release_reverses_every_command(self):
        for intent, target, address in (("block_ip", "10.20.0.9", None), ("disable_user", "user01", None), ("isolate_host", "support-assistant", "10.10.0.40")):
            a = self.soar.submit(Action(intent, target, address=address), self.assets[1], "malicious", 1.0, WHY, self.ips)
            with self.assertRaises(ValueError):       # nothing is in force yet
                self.soar.release([a], "ana", "clean")
            self.soar.decide(a, True, "ana", "confirmed")
            with self.assertRaises(ValueError):
                self.soar.release([a], "ana", "  ")
            self.assertIn((intent, target), self.soar.enforced)
            self.soar.release([a], "bo", "clean")
            self.assertEqual((a.status, a.released_by, a.release_reason, a.approved_by), ("released", "bo", "clean", "ana"))
            self.assertEqual(len(a.release_calls), len(a.vendor_calls))
            self.assertFalse(self.soar.enforced)
            with self.assertRaises(ValueError):
                self.soar.release([a], "bo", "again")
            pairs = {"iptables -I": "iptables -D", "New-Net": "Remove-Net", "Disable-": "Enable-", ": shun": ": no shun", "add_users": "clear_users", "POST /api/v2/cmdb": "DELETE /api/v2/cmdb"}
            for done, undone in pairs.items():
                self.assertEqual(sum(done in c for c in a.vendor_calls), sum(undone in c for c in a.release_calls), done)
            rule = lambda c: c.split("PUT ", 1)[1].removeprefix("1 ").removeprefix("2 ")
            tables = lambda calls: [rule(c) for c in calls if "iptables" in c]
            self.assertEqual(tables(a.vendor_calls), tables(a.release_calls))
        self.assertTrue(self.soar.audit.verify())
        self.assertEqual(self.path.read_text().count("human_release"), 3)

    def test_released_target_is_never_acted_on_automatically(self):
        a = self.submit()
        self.assertEqual(a.status, "simulated")
        self.soar.release([a], "ana", "false alarm")
        again = self.submit()
        self.assertEqual(again.status, "pending_approval")
        self.assertIn("released it earlier", again.gate_reason)
        self.assertEqual(self.submit("10.20.0.10").status, "simulated")      # other addresses are not affected
        self.soar.decide(again, True, "ana", "it was real")
        self.assertEqual(self.soar.enforced, {("block_ip", "10.20.0.9"), ("block_ip", "10.20.0.10")})

    def test_decision_needs_reason_and_happens_once(self):
        a = self.submit(tier=1)
        with self.assertRaises(ValueError):
            self.soar.decide(a, True, "ana", " ")
        self.soar.decide(a, True, "ana", "confirmed")
        self.assertEqual((a.status, a.approved_by), ("simulated", "ana"))
        with self.assertRaises(ValueError):
            self.soar.decide(a, False, "ana", "again")

    def test_audit_detects_edits(self):
        self.submit(); self.submit(tier=1)
        self.assertTrue(self.soar.audit.verify())
        self.path.write_text(self.path.read_text().replace("pending_approval", "simulated", 1))
        self.assertFalse(self.soar.audit.verify())
