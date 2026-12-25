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
