import json
import os
import random
import tempfile
import unittest
from unittest.mock import patch

import httpx

from blue import simulate as s
from blue.detect import Detector, windows_of
from blue.normalize import attribute_actors, normalize
from blue.pipeline import Pipeline, load_assets, validator
from tests.common import detector, pipeline

RUN = "7b0c2f0e-5a0e-4d53-9d0a-0c4110000001"


class EndToEnd(unittest.TestCase):
    def replay(self):
        p = pipeline()
        attacks, noise = s.scenarios()
        p.ingest(noise + [(a, f"{b} X-Exercise-Run-ID={RUN}") for g in attacks.values() for a, b in g], "b1")
        return p, {i["actor"]: i for i in p.incidents.values()}

    def test_three_scenarios(self):
        p, got = self.replay()
        for ip, asset, techniques, status in (("10.20.1.66", "merchant-portal", {"T1557.002", "T1071.004"}, "pending_approval"),
                                              ("10.20.2.77", "dc01", {"T1110.003", "T1558.003"}, "pending_approval"),
                                              ("10.20.3.88", "support-assistant", {"T1053.003", "T1110.001"}, "pending_approval")):
            r = p.record(got[ip])
            self.assertEqual((r["target_asset"], r["residual_status"], r["exercise_run_id"]), (asset, status, RUN))
            self.assertLessEqual(techniques, set(r["mitre_technique_ids"]))
            self.assertTrue(r["explanation"]["features"] and r["explanation"]["evidence"] and r["explanation"]["reasoning"])
            self.assertIsNone(r["mttr_sec"])      # nobody has recovered anything yet
            self.assertIsNone(r["mttc_sec"])
        # The attacker's address is blocked at once, but the machine with the cron backdoor waits for a person.
        self.assertEqual([(a.intent, a.target, a.status) for a in got["10.20.3.88"]["actions"]],
                         [("isolate_host", "support-assistant", "pending_approval"), ("block_ip", "10.20.3.88", "simulated")])
        self.assertEqual(p.soar.enforced, {("block_ip", "10.20.3.88")})
        self.assertFalse([a for ip in ("10.20.1.66", "10.20.2.77") for a in got[ip]["actions"] if a.intent == "isolate_host"])      # targets, not compromised
        p.decide(got["10.20.3.88"]["id"], 0, True, "ana", "backdoor confirmed")
        self.assertEqual(p.record(got["10.20.3.88"])["residual_status"], "contained")

    def linux_attack(self, p, offset=0):
        """The Linux scenario, shifted in time."""
        with patch.object(s, "START", s.START + offset):
            p.ingest(s.scenarios(s.START + 3000)[0]["linux"])

    def test_release_covers_all_incidents_and_a_continuing_attack_asks_again(self):
        p = pipeline()
        self.linux_attack(p)
        self.linux_attack(p, 6 * 3600)
        one, two = p.incidents.values()
        block = lambda i: [a.status for a in i["actions"] if a.intent == "block_ip"]
        self.assertEqual((block(one), block(two)), (["simulated"], ["simulated"]))
        p.release(one["id"], 1, "ana", "shared address")
        self.assertEqual((block(one), block(two)), (["released"], ["released"]))
        self.assertFalse(p.soar.enforced)
        p.decide(one["id"], 0, True, "ana", "backdoor")
        r = p.record(one)
        self.assertEqual((r["residual_status"], r["execution_mode"]), ("open", "simulated"))
        self.assertIn("block_ip:10.20.3.88=released", r["containment_action"])
        old = [s.ssh(s.START + 3021, "user05", "10.20.3.88", False, "support-assistant")]      # late, but not new activity
        p.ingest(old)
        self.assertEqual(block(one), ["released"])
        self.linux_attack(p, 6 * 3600 + 600)       # the second attack goes on
        self.assertEqual((block(one), block(two)), (["released"], ["released", "pending_approval"]))
        self.linux_attack(p, 12 * 3600)            # and a new incident may not block by itself either
        self.assertEqual(block(list(p.incidents.values())[2]), ["pending_approval"])
        self.assertFalse({x for x in p.soar.enforced if x[0] == "block_ip"})

    def test_isolation_is_proposed_for_the_right_machine(self):
        attack = lambda ip: [s.dns(s.START + i * 3, ip, f"{'abcdefgh234567' * 3}{i}.t.evil.example") for i in range(60)]
        for logs, want in ((attack("10.10.0.30"), [("isolate_host", "recon-db", "pending_approval"), ("block_ip", "10.10.0.30", "pending_approval")]),
                           (attack("10.10.0.5"), [("isolate_host", "dc01", "refused"), ("block_ip", "10.10.0.5", "refused")]),
                           (attack("10.20.0.9"), [("block_ip", "10.20.0.9", "pending_approval")])):
            p = pipeline()
            p.ingest(logs)
            i, = p.incidents.values()
            self.assertEqual([(a.intent, a.target, a.status) for a in i["actions"]], want)
        host = [s.ssh(s.START + i, "user05", "10.20.3.88", False, "rogue") for i in range(9)] +                [s.ssh(s.START + 20, "user05", "10.20.3.88", True, "rogue"), s.cron(s.START + 30, "user05", "rogue")]
        p = pipeline()
        p.ingest(host)
        i, = p.incidents.values()
        a = i["actions"][0]
        self.assertEqual((a.intent, a.target, a.status, a.gate_reason), ("isolate_host", "rogue", "refused", "the host is not in the asset inventory"))

    def test_approval_completes_the_incident(self):
        p, got = self.replay()
        i = got["10.20.2.77"]
        for n in range(len(i["actions"])):
            self.assertEqual(p.record(i)["residual_status"], "pending_approval")
            p.decide(i["id"], n, True, "ana", "confirmed")
        self.assertEqual(p.record(i)["residual_status"], "contained")
        self.assertIsNotNone(p.record(i)["mttc_sec"])

    def test_repeated_batch_and_later_batch(self):
        p = pipeline()
        logs = s.scenarios()[0]["linux"]
        first = p.ingest(logs, "x")
        count = len(p.events)
        self.assertEqual(p.ingest(logs, "x"), first)
        self.assertEqual(len(p.events), count)
        p.ingest([s.ssh(s.START + 3200, "user05", "10.20.3.88", False, "support-assistant")], "y")
        self.assertEqual(len(p.incidents), 1)
        self.assertEqual(len(next(iter(p.incidents.values()))["actions"]), 2)

    def test_benign_windows_never_cause_automatic_containment(self):
        p = pipeline()
        for label, _, logs in s.dataset(11, 300):
            if not label:
                p.ingest(logs)
        self.assertFalse(p.soar.enforced)

    def test_rule_without_model_support_is_uncertain(self):
        from blue.normalize import attribute_actors, normalize
        events = attribute_actors([normalize(*x) for x in s.scenarios()[0]["windows_ad"]])
        with patch.object(Detector, "score", lambda self, X: __import__("numpy").full(len(X), 0.01)):
            self.assertEqual(detector().judge(events).label, "uncertain")

    def test_ids_alert_alone_goes_to_a_person(self):
        import json
        p = pipeline()
        p.ingest([("suricata", json.dumps({"timestamp": "2026-12-01T00:00:10+0000", "event_type": "alert", "src_ip": "10.20.0.9",
                   "dest_ip": "10.10.0.40", "alert": {"signature": "X", "signature_id": 9, "severity": 1}}))])
        i, = p.incidents.values()
        self.assertEqual((i["label"], p.record(i)["residual_status"], p.record(i)["mitre_technique_id"]), ("uncertain", "pending_approval", "unknown"))
        self.assertFalse(p.soar.enforced)

    def test_grc_outage_keeps_the_record(self):
        p = pipeline()
        with patch.dict(os.environ, GRC_URL="http://127.0.0.1:9"), patch.object(httpx, "post", side_effect=httpx.ConnectError("down")):
            p.ingest(s.scenarios()[0]["linux"])
        self.assertEqual(len((p.out / "outbox.jsonl").read_text().splitlines()), 1)
        self.assertIn("export_failed", (p.out / "audit.jsonl").read_text())

    def test_an_attack_is_not_cut_in_two_by_the_clock(self):
        for offset in range(0, 301, 15):
            p, t = pipeline(), s.START + offset
            p.ingest([s.ssh(t + 3 * n, "u", "10.20.0.9", n == 3, "recon-db") for n in range(4)] + [s.cron(t + 10, "u", "recon-db")])
            i, = p.incidents.values()
            self.assertEqual((i["label"], i["techniques"]), ("malicious", ["T1053.003", "T1110.001"]), offset)

    def test_overlapping_windows(self):
        make = lambda *times: attribute_actors([normalize(*s.logon(s.START + t, "u", "10.20.0.9", True)) for t in times])
        starts = lambda *times: [[round(e.ts - s.START) for e in w] for w in windows_of(make(*times))]
        self.assertEqual(starts(10, 20, 299), [[10, 20, 299]])
        self.assertEqual(starts(290, 310), [[290, 310]])
        self.assertEqual(starts(10, 400), [[10], [400]])
        r = random.Random(3)
        for _ in range(200):
            events = make(*sorted(r.uniform(0, 2000) for _ in range(r.randint(1, 40))))
            got = windows_of(events)
            sets = [{id(e) for e in w} for w in got]
            self.assertEqual(set().union(*sets), {id(e) for e in events})
            self.assertFalse(any(a <= b for a in sets for b in sets if a is not b))
            self.assertTrue(all(w[-1].ts - w[0].ts < 300 for w in got))
            for e in events:                    # everything within four minutes of an event shares a window with it
                near = {id(x) for x in events if 0 <= x.ts - e.ts <= 240}
                self.assertTrue(any(near <= w for w in sets))


class OperatingSystem(unittest.TestCase):
    def make(self, **known):
        rows = [{k: v for k, v in r.items() if k != "os"} for r in load_assets()] + [
            {"asset_id": "app01", "hostname": "app01", "ip_or_url": "10.10.0.61", "criticality_tier": 3, "mtd_minutes": 9, "rpo_minutes": 9, "applicable_standards": []} | known]
        validator("assets.schema.json").validate(rows)
        return Pipeline(detector(), rows, tempfile.mkdtemp())

    def approved(self, p, logs):
        """The host commands used after a person approves isolating the machine."""
        p.ingest(logs)
        i, n = next((i, n) for i in p.incidents.values() for n, a in enumerate(i["actions"]) if a.intent == "isolate_host")
        p.decide(i["id"], n, True, "ana", "confirmed")
        return {c.split(":")[0] for c in i["actions"][n].vendor_calls} - {"fortigate", "cisco_asa"}

    def test_learned_from_logs_unless_the_inventory_says(self):
        t = s.START + 10
        windows = [s.logon(t, "u", "10.20.0.9", True, "app01"), s.persist(t + 5, "u", "app01", "wmi", "a.exe")]
        self.assertEqual(self.approved(self.make(), windows), {"windows"})
        self.assertEqual(self.approved(self.make(), s.scenarios()[0]["linux"]), {"linux"})
        self.assertEqual(self.approved(self.make(os="linux"), windows), {"linux"})      # the inventory decides
        self.assertEqual(self.approved(self.make(), windows + [s.ssh(t + 6, "u", "10.20.0.9", True, "app01")]), {"linux", "windows"})      # its logs disagree
