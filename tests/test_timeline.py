"""The attack timeline and the command preview shown before a decision."""
import json
import random
import time
import unittest
from datetime import datetime

from blue import simulate as s
from tests.common import pipeline


def stages(p, actor):
    return p.view(next(i for i in p.incidents.values() if i["actor"] == actor))["timeline"]


class Timeline(unittest.TestCase):
    def test_every_stage_in_order_with_its_own_proof(self):
        p = pipeline()
        attacks, _ = s.scenarios()
        p.ingest([x for g in attacks.values() for x in g])
        ad, linux = stages(p, "10.20.2.77"), stages(p, "10.20.3.88")
        self.assertEqual([(t["technique"], t["found_by"], t["count"]) for t in ad], [("T1110.003", "rule", 18), (None, "logon", 1), ("T1558.003", "rule", 9)])
        self.assertTrue(all("4769" in x["raw_log"] for x in ad[2]["samples"]))
        self.assertIn("user18 on dc01", ad[1]["what"])
        self.assertEqual([t["technique"] for t in linux], ["T1110.001", None, "T1548.003", "T1053.003"])
        self.assertEqual([x["kind"] for x in linux[3]["samples"]], ["cron_write"])      # not the logons that made it suspicious
        for t in ad + linux:
            self.assertLessEqual(t["first"], t["last"])
            self.assertTrue(1 <= len(t["samples"]) <= 3)
        json.dumps(ad)

    def test_time_to_detect_starts_at_the_first_stage(self):
        p = pipeline()
        p.ingest([s.ssh(s.START + n, "labadmin", "10.20.3.9", n == 4, "support-assistant") for n in range(5)] + [s.unit(s.START + 9, "labadmin", "support-assistant")])
        i, = p.incidents.values()
        self.assertEqual(p.view(i)["timeline"][0]["found_by"], "model")      # no rule saw the guessing, so it used to be left out
        self.assertEqual(p.record(i)["mttd_sec"], 9)

    def test_evidence_for_the_decision_covers_every_stage(self):
        p = pipeline()
        p.ingest(s.scenarios()[0]["windows_ad"])
        i, = p.incidents.values()
        x = p.record(i)["explanation"]
        self.assertEqual({e["kind"] for e in x["evidence"]}, {"auth_fail", "kerberos_tgs"})      # it used to be the first eight failed logons
        self.assertEqual((len(x["evidence"]), x["evidence_total"]), (8, 27))

    def test_overlapping_windows_do_not_repeat_a_stage(self):
        p = pipeline()
        p.ingest([s.logon(s.START + 200 + i * 15, u, "10.20.0.9", False) for i, u in enumerate(s.USERS[:30])])      # longer than one window
        t, = stages(p, "10.20.0.9")
        self.assertEqual((t["technique"], t["count"]), ("T1110.003", 30))

    def test_slow_and_unclassified_incidents_have_one_too(self):
        p = pipeline()
        p.ingest(s.campaign(random.Random(1), s.START, "10.20.4.44", "slow_tunnel"))
        t, = stages(p, "10.20.4.44")
        self.assertIn("over", t["what"])
        two = [("suricata", json.dumps({"timestamp": f"2026-12-05T00:00:1{n}+0000", "event_type": "alert", "src_ip": "10.20.0.8", "dest_ip": "10.10.0.40",
                                        "alert": {"signature": f"Exploit CVE-2026-{n}", "signature_id": n, "severity": 1}})) for n in (1, 2)]
        p.ingest(two)
        self.assertEqual(len(stages(p, "10.20.0.8")), 2)      # different alerts stay apart

    def test_preview_is_what_approval_runs(self):
        p = pipeline()
        p.ingest(s.scenarios()[0]["windows_ad"])
        i, = p.incidents.values()
        before = [a["preview"] for a in p.view(i)["actions"]]
        self.assertTrue(all(before))
        for n in range(len(before)):
            p.decide(i["id"], n, True, "ana", "confirmed")
        after = p.view(i)["actions"]
        self.assertEqual([a["vendor_calls"] for a in after], before)
        self.assertEqual([a["preview"] for a in after], [[], []])

    def test_waiting_time_is_real_time(self):
        p = pipeline()
        p.ingest(s.scenarios()[0]["linux"])
        i, = p.incidents.values()
        self.assertAlmostEqual(datetime.fromisoformat(p.view(i)["opened_at_utc"]).timestamp(), time.time(), delta=60)      # the logs are dated differently

    def test_incidents_saved_by_an_older_version(self):
        p = pipeline()
        p.ingest(s.scenarios()[0]["linux"])
        i, = p.incidents.values()
        del i["timeline"]
        self.assertEqual(p.view(i)["timeline"], [])


if __name__ == "__main__":
    unittest.main()
