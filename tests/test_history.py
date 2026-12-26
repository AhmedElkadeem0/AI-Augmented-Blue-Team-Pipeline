"""The Log sources and Activity history pages."""
import unittest

from blue import simulate as s
from tests.common import pipeline


class History(unittest.TestCase):
    def setUp(self):
        self.p = pipeline()

    def test_sources_show_what_arrives_and_who_is_silent(self):
        attacks, _ = s.scenarios()
        self.p.ingest(attacks["linux"] + attacks["windows_ad"] + [("linux", "nonsense line"), ("cisco", "%SYS-5-CONFIG_I: x")])
        r = self.p.sources()
        types = {t["source"]: t for t in r["types"]}
        self.assertEqual((types["linux"]["used"], types["linux"]["not_used"], types["linux"]["sample"]), (len(attacks["linux"]), 1, "nonsense line"))
        self.assertEqual((types["cisco"]["kept"], types["cisco"]["not_used"], types["suricata"]["newest"]), (0, 1, None))
        machines = {m["asset_id"]: m for m in r["machines"]}
        self.assertEqual(sum(machines[m]["kept"] for m in ("dc01", "support-assistant")), len(attacks["linux"] + attacks["windows_ad"]))
        self.assertEqual({m for m in machines if not machines[m]["kept"]}, {"pay-api", "merchant-portal", "recon-db"})

    def test_repeated_batches_are_not_counted_twice(self):
        for _ in range(2):
            self.p.ingest(s.scenarios()[0]["linux"], "same")
        self.assertEqual(next(t["used"] for t in self.p.sources()["types"] if t["source"] == "linux"), len(s.scenarios()[0]["linux"]))

    def test_activity_is_newest_first_and_can_be_narrowed(self):
        self.p.ingest(s.scenarios()[0]["windows_ad"])
        i, = self.p.incidents.values()
        self.p.decide(i["id"], 0, True, "ana", "confirmed with IT")
        self.p.decide(i["id"], 1, False, "bo", "service account")
        a = self.p.audit
        r = a.read()
        self.assertEqual([e["n"] for e in r["entries"]], list(range(r["total"], 0, -1)))
        self.assertEqual([e["analyst"] for e in a.read(people=True)["entries"]], ["bo", "ana"])
        self.assertEqual([e["analyst"] for e in a.read("ANA confirmed")["entries"]], ["ana"])
        self.assertEqual((len(a.read(limit=1)["entries"]), a.read(limit=1)["matching"]), (1, r["total"]))
        self.assertEqual(a.read(r["entries"][0]["hash"])["matching"], 0)      # fingerprints are not searched

    def test_removing_a_patch_names_the_person(self):
        self.p.note_patch({"finding": {"finding_id": "RED-1"}, "status": "open", "reason": "removed", "tests": [], "history": []}, "remove", "ana", "code fixed")
        e, = self.p.audit.read(people=True)["entries"]
        self.assertEqual((e["analyst"], e["analyst_reason"], e["step"]), ("ana", "code fixed", "remove"))
        self.assertTrue(self.p.audit.verify())


if __name__ == "__main__":
    unittest.main()
