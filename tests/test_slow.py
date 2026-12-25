import json
import random
import tempfile
import unittest
from pathlib import Path

from jsonschema import ValidationError

from blue import simulate as s
from blue.normalize import attribute_actors, normalize
from blue.pipeline import Pipeline, load_assets, load_trusted
from blue.slow import campaigns, parent
from tests.common import detector, pipeline

IP = "10.20.4.44"


def run(logs):
    return campaigns(attribute_actors([normalize(*x) for x in logs]))


class Slow(unittest.TestCase):
    def test_parent_domain(self):
        for name, want in (("a.b.evil.example", "evil.example"), ("x.shop.co.uk", "shop.co.uk"), ("shop.co.uk", None),
                           ("evil.example", None), ("printer", None), ("4.3.2.1.in-addr.arpa", None)):
            self.assertEqual(parent(name), want, name)

    def test_popular_domain_is_ignored(self):
        q = lambda ip: [s.dns(s.START + i * 600, ip, f"n{i}.shared.example") for i in range(30)]
        self.assertIn(IP, run(q(IP)))
        self.assertFalse(run(q(IP) + q("10.20.4.45") + q("10.20.4.46")))

    def test_trusted_domain_silences_only_itself(self):
        q = lambda domain: attribute_actors([normalize(*s.dns(s.START + i * 600, IP, f"n{i}.{domain}")) for i in range(30)])
        trusted = {"cdn.example", "eu.host.example"}
        for domain, flagged in (("cdn.example", False), ("a.cdn.example", False), ("eu.host.example", False),
                                ("us.host.example", True), ("evilcdn.example", True), ("cdn.example.evil.example", True)):
            self.assertEqual(bool(campaigns(q(domain), trusted=trusted)), flagged, domain)
        spray = attribute_actors([normalize(*s.logon(s.START + i * 1800, u, IP, False)) for i, u in enumerate(s.USERS[:12])])
        self.assertTrue(campaigns(spray, trusted=trusted))

    def test_pipeline_uses_the_trusted_list(self):
        logs = s.campaign(random.Random(1), s.START, IP, "day_cdn_alone")
        for trusted, incidents in (((), 1), (("cdn.example",), 0)):
            p = Pipeline(detector(), load_assets(), tempfile.mkdtemp(), trusted=trusted)
            p.ingest(logs)
            self.assertEqual(len(p.incidents), incidents)

    def test_trusted_file_is_validated(self):
        good = {"domain": "cdn.example", "reason": "asset host", "reviewed_by": "ana", "reviewed_on": "2026-12-26"}
        path = Path(tempfile.mkdtemp()) / "t.json"

        def load(**change):
            path.write_text(json.dumps([good | change]))
            return load_trusted(path)

        self.assertEqual(load(), {"cdn.example"})
        for bad in ("com", "CDN.example", "*.cdn.example", ".cdn.example", "cdn.example."):
            with self.assertRaises(ValidationError, msg=bad):
                load(domain=bad)
        with self.assertRaises(ValueError):
            load(domain="co.uk")
        for bad in ({"reviewed_by": " "}, {"reason": ""}, {"reviewed_on": "soon"}):
            with self.assertRaises(ValidationError, msg=bad):
                load(**bad)
        load_trusted()      # the shipped file is valid

    def test_people_who_get_in_are_not_spraying(self):
        fails = [s.logon(s.START + i * 1800, u, IP, False) for i, u in enumerate(s.USERS[:12])]
        self.assertIn(IP, run(fails))
        self.assertFalse(run(fails + [s.logon(s.START + i * 1800 + 60, u, IP, True) for i, u in enumerate(s.USERS[:12])]))

    def test_spread_beyond_the_span_is_not_joined(self):
        self.assertFalse(run([s.logon(s.START + i * 4 * 3600, u, IP, False) for i, u in enumerate(s.USERS[:12])]))

    def test_pipeline_warns_a_person_and_never_blocks(self):
        for kind, technique in (("slow_tunnel", "T1071.004"), ("slow_spray", "T1110.003")):
            p = pipeline()
            logs = s.campaign(random.Random(1), s.START, IP, kind)
            for i in range(0, len(logs), 10):        # arrives in batches, as in real use
                p.ingest(logs[i:i + 10])
            self.assertEqual(len(p.incidents), 1, kind)
            i, = p.incidents.values()
            r = p.record(i)
            self.assertIn(technique, r["mitre_technique_ids"])
            self.assertEqual((i["label"], r["residual_status"]), ("uncertain", "pending_approval"))
            self.assertGreater(r["mttd_sec"], 3600)
            self.assertEqual(len(i["actions"]), 1)
            self.assertFalse(p.soar.enforced)


if __name__ == "__main__":
    unittest.main()
