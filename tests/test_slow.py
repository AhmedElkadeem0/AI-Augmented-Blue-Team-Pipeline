import random
import unittest

from blue import simulate as s
from blue.normalize import attribute_actors, normalize
from blue.slow import campaigns, parent
from tests.common import pipeline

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
