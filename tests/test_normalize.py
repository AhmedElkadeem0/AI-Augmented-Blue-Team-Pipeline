import collections
import json
import unittest

from blue import simulate as s
from blue.detect import extract, rules
from blue.normalize import ParseError, attribute_actors, normalize
from blue.pipeline import load_assets

T = s.START + 10.0
RUN = "7b0c2f0e-5a0e-4d53-9d0a-0c4110000001"


class Normalize(unittest.TestCase):
    def test_five_formats_share_one_time_and_schema(self):
        logs = [s.dns(T, "10.20.0.9", "A.example"), s.arp(T, "10.20.0.9", "10.10.0.20", 3), s.logon(T, "User01", "10.20.0.9", False),
                s.ssh(T, "user01", "10.20.0.9", True, "recon-db"), s.cron(T, "user01", "recon-db")]
        events = [normalize(*x) for x in logs]
        self.assertEqual({e.timestamp_utc for e in events}, {"2026-12-01T00:00:10.000+00:00"})
        self.assertEqual([e.kind for e in events], ["dns_query", "arp_invalid", "auth_fail", "auth_ok", "cron_write"])
        self.assertEqual([e.src_ip for e in events[:4]], ["10.20.0.9"] * 4)
        self.assertEqual((events[1].dst_ip, events[1].attrs["count"]), ("10.10.0.20", 3))

    def test_cisco_asa_deny(self):
        e = normalize("cisco", "Dec 01 2026 00:00:10 UTC: asa-lab %ASA-4-106023: Deny tcp src inside:10.20.0.9/4000 dst outside:10.10.0.10/443 by access-group")
        self.assertEqual((e.kind, e.src_ip, e.dst_ip), ("net_deny", "10.20.0.9", "10.10.0.10"))

    def test_bad_logs_are_rejected(self):
        for source, raw in [("cisco", "junk"), ("windows", "{}"), ("windows", "[]"), ("fortigate", ""), ("linux", "x"), ("palo", "x"),
                            ("windows", json.dumps({"TimeCreated": "x", "EventID": 1, "Computer": "a", "EventData": {}}))]:
            with self.subTest(source=source, raw=raw), self.assertRaises(ParseError):
                normalize(source, raw)

    def test_exercise_tags_never_reach_detection(self):
        for _, _, logs in s.dataset(5, 60):
            plain = attribute_actors([normalize(*x) for x in logs])
            tagged = attribute_actors([normalize(a, f"{b} X-Exercise-Run-ID={RUN} X-Attack-Stage=2") for a, b in logs])
            self.assertEqual(extract(plain), extract(tagged))
            self.assertEqual([r[:2] for r in rules(plain)], [r[:2] for r in rules(tagged)])
            self.assertTrue(all(e.correlation == {"exercise_run_id": RUN, "attack_stage": 2} for e in tagged))

    def test_host_activity_is_tied_to_the_remote_session_even_out_of_order(self):
        logs = [s.cron(T + 5, "user01", "recon-db"), s.ssh(T, "user01", "10.20.0.9", True, "recon-db"), s.cron(T + 6, "other", "recon-db")]
        self.assertEqual([e.actor for e in attribute_actors([normalize(*x) for x in logs])], ["10.20.0.9", "10.20.0.9", "host:recon-db"])

    def eve(self, kind, **more):
        return "suricata", json.dumps({"timestamp": "2026-12-01T02:00:10.000+0200", "event_type": kind, "src_ip": "10.20.0.9",
                                       "dest_ip": "10.10.0.20", "dest_port": 53, "proto": "UDP"} | more)

    def test_suricata_events(self):
        alert = {"signature": "X", "signature_id": 9, "severity": 1, "metadata": {"mitre_technique_id": ["T1071_004"]}}
        a, d7, d8, f = (normalize(*x) for x in (self.eve("alert", alert=alert), self.eve("dns", dns={"type": "query", "rrname": "A.b"}),
                        self.eve("dns", dns={"version": 3, "type": "request", "queries": [{"rrname": "A.b"}]}), self.eve("flow")))
        self.assertEqual((a.timestamp_utc, a.kind, a.mitre_hint, a.dst_ip), ("2026-12-01T00:00:10.000+00:00", "ids_alert", "T1071.004", "10.10.0.20"))
        self.assertEqual((d7.attrs, d8.attrs, f.kind), ({"qname": "a.b"}, {"qname": "a.b"}, "net_flow"))
        self.assertEqual(rules([a])[0][0], "T1071.004")
        low = normalize(*self.eve("alert", alert=alert | {"severity": 3}))
        self.assertEqual(rules([low]), [])

    def test_suricata_rejects_answers_noise_and_missing_time_zone(self):
        for bad in (self.eve("dns", dns={"type": "answer", "rrname": "a"}), self.eve("dns", dns={"type": "request", "queries": []}),
                    self.eve("stats"), self.eve("flow", timestamp="2026-12-01T00:00:10")):
            with self.assertRaises(ParseError):
                normalize(*bad)

    def test_same_dns_query_from_two_sensors_counts_once(self):
        one = [normalize(*s.dns(T + i, "10.20.0.9", f"q{i}.x")) for i in range(5)]
        two = [normalize(*self.eve("dns", dns={"type": "request", "queries": [{"rrname": f"q{i}.x"}]})) for i in range(5)]
        self.assertEqual(extract(one), extract(one + two))

    def test_real_auditd_line_keeps_its_user(self):
        from lab.collect import lines
        raw = ('node=blue-lab-ubuntu type=SYSCALL msg=audit(1798239548.536:347): arch=c000003e syscall=257 success=yes auid=1000 uid=0 '
               'comm="tee" exe="/usr/bin/tee" subj=unconfined key="cron_persist"\x1dARCH=x86_64 SYSCALL=openat AUID="labadmin" UID="root"')
        (line,) = lines(raw + "\n")
        e = normalize("linux", line)
        self.assertEqual((e.kind, e.user, e.process), ("cron_write", "labadmin", "tee"))

    WIN_XML = "/var/lib/purpleledger/datasets/auth-v4/dataset/heldout-windows-security.xml"

    @unittest.skipUnless(__import__("os").path.exists(WIN_XML), "Windows XML sample not on this machine")
    def test_windows_event_xml_sample(self):      # synthetic events in the real layout
        raws = [l.strip() for l in open(self.WIN_XML, encoding="utf-8", errors="replace") if l.strip().startswith("<Event")]
        events = [normalize("windows", r) for r in raws]
        self.assertEqual(len(events), 2377)
        kinds = collections.Counter(e.kind for e in events)
        self.assertEqual((kinds["auth_ok"], kinds["auth_fail"]), (771, 1606))
        e = events[0]
        self.assertEqual((e.kind, e.user, e.src_ip, e.host_id, e.timestamp_utc[:19]),
                         ("auth_ok", "h.costa97", "10.65.23.165", "srv-1502", "2026-11-02T01:30:30"))
        self.assertTrue(all(x.correlation == {"exercise_run_id": None, "attack_stage": None} for x in events))

    def test_windows_xml_and_json_agree(self):
        xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
               "<EventID>4625</EventID><TimeCreated SystemTime='2026-12-01T00:00:10.1234567Z'/>"
               "<Computer>DC01.lab.local</Computer></System><EventData>"
               "<Data Name='TargetUserName'>User01</Data><Data Name='IpAddress'>10.20.0.9</Data></EventData></Event>")
        a = normalize("windows", xml)
        b = normalize("windows", json.dumps({"EventID": 4625, "TimeCreated": "2026-12-01T00:00:10.123456+00:00",
                      "Computer": "dc01.lab.local", "EventData": {"TargetUserName": "User01", "IpAddress": "10.20.0.9"}}))
        self.assertEqual((a.kind, a.user, a.src_ip, a.host_id, a.timestamp_utc), ("auth_fail", "user01", "10.20.0.9", "dc01", b.timestamp_utc))

    def test_assets_match_contract(self):
        self.assertEqual(len(load_assets()), 5)
