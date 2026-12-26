"""Syslog intake: vendor wrapping, framing, unknown senders, overload, and an attack that arrives over the network."""
import os
import socket
import time
import unittest
from io import BytesIO
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import api, simulate as s, syslog
from blue.normalize import normalize
from tests.common import detector, pipeline

DAI = "%SW_DAI-4-DHCP_SNOOPING_DENY: 2 Invalid ARPs (Res) on Gi1/0/5, vlan 10.([0050.56aa.0001/10.20.1.66/0050.56aa.0002/10.10.0.20/00:50:05 UTC])"
DENY = '%ASA-4-106023: Deny tcp src outside:10.20.0.9/4444 dst inside:10.10.0.20/22 by access-group "x"'


def until(check, seconds=20):
    end = time.time() + seconds
    while not check():
        if time.time() > end:
            raise AssertionError("timed out")
        time.sleep(.05)


class Unwrap(unittest.TestCase):
    def parsed(self, source, line):
        return normalize(source, syslog.unwrap(source, line, "10.10.0.7"))

    def test_cisco_forms(self):
        for line, host in ((f"<188>45: sw-lab: Dec  1 2026 00:50:05 UTC: {DAI}", "sw-lab"), (f"<188>45: *Dec  1 2026 00:50:05.123 UTC: {DAI}", "10.10.0.7"),
                           (f"<188>45: sw-lab: 000123: .Dec  1 2026 00:50:05.123: {DAI}", "sw-lab"), (f"<164>Dec 01 2026 00:50:05 asa-1 : {DENY}", "asa-1"),
                           (f"<164>Dec 01 2026 00:50:05: {DENY}", "10.10.0.7"), (f"<164>2026-12-01T00:50:05Z asa-1 : {DENY}", "asa-1")):
            e = self.parsed("cisco", line)
            self.assertEqual((e.host_id, e.timestamp_utc, e.kind), (host, "2026-12-01T00:50:05.000+00:00", "arp_invalid" if "DAI" in line else "net_deny"), line)
        for line in (f"<188>45: Dec  1 2026 00:50:05 CET: {DAI}", f"<188>45: Dec  1 00:50:05: {DAI}", "<188>junk", ""):      # wrong zone, no year
            with self.assertRaises(ValueError):
                self.parsed("cisco", line)

    def test_other_vendors(self):
        for source, raw in (s.dns(s.START, "10.20.0.9", "a.example"), s.logon(s.START, "u", "10.20.0.9", False), s.ssh(s.START, "u", "10.20.0.9", True, "recon-db")):
            header = {"windows": "<14>Dec  1 00:00:00 dc01 Security: ", "fortigate": "<189>", "linux": "<38>"}[source]
            want, got = normalize(source, raw), self.parsed(source, header + raw + "\n")
            self.assertEqual((got.kind, got.src_ip, got.host_id, got.timestamp_utc), (want.kind, want.src_ip, want.host_id, want.timestamp_utc))
        e = self.parsed("linux", "<38>1 2026-12-01T00:00:10.5+00:00 recon-db sshd 811 - - Failed password for u from 10.20.0.9 port 5 ssh2")
        self.assertEqual((e.kind, e.host_id, e.process), ("auth_fail", "recon-db", "sshd"))
        audit = s.setuid(s.START, "u", "recon-db", "/tmp/x")[0][1].replace(" SYSCALL=", "#035SYSCALL=")
        self.assertEqual(self.parsed("linux", f"<133>2026-12-01T00:00:10+00:00 recon-db audit {audit}").kind, "setuid_bit")
        e = self.parsed("suricata", '<13>Dec  1 00:00:00 ids suricata[9]: {"timestamp":"2026-12-01T00:00:10+0000","event_type":"dns","src_ip":"10.20.0.9","dest_ip":"10.10.0.2","dns":{"type":"query","rrname":"a.b"}}')
        self.assertEqual(e.kind, "dns_query")

    def test_tcp_framing(self):
        split = lambda data: list(syslog.frames(BytesIO(data)))
        self.assertEqual(split(b"<1>a\n<1>b\n"), [b"<1>a\n", b"<1>b\n"])
        self.assertEqual(split(b"5 <1>a\n6 <1>b\nc"), [b"<1>a\n", b"<1>b\nc"])
        for bad in (b"99999999 x", b"12x", b"70000 " + b"x" * 70000, b"50 short", b"<1>" + b"x" * 70000):
            self.assertEqual(split(bad), [])

    def test_windows_event_over_many_lines(self):
        split = lambda data, source="windows": list(syslog.frames(BytesIO(data), source))
        one, task = b"<14>dc01 <Event xmlns='x'><EventID>1</EventID></Event>\n", b"<Event>\n<EventData>\n\n12 lines\n</EventData></Event>\n"
        self.assertEqual(split(one + task + b"\n" + one), [one, task, one])
        self.assertEqual(split(b"<Event>\nnever ends\n" + one), [b"<Event>\nnever ends\n", one])
        self.assertEqual(split(b'{"EventID": 1}\n' + b"%d " % len(task) + task + one), [b'{"EventID": 1}\n', task, one])
        for bad in (b"<Event>\ncut off\n", b"<Event>\ncut o", b"<Event>\n" + b"x\n" * 70000):
            self.assertEqual(split(bad), [])
        self.assertEqual(split(b"<Event>\n</Event>\n", "linux"), [b"<Event>\n", b"</Event>\n"])      # only Windows logs span lines

    def test_settings(self):
        with patch.dict(os.environ, BLUE_SYSLOG_DEVICES="10.10.0.1=fortigate, 10.10.0.2=cisco"):
            self.assertEqual(syslog.registered(), {"10.10.0.1": "fortigate", "10.10.0.2": "cisco"})
        for bad in ("10.10.0.1", "10.10.0.1=junos", "fw=cisco"):
            with patch.dict(os.environ, BLUE_SYSLOG_DEVICES=bad), self.assertRaises((RuntimeError, ValueError)):
                syslog.registered()
        with patch.dict(os.environ, BLUE_SYSLOG_DEVICES=""):
            self.assertIsNone(syslog.start(None))


class Network(unittest.TestCase):
    def receiver(self, ingest, devices=None):
        r = syslog.Receiver(devices or {"127.0.0.1": "fortigate", "127.0.0.2": "cisco"}, ingest, port=0)
        self.addCleanup(r.stop)
        return r

    def send(self, r, address, lines, tcp=False):
        with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as c:
            c.bind((address, 0))
            c.connect(("127.0.0.1", r.port))
            for line in lines:
                c.sendall(line.encode() + (b"\n" if tcp else b""))

    def test_two_vendors_become_one_incident(self):
        p = pipeline()
        r = self.receiver(p.ingest)
        logs = s.scenarios()[0]["network"]
        self.send(r, "127.0.0.2", [f"<188>7: sw-lab: {raw.replace('UTC: sw-lab', 'UTC:', 1)}" for source, raw in logs if source == "cisco"])
        self.send(r, "127.0.0.1", ["<189>" + raw for source, raw in logs if source == "fortigate"], tcp=True)
        until(lambda: sum(d["used"] for d in r.status()["devices"]) == len(logs))
        i, = p.incidents.values()
        self.assertEqual((i["label"], i["actor"], set(i["techniques"])), ("malicious", "10.20.1.66", {"T1557.002", "T1071.004"}))

    def test_new_scheduled_task_arrives_whole(self):
        got = []
        r = self.receiver(lambda logs: got.extend(logs) or {"rejected": []}, {"127.0.0.1": "windows"})
        event = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4698</EventID>"
                 "<TimeCreated SystemTime='2026-12-01T00:00:10.1234567Z'/><Computer>dc01.lab</Computer></System><EventData><Data Name='SubjectUserName'>u</Data>"
                 "<Data Name='TaskName'>\\Updater</Data><Data Name='TaskContent'>&lt;Task&gt;\r\n  &lt;Command&gt;C:\\Users\\Public\\a.exe&lt;/Command&gt;\r\n&lt;/Task&gt;</Data></EventData></Event>")
        self.send(r, "127.0.0.1", ["<14>" + event] * 2, tcp=True)
        until(lambda: r.status()["devices"][0]["received"] >= 2 and len(got) >= 2)
        self.assertEqual(len(got), 2)
        for source, raw in got:
            e = normalize(source, raw)
            self.assertEqual((e.kind, e.host_id, e.mitre_hint), ("task_create", "dc01", "T1053.005"))
            self.assertIn("Public", e.attrs["value"])

    def test_strangers_are_ignored(self):
        got = []
        r = self.receiver(lambda logs: got.extend(logs) or {"rejected": []})
        self.send(r, "127.0.0.9", ["<189>date=x"])
        try:
            self.send(r, "127.0.0.9", ["<189>date=x"], tcp=True)
        except OSError:
            pass       # hung up on
        until(lambda: r.status()["unknown_senders"] >= 2)
        self.send(r, "127.0.0.1", ["<189>date=ok", "x" * 20000])
        until(lambda: r.status()["devices"][0]["used"] == 1 and r.status()["devices"][0]["too_long"] == 1)
        self.assertEqual(got, [("fortigate", "date=ok")])

    def test_overload_and_errors_do_not_stop_it(self):
        fail = [True]

        def ingest(logs):
            if fail[0]:
                time.sleep(.3)
                raise OSError("disk full")
            return {"rejected": []}
        with patch.object(syslog, "WAITING", 5), patch.object(syslog, "BATCH", 5):
            r = self.receiver(ingest)
            self.send(r, "127.0.0.1", ["<189>date=x"] * 200)
            until(lambda: r.status()["devices"][0]["dropped"] and r.status()["failed_batches"])
            until(lambda: r.status()["waiting"] == 0)
            fail[0] = False
            self.send(r, "127.0.0.1", ["<189>date=x"] * 40, tcp=True)      # TCP waits instead of losing lines
            until(lambda: r.status()["devices"][0]["used"] == 40)

    def test_stopping_analyses_what_is_waiting(self):
        got = []
        r = syslog.Receiver({"127.0.0.1": "fortigate"}, lambda logs: got.extend(logs) or {"rejected": []}, port=0)
        self.send(r, "127.0.0.1", ["<189>date=x"] * 50)
        until(lambda: r.status()["devices"][0]["received"] == 50)
        r.stop()
        self.assertEqual(len(got), 50)

    def test_api(self):
        analyst = {"Authorization": "Bearer a"}
        with patch.dict(os.environ, BLUE_ANALYST_TOKEN="a", BLUE_INGEST_TOKEN="i", BLUE_SYSLOG_DEVICES="127.0.0.1=fortigate", BLUE_SYSLOG_LISTEN="127.0.0.1:0"), \
             patch.object(api, "train", detector), patch.object(api, "Pipeline", lambda *_, **__: pipeline()), TestClient(api.app) as c:
            self.assertEqual(c.get("/api/v1/syslog").status_code, 401)
            status = lambda: c.get("/api/v1/syslog", headers=analyst).json()
            self.assertIsNone(status()["devices"][0]["last_seen"])
            with socket.socket(type=socket.SOCK_DGRAM) as u:
                for raw in [raw for source, raw in s.scenarios()[0]["network"] if source == "fortigate"] + ["noise"]:
                    u.sendto(b"<189>" + raw.encode(), ("127.0.0.1", status()["port"]))
            until(lambda: status()["devices"][0]["used"] == 50 and status()["devices"][0]["not_used"] == 1)
            self.assertEqual(c.get("/api/v1/incidents", headers=analyst).json()[0]["mitre_technique_id"], "T1071.004")


if __name__ == "__main__":
    unittest.main()
