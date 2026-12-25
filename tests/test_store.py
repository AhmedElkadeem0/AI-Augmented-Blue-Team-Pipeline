import random
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from blue import pipeline as module, simulate as s
from blue.pipeline import Pipeline, load_assets
from tests.common import detector

IP = "10.20.4.44"


class Restart(unittest.TestCase):
    def setUp(self):
        self.out, self.p = Path(tempfile.mkdtemp()), None

    def tearDown(self):
        self.p.store.close()

    def start(self):
        """Open the same folder again, as a new process would."""
        if self.p:
            self.p.store.close()
        self.p = Pipeline(detector(), load_assets(), self.out, trusted=(), persist=True)
        return self.p

    def views(self):
        return [self.p.view(i) for i in self.p.incidents.values()]

    def test_everything_is_back_and_decisions_continue(self):
        p = self.start()
        attacks, noise = s.scenarios()
        logs = noise + [x for g in attacks.values() for x in g]
        result = p.ingest(logs, "b1")
        key = next(i["id"] for i in p.incidents.values() if i["actor"] == "10.20.2.77")
        p.decide(key, 0, True, "ana", "confirmed")
        before, events, enforced = self.views(), p.events, p.soar.enforced
        p = self.start()
        self.assertEqual((self.views(), p.events, p.soar.enforced), (before, events, enforced))
        self.assertEqual(p.ingest(logs, "b1"), result)      # a resent batch is still recognised
        self.assertEqual(len(p.events), len(events))
        with self.assertRaises(ValueError):                 # and a decision cannot be made twice
            p.decide(key, 0, False, "ana", "changed my mind")
        p.decide(key, 1, True, "ana", "confirmed")
        self.start()
        self.assertEqual(self.p.view(self.p.incidents[key])["residual_status"], "contained")
        self.assertGreaterEqual(self.p.incidents[key]["mttc"], 0)
        self.assertTrue(self.p.audit.verify())

    def test_release_is_remembered(self):
        p = self.start()
        p.ingest(s.scenarios()[0]["linux"], "x")
        i, = p.incidents.values()
        p.release(i["id"], 1, "ana", "false alarm")
        before = self.views()
        p = self.start()
        self.assertEqual((self.views(), p.soar.enforced, p.soar.released), (before, set(), {("block_ip", "10.20.3.88")}))

    def test_slow_campaign_is_followed_across_restarts(self):
        logs = s.campaign(random.Random(1), s.START, IP, "slow_tunnel")
        for i in range(0, len(logs), 15):       # no single run sees the 20 names the check needs
            self.start().ingest(logs[i:i + 15])
        i, = self.p.incidents.values()
        self.assertEqual(i["techniques"], ["T1071.004"])
        self.assertEqual(i["explanation"]["evidence_total"], len(logs))

    def test_failed_save_leaves_the_last_good_state(self):
        logs = s.scenarios()[0]["linux"]
        p = self.start()
        with patch.object(p.store, "save", side_effect=sqlite3.OperationalError("disk full")), self.assertRaises(sqlite3.OperationalError):
            p.ingest(logs, "x")
        p = self.start()
        self.assertEqual((p.events, p.incidents, p.batches), ([], {}, {}))
        p.ingest(logs, "x")
        self.assertEqual(len(p.incidents), 1)

    def test_partial_write_is_rolled_back(self):
        p = self.start()
        p.ingest(s.scenarios()[0]["linux"], "x")
        count = len(p.events)
        with self.assertRaises(sqlite3.IntegrityError):      # the events are written first, then the repeated batch fails
            p.store.save([], p.events, ("x", {}))
        self.assertEqual(len(self.start().events), count)

    def test_old_events_are_trimmed_on_disk_too(self):
        with patch.object(module, "MAX_EVENTS", 20):
            self.start().ingest(s.campaign(random.Random(1), s.START, IP, "slow_tunnel"))
            kept = self.p.events
            self.assertEqual(len(kept), 20)
            self.assertEqual(self.start().events, kept)

    def test_refuses_shared_damaged_or_foreign_files(self):
        self.start()
        with self.assertRaisesRegex(RuntimeError, "in use"):
            Pipeline(detector(), load_assets(), self.out, persist=True)
        for name, fill, message in (("damaged", lambda f: f.write_bytes(b"not a database" * 100), "cannot be read"),
                                    ("foreign", lambda f: sqlite3.connect(f).execute("PRAGMA user_version=99").connection.close(), "another version")):
            folder = self.out / name
            folder.mkdir()
            fill(folder / "state.db")
            with self.assertRaisesRegex(RuntimeError, message):
                Pipeline(detector(), load_assets(), folder, persist=True)

    def test_file_is_private_and_optional(self):
        self.start()
        self.assertEqual(stat.S_IMODE((self.out / "state.db").stat().st_mode), 0o600)
        folder = Path(tempfile.mkdtemp())
        Pipeline(detector(), load_assets(), folder)
        self.assertFalse((folder / "state.db").exists())


if __name__ == "__main__":
    unittest.main()
