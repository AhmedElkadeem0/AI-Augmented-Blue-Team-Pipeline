"""The recorded attacks: read as the network receiver would, and judged honestly."""
import unittest

from blue import evaluate_recorded as er
from blue.simulate import START, logon
from tests.common import detector

TASK = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{}</EventID>"
        "<TimeCreated SystemTime='2026-12-01T00:00:10.1234567Z'/><Computer>dc01</Computer></System><EventData><Data Name='SubjectUserName'>u</Data>"
        "<Data Name='TaskContent'>line one\nC:\\Users\\Public\\a.exe</Data></EventData></Event>")


class Recorded(unittest.TestCase):
    def test_counts_events_not_lines(self):
        events, total = er.read("LogName=Security\n" + TASK.format(4698) + "\n" + TASK.format(4699))
        self.assertEqual((len(events), total), (1, 2))
        big = TASK.format(4698).replace("line one", "x" * er.longest("windows"))
        self.assertEqual(er.read(big), ([], 1))

    def test_outcomes(self):
        task = er.read(TASK.format(4698))[0]
        self.assertEqual(er.judge(detector(), task, "T1053.005")[0], "named")
        self.assertEqual(er.judge(detector(), task, "T1547.001")[0], "flagged")
        self.assertEqual(er.judge(detector(), [], "T1053.005"), ("unread", None, []))
        quiet = er.attribute_actors([er.normalize(*logon(START, "u", "10.20.0.9", True))])
        self.assertEqual(er.judge(detector(), quiet, "T1110.003")[0], "missed")


if __name__ == "__main__":
    unittest.main()
