"""The figures on the Detection quality page."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from blue import quality


class Quality(unittest.TestCase):
    def setUp(self):
        r = quality.report(SimpleNamespace(high=0, low=0), .9)
        self.running = SimpleNamespace(high=r["thresholds"]["malicious"], low=r["thresholds"]["uncertain"])
        self.r = quality.report(self.running, .9)

    def test_parts_add_up_to_the_measured_totals(self):
        for side, groups in (("attack", ["attacks"]), ("normal", ["normal"])):
            for v in ("malicious", "uncertain", "benign"):
                self.assertEqual(sum(row[v] for g in groups for row in self.r[g]), self.r["matrix"][side][v])
        self.assertEqual([sum(m.values()) for m in self.r["matrix"].values()], [600, 600])
        for row in self.r["slow"] + self.r["normal_days"]:
            self.assertEqual((row["malicious"], row["uncertain"] + row["benign"]), (0, 40))

    def test_sweep_agrees_with_the_confusion_matrix_at_the_chosen_threshold(self):
        s, model = self.r["sweep"], self.r["methods"][1]
        n = s["threshold"].index(self.running.high)
        self.assertEqual((s["missed"][n], s["false_alarms"][n]), (model["FN"], model["FP"]))
        self.assertEqual(s["missed"], sorted(s["missed"]))
        self.assertEqual(s["false_alarms"], sorted(s["false_alarms"], reverse=True))

    def test_says_when_the_figures_describe_another_detector(self):
        self.assertFalse(quality.report(SimpleNamespace(high=.6, low=self.running.low), .9)["current"])
        with patch.object(quality, "CODE", "changed"):
            self.assertFalse(quality.report(self.running, .9)["current"])


if __name__ == "__main__":
    unittest.main()
