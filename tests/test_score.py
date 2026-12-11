import unittest

from shipguard.model import Finding
from shipguard.score import score_findings


def finding(score, stage):
    return Finding(rule_id="SHIP-001", title="t", stage=stage, score=score,
                   path="a", line=1, evidence="e", detail="d")


class ScoreTests(unittest.TestCase):
    def test_no_findings_is_clean(self):
        self.assertEqual(score_findings([]), (0, "clean", []))

    def test_single_finding_keeps_its_score(self):
        score, verdict, stages = score_findings([finding(78, "data")])
        self.assertEqual((score, verdict, stages), (78, "high", ["data"]))

    def test_each_extra_stage_adds_five(self):
        score, verdict, stages = score_findings([
            finding(60, "data"), finding(60, "entry"), finding(60, "auth"),
        ])
        self.assertEqual(score, 70)
        self.assertEqual(verdict, "high")
        self.assertEqual(stages, ["data", "entry", "auth"])

    def test_duplicate_stages_do_not_stack(self):
        score, _, stages = score_findings([finding(60, "data"), finding(90, "data")])
        self.assertEqual(score, 90)
        self.assertEqual(stages, ["data"])

    def test_score_saturates_at_one_hundred(self):
        score, verdict, _ = score_findings([finding(95, s) for s in ("exposure", "data", "entry", "auth", "config")])
        self.assertEqual((score, verdict), (100, "critical"))

    def test_stages_come_out_in_attack_order(self):
        _, _, stages = score_findings([finding(50, "config"), finding(50, "exposure")])
        self.assertEqual(stages, ["exposure", "config"])
