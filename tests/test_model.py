import unittest

from shipguard.model import Finding, ScanResult, severity_for


class SeverityTests(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual(severity_for(100), "critical")
        self.assertEqual(severity_for(85), "critical")
        self.assertEqual(severity_for(84), "high")
        self.assertEqual(severity_for(60), "high")
        self.assertEqual(severity_for(59), "medium")
        self.assertEqual(severity_for(35), "medium")
        self.assertEqual(severity_for(34), "low")
        self.assertEqual(severity_for(0), "low")


def make_finding(**kwargs):
    base = dict(rule_id="SHIP-001", title="t", stage="exposure", score=90,
                path="a.ts", line=3, evidence="e", detail="d")
    base.update(kwargs)
    return Finding(**base)


class FindingTests(unittest.TestCase):
    def test_severity_comes_from_score(self):
        self.assertEqual(make_finding(score=90).severity, "critical")
        self.assertEqual(make_finding(score=40).severity, "medium")

    def test_locations_default_to_path_and_line(self):
        self.assertEqual(make_finding().locations, ["a.ts:3"])

    def test_locations_use_context_when_present(self):
        f = make_finding(context={"locations": ["a.ts:3", "b.ts:9"]})
        self.assertEqual(f.locations, ["a.ts:3", "b.ts:9"])

    def test_to_dict_is_json_ready(self):
        payload = make_finding(mitre=("T1078",)).to_dict()
        self.assertEqual(payload["mitre"], ["T1078"])
        self.assertEqual(payload["severity"], "critical")
        self.assertIn("remediation", payload)


class ScanResultTests(unittest.TestCase):
    def test_counts_and_rule_ids(self):
        result = ScanResult(root="x", files_scanned=3, findings=[
            make_finding(score=95),
            make_finding(rule_id="SHIP-006", score=80, stage="entry"),
            make_finding(rule_id="SHIP-006", score=50, stage="entry"),
        ])
        counts = result.counts()
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(counts["high"], 1)
        self.assertEqual(counts["medium"], 1)
        self.assertEqual(result.rule_ids(), ["SHIP-001", "SHIP-006"])

    def test_fixable_only_lists_findings_with_a_fix(self):
        result = ScanResult(root="x", files_scanned=1, findings=[
            make_finding(fix_id="FIX-RLS"),
            make_finding(rule_id="SHIP-006"),
        ])
        self.assertEqual([f.fix_id for f in result.fixable], ["FIX-RLS"])

    def test_empty_result_serialises(self):
        payload = ScanResult(root="x", files_scanned=0).to_dict()
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["score"], 0)
