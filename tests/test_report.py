import json
import shutil
import tempfile
import unittest
from pathlib import Path

from shipguard.report import RENDERERS, render
from shipguard.scanner import scan
from tests.helpers import SERVICE_JWT

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.result = scan(FIXTURES / "vibe_app")

    def test_text_report_names_the_rules_and_the_score(self):
        text = render(self.result, "text")
        self.assertIn("ShipGuard 1.0.0", text)
        self.assertIn("SHIP-001", text)
        self.assertIn(f"score {self.result.score}/100", text)
        self.assertIn("SUMMARY", text)

    def test_json_report_round_trips(self):
        payload = json.loads(render(self.result, "json"))
        self.assertEqual(payload["tool"]["name"], "ShipGuard")
        self.assertEqual(payload["score"], self.result.score)
        self.assertEqual(len(payload["findings"]), len(self.result.findings))
        self.assertTrue(all("rule_id" in f for f in payload["findings"]))

    def test_markdown_report_has_a_table_and_sections(self):
        text = render(self.result, "markdown")
        self.assertIn("| Severity | Rule |", text)
        self.assertIn("## Detail", text)

    def test_sarif_report_is_valid_sarif(self):
        payload = json.loads(render(self.result, "sarif"))
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "ShipGuard")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), len(self.result.rule_ids()))
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        for result in run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            location = result["locations"][0]["physicalLocation"]
            self.assertGreaterEqual(location["region"]["startLine"], 1)
            self.assertTrue(location["artifactLocation"]["uri"])

    def test_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(self.result, "xml")

    def test_every_renderer_is_registered(self):
        self.assertEqual(sorted(RENDERERS), ["json", "markdown", "sarif", "text"])

    def test_clean_result_says_so(self):
        text = render(scan(FIXTURES / "quiet_app"), "text")
        self.assertIn("verdict clean", text)
        self.assertIn("nothing to report", text)


class NoSecretLeakTests(unittest.TestCase):
    def test_reports_never_echo_a_raw_key(self):
        root = Path(tempfile.mkdtemp(prefix="shipguard-report-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "lib").mkdir()
        (root / "lib" / "admin.ts").write_text(
            f'export const admin = createClient(url, "{SERVICE_JWT}");\n'
            'export const stripe = new Stripe("sk_live_51ReportLeak0000000000");\n',
            encoding="utf-8",
        )
        result = scan(root)
        self.assertTrue(result.findings)
        for fmt in RENDERERS:
            output = render(result, fmt)
            self.assertNotIn(SERVICE_JWT, output, f"{fmt} leaked the JWT")
            self.assertNotIn("sk_live_51ReportLeak0000000000", output, f"{fmt} leaked the key")
