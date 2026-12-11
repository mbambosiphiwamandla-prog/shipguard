import json
import shutil
import tempfile
import unittest
from pathlib import Path

from shipguard.harness import load_expectations, render_matrix, run_harness

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


class HarnessTests(unittest.TestCase):
    def test_every_fixture_behaves_as_documented(self):
        results = run_harness(FIXTURES)
        failures = [r for r in results if not r.ok]
        self.assertEqual(failures, [], f"fixtures failed: {[r.name for r in failures]}")

    def test_all_twelve_rules_are_covered_by_the_fixtures(self):
        fired = set()
        for result in run_harness(FIXTURES):
            fired.update(result.fired)
        self.assertEqual(fired, {f"SHIP-{i:03d}" for i in range(1, 13)})

    def test_quiet_app_is_clean(self):
        quiet = [r for r in run_harness(FIXTURES) if r.name == "quiet_app"][0]
        self.assertEqual((quiet.score, quiet.verdict, quiet.fired), (0, "clean", []))

    def test_matrix_summary_counts_passes(self):
        results = run_harness(FIXTURES)
        text = render_matrix(results)
        self.assertIn(f"{len(results)}/{len(results)} fixtures behaved as documented.", text)
        self.assertIn("PASS", text)

    def test_expectations_are_json(self):
        data = load_expectations(FIXTURES)
        self.assertIn("vibe_app", data)
        self.assertEqual(len(data["vibe_app"]["rules"]), 12)

    def test_missing_expectations_file_raises(self):
        empty = Path(tempfile.mkdtemp(prefix="shipguard-harness-"))
        self.addCleanup(shutil.rmtree, empty, True)
        with self.assertRaises(FileNotFoundError):
            run_harness(empty)

    def test_missing_fixture_directory_raises(self):
        root = Path(tempfile.mkdtemp(prefix="shipguard-harness-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "expectations.json").write_text(json.dumps({"ghost_app": {"rules": []}}), encoding="utf-8")
        with self.assertRaises(FileNotFoundError):
            run_harness(root)
