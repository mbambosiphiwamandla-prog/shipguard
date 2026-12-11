import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from shipguard.cli import main

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(argv)
    return code, out.getvalue()


class ScanCommandTests(unittest.TestCase):
    def test_clean_project_exits_zero(self):
        code, out = run(["scan", str(FIXTURES / "quiet_app")])
        self.assertEqual(code, 0)
        self.assertIn("verdict clean", out)

    def test_fail_on_critical_trips(self):
        code, _ = run(["scan", str(FIXTURES / "vibe_app"), "--fail-on", "critical"])
        self.assertEqual(code, 1)

    def test_fail_on_critical_passes_on_a_clean_app(self):
        code, _ = run(["scan", str(FIXTURES / "quiet_app"), "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_json_output_to_a_file(self):
        target = Path(tempfile.mkdtemp(prefix="shipguard-cli-")) / "report.json"
        self.addCleanup(shutil.rmtree, target.parent, True)
        code, out = run(["scan", str(FIXTURES / "rls_gap"), "--format", "json", "--out", str(target)])
        self.assertEqual(code, 0)
        self.assertIn("wrote", out)
        payload = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(payload["verdict"], "high")


class FixCommandTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="shipguard-cli-")) / "app"
        shutil.copytree(FIXTURES / "rls_gap", self.root)
        self.addCleanup(shutil.rmtree, self.root.parent, True)

    def test_dry_run_writes_nothing(self):
        before = sorted(p.name for p in self.root.rglob("*"))
        code, out = run(["fix", str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("Re-run with --apply", out)
        self.assertEqual(sorted(p.name for p in self.root.rglob("*")), before)

    def test_apply_reports_before_and_after(self):
        code, out = run(["fix", str(self.root), "--apply"])
        self.assertEqual(code, 0)
        self.assertIn("score 78/100 (high) -> 0/100 (clean)", out)
        self.assertTrue(list((self.root / "supabase" / "migrations").glob("*_shipguard_enable_rls.sql")))


class OtherCommandTests(unittest.TestCase):
    def test_rules_lists_twelve(self):
        code, out = run(["rules"])
        self.assertEqual(code, 0)
        self.assertEqual(sum(1 for line in out.splitlines() if line.startswith("SHIP-")), 12)

    def test_harness_passes(self):
        code, out = run(["harness", "--fixtures", str(FIXTURES)])
        self.assertEqual(code, 0)
        self.assertIn("fixtures behaved as documented", out)

    def test_demo_prints_matrix_and_a_report(self):
        code, out = run(["demo", "--fixtures", str(FIXTURES)])
        self.assertEqual(code, 0)
        self.assertIn("fixtures behaved as documented", out)
        self.assertIn("SHIP-001", out)

    def test_version_flag_exits_cleanly(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("ShipGuard", out.getvalue())
