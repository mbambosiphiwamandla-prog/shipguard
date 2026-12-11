import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from shipguard.fixers import apply_fixes, plan_fixes, render_fix_plan
from shipguard.scanner import load_project, scan, scan_project

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
NOW = datetime(2026, 12, 11, 21, 0, 0, tzinfo=timezone.utc)


def plan_for(root: Path):
    project = load_project(root)
    result = scan_project(project)
    return result, plan_fixes(project, result.findings, now=NOW)


class FixPlanTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="shipguard-fix-"))
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, relpath, text):
        path = self.root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_gitignore_fix_creates_the_file(self):
        self.write(".env", "KEY=value\n")
        _, changes = plan_for(self.root)
        gitignore = [c for c in changes if c.fix_id == "FIX-GITIGNORE"][0]
        self.assertEqual(gitignore.kind, "create")
        self.assertIn(".env", gitignore.new_text)
        self.assertIn("!.env.example", gitignore.new_text)

    def test_gitignore_fix_appends_only_what_is_missing(self):
        self.write(".env", "KEY=value\n")
        self.write(".gitignore", "node_modules\n.env\n")
        _, changes = plan_for(self.root)
        gitignore = [c for c in changes if c.fix_id == "FIX-GITIGNORE"][0]
        self.assertEqual(gitignore.kind, "modify")
        self.assertNotIn("\n.env\n.env.*", gitignore.new_text)

    def test_no_gitignore_fix_when_already_covered(self):
        self.write(".env", "KEY=value\n")
        self.write(".gitignore", ".env*\n!.env.example\n")
        _, changes = plan_for(self.root)
        self.assertEqual([c for c in changes if c.fix_id == "FIX-GITIGNORE"], [])

    def test_rls_fix_writes_a_migration_for_each_table(self):
        self.write("db/0001.sql", "create table public.a (id int);\ncreate table public.b (id int);\n")
        _, changes = plan_for(self.root)
        rls = [c for c in changes if c.fix_id == "FIX-RLS"][0]
        self.assertEqual(rls.kind, "create")
        self.assertTrue(rls.path.startswith("supabase/migrations/20261211210000_"))
        self.assertIn("alter table public.a enable row level security;", rls.new_text)
        self.assertIn("alter table public.b enable row level security;", rls.new_text)

    def test_firebase_fix_denies_the_root(self):
        self.write("database.rules.json", '{"rules": {".read": true, ".write": true, "x": {"y": 1}}}\n')
        _, changes = plan_for(self.root)
        firebase = [c for c in changes if c.fix_id == "FIX-FIREBASE"][0]
        data = json.loads(firebase.new_text)
        self.assertFalse(data["rules"][".read"])
        self.assertFalse(data["rules"][".write"])
        self.assertEqual(data["rules"]["x"], {"y": 1})

    def test_no_fixes_on_a_clean_project(self):
        self.write("app/page.tsx", "export default function Page() { return null; }\n")
        self.write(".gitignore", ".env*\n")
        _, changes = plan_for(self.root)
        self.assertEqual(changes, [])

    def test_empty_plan_explains_itself(self):
        self.assertIn("Nothing to fix", render_fix_plan([]))

    def test_plan_renders_a_diff(self):
        self.write(".env", "KEY=value\n")
        _, changes = plan_for(self.root)
        rendered = render_fix_plan(changes)
        self.assertIn("---", rendered)
        self.assertIn("+++", rendered)


class ApplyFixTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="shipguard-apply-")) / "app"
        shutil.copytree(FIXTURES / "rls_gap", self.root)
        self.addCleanup(shutil.rmtree, self.root.parent, True)

    def test_applying_the_rls_fix_clears_the_finding(self):
        before = scan(self.root)
        self.assertEqual(before.verdict, "high")
        changes = plan_fixes(load_project(self.root), before.findings, now=NOW)
        written = apply_fixes(self.root, changes)
        self.assertIn("supabase/migrations/20261211210000_shipguard_enable_rls.sql", written)
        after = scan(self.root)
        self.assertEqual((after.score, after.verdict, after.findings), (0, "clean", []))

    def test_applying_twice_is_a_no_op(self):
        before = scan(self.root)
        apply_fixes(self.root, plan_fixes(load_project(self.root), before.findings, now=NOW))
        again = scan(self.root)
        self.assertEqual(plan_fixes(load_project(self.root), again.findings, now=NOW), [])
