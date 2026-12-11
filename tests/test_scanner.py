import tempfile
import unittest
from pathlib import Path
from unittest import mock

from shipguard.scanner import load_project, scan


class LoadProjectTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="shipguard-scan-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, True))

    def write(self, relpath, text="x"):
        path = self.root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_skips_dependency_and_build_directories(self):
        self.write("app/page.tsx")
        self.write("node_modules/pkg/index.js")
        self.write(".next/server/page.js")
        self.write(".git/config")
        project = load_project(self.root)
        self.assertEqual(list(project.files), ["app/page.tsx"])

    def test_skips_lockfiles_and_test_files(self):
        self.write("package-lock.json", "{}")
        self.write("lib/db.test.ts", "x")
        self.write("lib/db.ts", "x")
        self.assertEqual(list(load_project(self.root).files), ["lib/db.ts"])

    def test_env_files_are_kept_separate_from_source(self):
        self.write(".env.local", "A=1\n")
        self.write(".env.example", "A=\n")
        project = load_project(self.root)
        self.assertIn(".env.local", project.env_files)
        self.assertNotIn(".env.example", project.env_files)
        self.assertNotIn(".env.example", project.files)

    def test_gitignore_is_read(self):
        self.write(".gitignore", ".env*\n")
        self.assertIn(".gitignore", load_project(self.root).files)

    def test_file_count_covers_both_maps(self):
        self.write("a.ts", "x")
        self.write(".env", "A=1\n")
        self.assertEqual(load_project(self.root).file_count, 2)

    def test_oversized_files_are_skipped_not_crashed(self):
        self.write("big.ts", "x" * 50)
        with mock.patch("shipguard.scanner.MAX_BYTES", 10):
            project = load_project(self.root)
        self.assertEqual(project.files, {})
        self.assertEqual(project.skipped, ["big.ts"])

    def test_missing_directory_raises(self):
        with self.assertRaises(NotADirectoryError):
            load_project(self.root / "nope")


class ScanTests(unittest.TestCase):
    def test_scan_reports_worst_first(self):
        root = Path(tempfile.mkdtemp(prefix="shipguard-scan-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        (root / "app").mkdir()
        (root / "app" / "api").mkdir()
        (root / "app" / "api" / "route.ts").write_text(
            'export async function POST() { await db.from("t").insert({}); }\n', encoding="utf-8"
        )
        (root / "lib").mkdir()
        (root / "lib" / "db.ts").write_text(
            "db.query(`select * from t where id = '${id}'`);\n", encoding="utf-8"
        )
        result = scan(root)
        scores = [f.score for f in result.findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertGreaterEqual(result.rules_fired, 2)

    def test_clean_project_scores_zero(self):
        root = Path(tempfile.mkdtemp(prefix="shipguard-scan-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        (root / "app").mkdir()
        (root / "app" / "page.tsx").write_text("export default function Page() { return null; }\n", encoding="utf-8")
        result = scan(root)
        self.assertEqual((result.score, result.verdict), (0, "clean"))
