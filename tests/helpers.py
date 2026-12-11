"""Shared test helpers: build a throwaway project from a dict of files."""

from __future__ import annotations

import base64
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from shipguard.scanner import load_project, scan_project


def b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


def make_jwt(role: str, ref: str = "testref") -> str:
    header = b64({"alg": "HS256", "typ": "JWT"})
    payload = b64({"iss": "supabase", "ref": ref, "role": role, "iat": 1700000000, "exp": 2000000000})
    return f"{header}.{payload}.{'S' * 43}"


SERVICE_JWT = make_jwt("service_role")
ANON_JWT = make_jwt("anon")


class ProjectCase(unittest.TestCase):
    """Writes files into a temp dir, scans them, and cleans up."""

    def scan(self, files: dict[str, str]):
        root = Path(tempfile.mkdtemp(prefix="shipguard-test-"))
        self.addCleanup(shutil.rmtree, root, True)
        for relpath, text in files.items():
            path = root / relpath
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return scan_project(load_project(root))

    def findings_for(self, files: dict[str, str], rule_id: str):
        return [f for f in self.scan(files).findings if f.rule_id == rule_id]
