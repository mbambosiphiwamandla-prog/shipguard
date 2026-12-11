"""Walk a project, run the rules, score the result."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import rules as rule_mod
from .model import Finding, ScanResult
from .score import score_findings

SKIP_DIRS = {
    "node_modules", ".git", ".next", "dist", "build", "out", "coverage",
    "venv", ".venv", "__pycache__", ".turbo", ".vercel", "vendor", ".svelte-kit",
    ".cache", ".parcel-cache", "target",
}
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "composer.lock", "poetry.lock", "Cargo.lock",
}
SKIP_NAME_RE = re.compile(
    r"(?:\.test\.|\.spec\.|\.d\.ts$|^__tests__$|\.min\.js$|\.min\.css$|\.map$)"
)
SCAN_EXTS = rule_mod.CODE_EXTS | {
    ".sql", ".json", ".prisma", ".yml", ".yaml", ".toml", ".rules", ".txt",
}
MAX_BYTES = 1_000_000


@dataclass
class Project:
    """Everything ShipGuard read, held in memory as text."""

    root: Path
    files: dict[str, str] = field(default_factory=dict)
    env_files: dict[str, str] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)

    def all_files(self):
        yield from self.files.items()
        yield from self.env_files.items()

    def code_files(self):
        for path, text in self.files.items():
            if Path(path).suffix in rule_mod.CODE_EXTS:
                yield path, text

    def sql_files(self):
        for path, text in self.files.items():
            if path.endswith(".sql"):
                yield path, text

    @property
    def file_count(self) -> int:
        return len(self.files) + len(self.env_files)


def _is_env_file(name: str) -> bool:
    if name == ".env.example" or name == ".env.sample":
        return False
    return name == ".env" or name.startswith(".env.")


def load_project(root: str | Path) -> Project:
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    project = Project(root=root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if name in SKIP_FILES or SKIP_NAME_RE.search(name):
                continue
            env = _is_env_file(name)
            if not (env or name == ".gitignore" or full.suffix in SCAN_EXTS):
                continue
            try:
                if full.stat().st_size > MAX_BYTES:
                    project.skipped.append(rel)
                    continue
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                project.skipped.append(rel)
                continue
            if env:
                project.env_files[rel] = text
            else:
                project.files[rel] = text
    return project


def scan_project(project: Project) -> ScanResult:
    findings: list[Finding] = []
    for rule in rule_mod.RULES_FUNCS:
        findings.extend(rule(project))
    findings = rule_mod.merge_findings(findings)
    findings.sort(key=lambda f: (-f.score, f.rule_id, f.path, f.line))
    score, verdict, stages = score_findings(findings)
    return ScanResult(
        root=str(project.root),
        files_scanned=project.file_count,
        findings=findings,
        score=score,
        verdict=verdict,
        stages=stages,
        skipped=project.skipped,
        rules_fired=len({f.rule_id for f in findings}),
    )


def scan(root: str | Path) -> ScanResult:
    return scan_project(load_project(root))
