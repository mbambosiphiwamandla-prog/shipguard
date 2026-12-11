"""Mechanical fixes.

Only the three findings that can be fixed without guessing at the app's intent
are fixable: a missing .gitignore rule, missing row level security on tables
that already exist, and Firebase rules that say `true`. Everything else needs a
human decision about who should be allowed to see what, so ShipGuard writes the
diff and stops.
"""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .model import Finding

GITIGNORE_HEADER = "# Added by ShipGuard: keep environment files out of git"
GITIGNORE_LINES = (".env", ".env.*", "!.env.example")


@dataclass
class FixChange:
    fix_id: str
    path: str
    kind: str  # "create" | "modify"
    summary: str
    diff: str
    new_text: str


def _diff(old: str, new: str, path: str, kind: str) -> str:
    fromfile = "/dev/null" if kind == "create" else f"a/{path}"
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=fromfile,
            tofile=f"b/{path}",
        )
    )


def _gitignore_line_covered(line: str, present: set[str]) -> bool:
    """A pattern already in the file may cover the line we were going to add."""
    if line in present:
        return True
    if line.startswith(".env") and (".env*" in present or "*/.env*" in present):
        return True
    if line == ".env" and "*.env" in present:
        return True
    return False


def _plan_gitignore(project) -> FixChange | None:
    if not project.env_files:
        return None
    existing = project.files.get(".gitignore", "")
    present = {line.strip() for line in existing.splitlines()}
    missing = [line for line in GITIGNORE_LINES if not _gitignore_line_covered(line, present)]
    if not missing:
        return None
    prefix = "" if not existing else ("" if existing.endswith("\n") else "\n")
    new_text = existing + prefix + GITIGNORE_HEADER + "\n" + "\n".join(missing) + "\n"
    kind = "modify" if existing else "create"
    return FixChange(
        fix_id="FIX-GITIGNORE",
        path=".gitignore",
        kind=kind,
        summary="keep .env files out of git",
        diff=_diff(existing, new_text, ".gitignore", kind),
        new_text=new_text,
    )


def _plan_rls(project, findings: list[Finding], now: datetime | None = None) -> FixChange | None:
    tables = sorted({f.context.get("table") for f in findings if f.rule_id == "SHIP-003" and f.context.get("table")})
    if not tables:
        return None
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%d%H%M%S")
    path = f"supabase/migrations/{stamp}_shipguard_enable_rls.sql"
    lines = [
        "-- Added by ShipGuard.",
        "-- Row level security was never enabled on these tables, so the anon key",
        "-- (which ships to every browser) could read and write all of them.",
        "-- RLS on with no policies denies every client request: add the policies",
        "-- the app needs next, for example using (auth.uid() = user_id).",
        "",
    ]
    lines += [f"alter table public.{t} enable row level security;" for t in tables]
    new_text = "\n".join(lines) + "\n"
    return FixChange(
        fix_id="FIX-RLS",
        path=path,
        kind="create",
        summary=f"enable row level security on {len(tables)} table(s): {', '.join(tables)}",
        diff=_diff("", new_text, path, "create"),
        new_text=new_text,
    )


def _plan_firebase(project) -> list[FixChange]:
    changes: list[FixChange] = []
    for path, text in project.files.items():
        if not path.endswith(".rules.json"):
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        rules = data.get("rules") if isinstance(data, dict) else None
        if not isinstance(rules, dict):
            continue
        changed = False
        for key in (".read", ".write"):
            if rules.get(key) is True:
                rules[key] = False
                changed = True
        if not changed:
            continue
        new_text = json.dumps(data, indent=2) + "\n"
        changes.append(FixChange(
            fix_id="FIX-FIREBASE",
            path=path,
            kind="modify",
            summary="deny reads and writes at the rules root, then re-open per path",
            diff=_diff(text, new_text, path, "modify"),
            new_text=new_text,
        ))
    return changes


def plan_fixes(project, findings: list[Finding], now: datetime | None = None) -> list[FixChange]:
    changes: list[FixChange] = []
    for planner in (_plan_gitignore(project), _plan_rls(project, findings, now)):
        if planner:
            changes.append(planner)
    changes.extend(_plan_firebase(project))
    return changes


def apply_fixes(root: str | Path, changes: list[FixChange]) -> list[str]:
    root = Path(root)
    written: list[str] = []
    for change in changes:
        target = root / change.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(change.new_text, encoding="utf-8")
        written.append(change.path)
    return written


def render_fix_plan(changes: list[FixChange]) -> str:
    if not changes:
        return "Nothing to fix mechanically: every finding needs a decision about who may see what."
    out = []
    for change in changes:
        out.append(f"{change.fix_id}  {change.path}")
        out.append(f"  {change.summary}")
        for line in change.diff.splitlines():
            out.append(f"  {line}")
        out.append("")
    return "\n".join(out).rstrip()
