"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .fixers import apply_fixes, plan_fixes, render_fix_plan
from .harness import render_matrix, run_harness
from .model import SEVERITY_ORDER
from .report import RENDERERS, render
from .rules import RULE_META
from .scanner import load_project, scan, scan_project


def default_fixtures_dir() -> Path:
    here = Path(__file__).resolve().parent
    for candidate in (here.parent / "fixtures", Path.cwd() / "fixtures"):
        if (candidate / "expectations.json").is_file():
            return candidate
    return here.parent / "fixtures"


def _write_or_print(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {out}")
    else:
        print(text)


def cmd_scan(args) -> int:
    result = scan(args.path)
    _write_or_print(render(result, args.format), args.out)
    if args.fail_on != "none" and result.findings:
        if SEVERITY_ORDER[result.verdict] >= SEVERITY_ORDER[args.fail_on]:
            print(
                f"shipguard: verdict {result.verdict} meets --fail-on {args.fail_on}",
                file=sys.stderr,
            )
            return 1
    return 0


def cmd_fix(args) -> int:
    project = load_project(args.path)
    before = scan_project(project)
    changes = plan_fixes(project, before.findings)
    print(render_fix_plan(changes))
    if not args.apply:
        if changes:
            print()
            print(f"{len(changes)} change(s) planned. Re-run with --apply to write them.")
        return 0
    if not changes:
        return 0
    written = apply_fixes(args.path, changes)
    after = scan(args.path)
    print()
    print(f"applied {len(written)} change(s): {', '.join(written)}")
    print(f"score {before.score}/100 ({before.verdict}) -> {after.score}/100 ({after.verdict})")
    print(f"findings {len(before.findings)} -> {len(after.findings)}")
    if after.findings:
        remaining = sorted({f.rule_id for f in after.findings})
        print(f"still open (needs a decision, not a patch): {', '.join(remaining)}")
    return 0


def cmd_harness(args) -> int:
    results = run_harness(args.fixtures or default_fixtures_dir())
    print(render_matrix(results))
    return 0 if all(r.ok for r in results) else 1


def cmd_rules(args) -> int:
    print(f"{'ID':<10}{'stage':<9}{'MITRE':<26}{'fix':<14}title")
    for rule_id in sorted(RULE_META):
        meta = RULE_META[rule_id]
        print(
            f"{meta.rule_id:<10}{meta.stage:<9}{', '.join(meta.mitre):<26}"
            f"{(meta.fix_id or '-'):<14}{meta.title}"
        )
    return 0


def cmd_demo(args) -> int:
    fixtures = Path(args.fixtures) if args.fixtures else default_fixtures_dir()
    results = run_harness(fixtures)
    print(render_matrix(results))
    print()
    target = fixtures / "vibe_app"
    if not target.is_dir():
        print(f"no demo fixture at {target}", file=sys.stderr)
        return 1
    print(render(scan(target), "text"))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shipguard",
        description="Security posture scanner for AI-built web apps. Static analysis only.",
    )
    parser.add_argument("--version", action="version", version=f"ShipGuard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="scan a project directory")
    scan_p.add_argument("path")
    scan_p.add_argument("--format", default="text", choices=sorted(RENDERERS))
    scan_p.add_argument("--out", default=None, help="write the report to a file")
    scan_p.add_argument(
        "--fail-on", default="none", choices=["none", "low", "medium", "high", "critical"],
        help="exit 1 when the verdict reaches this severity (for CI)",
    )
    scan_p.set_defaults(func=cmd_scan)

    fix_p = sub.add_parser("fix", help="show (and optionally apply) the mechanical fixes")
    fix_p.add_argument("path")
    fix_p.add_argument("--apply", action="store_true", help="write the changes")
    fix_p.set_defaults(func=cmd_fix)

    harness_p = sub.add_parser("harness", help="run every rule against the fixture apps")
    harness_p.add_argument("--fixtures", default=None)
    harness_p.set_defaults(func=cmd_harness)

    rules_p = sub.add_parser("rules", help="list the rules")
    rules_p.set_defaults(func=cmd_rules)

    demo_p = sub.add_parser("demo", help="harness matrix plus a full report on the demo app")
    demo_p.add_argument("--fixtures", default=None)
    demo_p.set_defaults(func=cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
