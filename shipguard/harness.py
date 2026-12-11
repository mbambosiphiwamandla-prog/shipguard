"""The fixture harness.

A rule that fires on the demo app proves nothing. This runs every rule against
seven small synthetic apps - one well-built, one that gets everything wrong,
and five that each break one thing - and checks that each rule fires where it
should and stays quiet where it should not.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .scanner import load_project, scan_project

EXPECTATIONS = "expectations.json"


@dataclass
class FixtureResult:
    name: str
    files: int
    score: int
    verdict: str
    fired: list[str] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def ok(self) -> bool:
        return not self.missed and not self.unexpected


def load_expectations(fixtures_dir: str | Path) -> dict:
    path = Path(fixtures_dir) / EXPECTATIONS
    if not path.is_file():
        raise FileNotFoundError(f"no {EXPECTATIONS} in {fixtures_dir}")
    return json.loads(path.read_text(encoding="utf-8"))


def run_harness(fixtures_dir: str | Path) -> list[FixtureResult]:
    fixtures_dir = Path(fixtures_dir)
    expectations = load_expectations(fixtures_dir)
    results: list[FixtureResult] = []
    for name in sorted(expectations):
        fixture = fixtures_dir / name
        if not fixture.is_dir():
            raise FileNotFoundError(f"fixture missing: {fixture}")
        spec = expectations[name]
        expected = list(spec.get("rules", []))
        project = load_project(fixture)
        result = scan_project(project)
        fired = result.rule_ids()
        results.append(FixtureResult(
            name=name,
            files=result.files_scanned,
            score=result.score,
            verdict=result.verdict,
            fired=fired,
            missed=[r for r in expected if r not in fired],
            unexpected=[r for r in fired if r not in expected],
            note=spec.get("note", ""),
        ))
    return results


def render_matrix(results: list[FixtureResult]) -> str:
    width = max([len(r.name) for r in results] + [7]) + 2
    header = f"{'fixture':<{width}}{'files':>6}{'score':>7}  {'verdict':<9}{'fired':>6}{'missed':>7}{'unexpected':>12}  result"
    lines = [header]
    for r in results:
        lines.append(
            f"{r.name:<{width}}{r.files:>6}{r.score:>7}  {r.verdict:<9}"
            f"{len(r.fired):>6}{len(r.missed):>7}{len(r.unexpected):>12}  "
            f"{'PASS' if r.ok else 'FAIL'}"
        )
    passed = sum(1 for r in results if r.ok)
    lines.append("")
    lines.append(f"{passed}/{len(results)} fixtures behaved as documented.")
    failures = [r for r in results if not r.ok]
    for r in failures:
        if r.missed:
            lines.append(f"  {r.name}: expected but did not fire: {', '.join(r.missed)}")
        if r.unexpected:
            lines.append(f"  {r.name}: fired but not expected: {', '.join(r.unexpected)}")
    return "\n".join(lines)
