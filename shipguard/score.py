"""App-level scoring: one number a person can act on."""

from __future__ import annotations

from .model import Finding, severity_for


def score_findings(findings: list[Finding]) -> tuple[int, str, list[str]]:
    """Return (score, verdict, stages).

    The app score starts at the worst single finding and adds five points for
    every additional stage that produced one. One exposed key is a fire. An
    exposed key plus an open table plus an unauthenticated route is a breach
    waiting for a crawler.
    """
    if not findings:
        return 0, "clean", []

    top = max(f.score for f in findings)
    stages = [s for s in ("exposure", "data", "entry", "auth", "config") if any(f.stage == s for f in findings)]
    score = min(100, top + 5 * (len(stages) - 1))
    return score, severity_for(score), stages
