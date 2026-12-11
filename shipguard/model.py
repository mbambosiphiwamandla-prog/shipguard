"""Findings, rule metadata and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# The five stages a vibe-coded app leaks through, in the order an attacker
# walks them: what it hands out, what the database allows, what the API opens,
# how it decides who you are, and how it is configured.
STAGES = ("exposure", "data", "entry", "auth", "config")

STAGE_LABELS = {
    "exposure": "exposure (what the browser gets)",
    "data": "data (what the database allows)",
    "entry": "entry (what the API opens)",
    "auth": "auth (who the app thinks you are)",
    "config": "config (how the app is wired)",
}


def severity_for(score: int) -> str:
    """Severity is derived from the score a finding ends up with."""
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    stage: str
    mitre: tuple[str, ...]
    remediation: str
    fix_id: str | None = None


@dataclass
class Finding:
    rule_id: str
    title: str
    stage: str
    score: int
    path: str
    line: int
    evidence: str
    detail: str
    mitre: tuple[str, ...] = ()
    remediation: str = ""
    fix_id: str | None = None
    context: dict[str, Any] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        return severity_for(self.score)

    @property
    def locations(self) -> list[str]:
        locs = self.context.get("locations") or []
        if locs:
            return list(locs)
        return [f"{self.path}:{self.line}"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "stage": self.stage,
            "severity": self.severity,
            "score": self.score,
            "path": self.path,
            "line": self.line,
            "locations": self.locations,
            "evidence": self.evidence,
            "detail": self.detail,
            "mitre": list(self.mitre),
            "remediation": self.remediation,
            "fix_id": self.fix_id,
        }


@dataclass
class ScanResult:
    root: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = "clean"
    stages: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    rules_fired: int = 0

    @property
    def fixable(self) -> list[Finding]:
        return [f for f in self.findings if f.fix_id]

    def counts(self) -> dict[str, int]:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def rule_ids(self) -> list[str]:
        seen: list[str] = []
        for f in self.findings:
            if f.rule_id not in seen:
                seen.append(f.rule_id)
        return sorted(seen)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "verdict": self.verdict,
            "stages_covered": self.stages,
            "rules_fired": self.rules_fired,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
            "skipped": self.skipped,
        }
