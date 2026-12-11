"""Report writers: text, JSON, Markdown, SARIF."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .model import STAGE_LABELS, Finding, ScanResult

SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _wrap(text: str, width: int = 96, indent: str = "      ") -> str:
    words = text.split()
    lines, cur = [], ""
    for word in words:
        if cur and len(cur) + 1 + len(word) > width:
            lines.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}".strip()
    if cur:
        lines.append(cur)
    return "\n".join(indent + line for line in lines)


def render_text(result: ScanResult) -> str:
    out: list[str] = []
    out.append(f"ShipGuard {__version__}")
    out.append(f"{result.root}  {result.files_scanned} file(s) scanned")
    if result.findings:
        stages = ", ".join(result.stages)
        out.append(
            f"score {result.score}/100  verdict {result.verdict}  "
            f"rules fired {result.rules_fired}  stages covered {len(result.stages)}/5 ({stages})"
        )
    else:
        out.append("score 0/100  verdict clean  no findings")

    for finding in result.findings:
        out.append("")
        out.append(
            f"  {SEVERITY_LABEL[finding.severity]:<8} {finding.rule_id}  "
            f"{finding.title}  [{', '.join(finding.mitre)}]"
        )
        for loc in finding.locations:
            out.append(f"      {loc}")
        out.append(f"      evidence: {finding.evidence}")
        out.append(_wrap(finding.detail))
        if finding.fix_id:
            out.append(_wrap(f"fix: {finding.remediation}"))
            out.append(f"      mechanical fix available ({finding.fix_id})")

    out.append("")
    counts = result.counts()
    if result.findings:
        out.append(
            f"SUMMARY  rules fired {result.rules_fired}  "
            f"stages covered {len(result.stages)}/5 "
            f"({', '.join(result.stages)})"
        )
        out.append(
            f"  severities: critical {counts['critical']}, high {counts['high']}, "
            f"medium {counts['medium']}, low {counts['low']}"
        )
        if result.fixable:
            ids = sorted({f.fix_id for f in result.fixable})
            out.append(
                f"  {len(result.fixable)} finding(s) have a mechanical fix "
                f"({', '.join(ids)}) - run `python3 -m shipguard fix <path>` for the diff"
            )
    else:
        out.append("SUMMARY  nothing to report")
    if result.skipped:
        out.append(f"  skipped {len(result.skipped)} file(s): {', '.join(result.skipped[:5])}")
    return "\n".join(out)


def render_json(result: ScanResult) -> str:
    payload: dict[str, Any] = {
        "tool": {"name": "ShipGuard", "version": __version__},
        "target": result.root,
        "files_scanned": result.files_scanned,
        "score": result.score,
        "verdict": result.verdict,
        "stages_covered": result.stages,
        "rules_fired": result.rules_fired,
        "counts": result.counts(),
        "findings": [f.to_dict() for f in result.findings],
        "skipped": result.skipped,
    }
    return json.dumps(payload, indent=2)


def render_markdown(result: ScanResult) -> str:
    out = [
        f"# ShipGuard report",
        "",
        f"- **Target:** `{result.root}`",
        f"- **Files scanned:** {result.files_scanned}",
        f"- **Score:** {result.score}/100",
        f"- **Verdict:** {result.verdict}",
        f"- **Stages covered:** {len(result.stages)}/5",
        "",
    ]
    if not result.findings:
        out.append("No findings.")
        return "\n".join(out)
    out.append("| Severity | Rule | Finding | Where | Score |")
    out.append("|---|---|---|---|---|")
    for f in result.findings:
        where = "<br>".join(f.locations)
        out.append(
            f"| {f.severity} | {f.rule_id} | {f.title} | `{where}` | {f.score} |"
        )
    out.append("")
    out.append("## Detail")
    for f in result.findings:
        out.append("")
        out.append(f"### {f.rule_id} - {f.title}")
        out.append("")
        out.append(f"- Severity: **{f.severity}** ({f.score}/100)")
        out.append(f"- Stage: {STAGE_LABELS.get(f.stage, f.stage)}")
        out.append(f"- MITRE ATT&CK: {', '.join(f.mitre)}")
        out.append(f"- Location: `{', '.join(f.locations)}`")
        out.append(f"- Evidence: `{f.evidence}`")
        out.append("")
        out.append(f.detail)
        out.append("")
        out.append(f"**Fix:** {f.remediation}")
    return "\n".join(out)


def render_sarif(result: ScanResult) -> str:
    rule_index: dict[str, int] = {}
    sarif_rules: list[dict[str, Any]] = []
    for f in result.findings:
        if f.rule_id in rule_index:
            continue
        rule_index[f.rule_id] = len(sarif_rules)
        sarif_rules.append({
            "id": f.rule_id,
            "name": f.title.replace(" ", ""),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.remediation},
            "helpUri": "https://github.com/mbambosiphiwamandla-prog/shipguard#the-rules",
            "properties": {
                "stage": f.stage,
                "severity": f.severity,
                "score": f.score,
                "tags": list(f.mitre),
            },
        })

    results = []
    for f in result.findings:
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": rule_index[f.rule_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.detail} Evidence: {f.evidence}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc.split(":")[0]},
                    "region": {"startLine": int(loc.rsplit(":", 1)[1])},
                }
            } for loc in f.locations],
            "properties": {"score": f.score, "severity": f.severity, "stage": f.stage},
        })

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ShipGuard",
                    "version": __version__,
                    "informationUri": "https://github.com/mbambosiphiwamandla-prog/shipguard",
                    "rules": sarif_rules,
                }
            },
            "results": results,
            "properties": {"score": result.score, "verdict": result.verdict},
        }],
    }
    return json.dumps(payload, indent=2)


RENDERERS = {
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
    "sarif": render_sarif,
}


def render(result: ScanResult, fmt: str = "text") -> str:
    try:
        return RENDERERS[fmt](result)
    except KeyError:
        raise ValueError(f"unknown format: {fmt} (choose from {', '.join(RENDERERS)})")
