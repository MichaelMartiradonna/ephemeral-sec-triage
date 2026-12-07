"""Generate remediation-diffs.md, executive-summary.md, and triage-report.json."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from .normalizer import FindingCluster, NormalizedFinding
from .triage_engine import TriageRecommendation


def render_remediation_diffs(recommendations: list[TriageRecommendation]) -> str:
    lines = [
        "# Deduped Remediation Diffs (Human Review Required)",
        "",
        "> **Guardrail:** Proposed patches are generated for operator review only and are **never auto-applied**.",
        "",
    ]
    if not recommendations:
        lines.append("No actionable findings detected.")
        return "\n".join(lines) + "\n"

    for rec in recommendations:
        lines.extend(
            [
                f"## {rec.cluster_id} — `{rec.severity}` · `{rec.file_path}` ({rec.line_range})",
                "",
                f"- **Detectors:** {', '.join(rec.tools)}",
                f"- **Triage Engine:** `{rec.source}`",
                f"- **Gate Status:** `{rec.review_status}`",
                f"- **Summary:** {rec.summary}",
                f"- **False-Positive Assessment:** {rec.false_positive_assessment}",
                "",
                "```diff",
                rec.proposed_unified_diff.rstrip(),
                "```",
                "",
                f"**Verification Command:** `{rec.verification_command}`",
                "",
            ]
        )
    return "\n".join(lines)


def render_executive_summary(
    raw_findings: list[NormalizedFinding],
    unique_findings: list[NormalizedFinding],
    clusters: list[FindingCluster],
    recommendations: list[TriageRecommendation],
    run_metadata: dict[str, Any] | None = None,
) -> str:
    sev_counts = Counter(c.severity for c in clusters)
    tool_counts = Counter(f.tool for f in unique_findings)
    multi_tool = [c for c in clusters if len(c.tools) > 1]
    meta = run_metadata or {}

    lines = [
        "# Security Triage Executive Summary",
        "",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}",
        f"- **Execution Mode:** `{meta.get('mode', 'offline-dry-run')}`",
        f"- **Dead-Man's-Switch TTL:** `{meta.get('ttl_minutes', 30)} minutes max`",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Count |",
        "|---|---:|",
        f"| Raw Scanner Findings | {len(raw_findings)} |",
        f"| Exact-Deduplicated Findings | {len(unique_findings)} |",
        f"| Actionable Clusters (Cross-Tool Merged) | {len(clusters)} |",
        f"| Multi-Tool Corroborated Clusters | {len(multi_tool)} |",
        "",
        "## Severity Breakdown (Deduped Clusters)",
        "",
        "| Severity | Clusters | Action Priority |",
        "|---|---:|---|",
        f"| CRITICAL | {sev_counts.get('CRITICAL', 0)} | Immediate block & credential rotation |",
        f"| HIGH | {sev_counts.get('HIGH', 0)} | Remediate before merge/deploy |",
        f"| MEDIUM | {sev_counts.get('MEDIUM', 0)} | Schedule fix in current sprint |",
        f"| LOW / INFO | {sev_counts.get('LOW', 0) + sev_counts.get('INFO', 0)} | Hygiene backlog |",
        "",
        "## Scanner Coverage",
        "",
        f"- **Gitleaks:** {tool_counts.get('gitleaks', 0)} unique finding(s) *(raw secrets redacted before triage)*",
        f"- **Semgrep:** {tool_counts.get('semgrep', 0)} unique finding(s)",
        f"- **Trivy:** {tool_counts.get('trivy', 0)} unique finding(s)",
        "",
        "## Priority Action List",
        "",
    ]

    for rec in recommendations:
        lines.append(
            f"1. **[{rec.severity}] {rec.cluster_id}** (`{rec.file_path}` {rec.line_range}, via {', '.join(rec.tools)}): {rec.summary}"
        )

    lines.extend(
        [
            "",
            "---",
            "*Full unified diffs and verification commands are in `remediation-diffs.md`.*",
        ]
    )
    return "\n".join(lines) + "\n"


def write_triage_outputs(
    output_dir: Path,
    raw_findings: list[NormalizedFinding],
    unique_findings: list[NormalizedFinding],
    clusters: list[FindingCluster],
    recommendations: list[TriageRecommendation],
    run_metadata: dict[str, Any] | None = None,
) -> dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    diffs_path = output_dir / "remediation-diffs.md"
    summary_path = output_dir / "executive-summary.md"
    json_path = output_dir / "triage-report.json"

    diffs_path.write_text(render_remediation_diffs(recommendations), encoding="utf-8")
    summary_path.write_text(
        render_executive_summary(raw_findings, unique_findings, clusters, recommendations, run_metadata),
        encoding="utf-8",
    )
    json_path.write_text(
        json.dumps(
            {
                "metadata": run_metadata or {},
                "counts": {
                    "raw_findings": len(raw_findings),
                    "unique_findings": len(unique_findings),
                    "clusters": len(clusters),
                },
                "clusters": [c.to_dict() for c in clusters],
                "recommendations": [r.to_dict() for r in recommendations],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {
        "remediation_diffs": diffs_path,
        "executive_summary": summary_path,
        "triage_json": json_path,
    }
