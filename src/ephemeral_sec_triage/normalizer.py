"""Normalize, redact secrets, deduplicate, and cluster Gitleaks, Semgrep, and Trivy JSON."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any

SEVERITY_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}

# Fallback secret patterns so even non-Gitleaks snippets never leak credentials into prompts/reports.
INLINE_SECRET_PATTERNS = [
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(ghp_[A-Za-z0-9]{20,})"),
    re.compile(r"(sk-[A-Za-z0-9]{16,})"),
    re.compile(r"(EXAMPLE_FAKE_[A-Z0-9_]+)"),
]


@dataclass(frozen=True)
class NormalizedFinding:
    finding_id: str
    tool: str
    rule_id: str
    severity: str
    category: str
    file_path: str
    start_line: int
    end_line: int
    title: str
    description: str
    cwe_or_cve: str
    code_snippet: str
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FindingCluster:
    cluster_id: str
    severity: str
    file_path: str
    start_line: int
    end_line: int
    category: str
    tools: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    findings: list[NormalizedFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "severity": self.severity,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "category": self.category,
            "tools": self.tools,
            "rule_ids": self.rule_ids,
            "findings": [f.to_dict() for f in self.findings],
        }


def normalize_severity(raw: str | None) -> str:
    if not raw:
        return "MEDIUM"
    val = raw.strip().upper()
    mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "WARN": "MEDIUM",
        "NOTE": "LOW",
        "UNKNOWN": "LOW",
    }
    val = mapping.get(val, val)
    return val if val in SEVERITY_RANK else "MEDIUM"


def redact_secret_value(text: str, known_secret: str | None = None) -> str:
    """Mask known secrets and common token patterns before any LLM prompt or report."""
    cleaned = text or ""
    if known_secret and len(known_secret) >= 4:
        cleaned = cleaned.replace(known_secret, "[REDACTED_SECRET]")
    for pattern in INLINE_SECRET_PATTERNS:
        cleaned = pattern.sub("[REDACTED_SECRET]", cleaned)
    return cleaned


def _compute_fingerprint(tool: str, rule_id: str, file_path: str, start_line: int) -> str:
    raw = f"{tool.lower()}|{rule_id.strip()}|{file_path.replace('\\', '/').strip()}|{start_line}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def parse_gitleaks(data: Any) -> list[NormalizedFinding]:
    """Parse Gitleaks JSON array while strictly redacting raw secret material."""
    if not isinstance(data, list):
        return []
    findings: list[NormalizedFinding] = []
    for idx, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or "gitleaks-generic")
        file_path = str(item.get("File") or "unknown").replace("\\", "/")
        start_line = int(item.get("StartLine") or 1)
        end_line = int(item.get("EndLine") or start_line)
        raw_secret = str(item.get("Secret") or "")
        raw_match = str(item.get("Match") or "")
        redacted_snippet = redact_secret_value(raw_match, known_secret=raw_secret)
        if not redacted_snippet:
            redacted_snippet = "[REDACTED_SECRET]"
        fp = _compute_fingerprint("gitleaks", rule_id, file_path, start_line)
        findings.append(
            NormalizedFinding(
                finding_id=f"GL-{idx:03d}-{fp[:6]}",
                tool="gitleaks",
                rule_id=rule_id,
                severity="CRITICAL",
                category="secret",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                title=str(item.get("Description") or f"Hardcoded secret ({rule_id})"),
                description=f"Potential hardcoded credential detected by Gitleaks rule `{rule_id}` (raw secret redacted before triage).",
                cwe_or_cve="CWE-798",
                code_snippet=redacted_snippet,
                fingerprint=fp,
            )
        )
    return findings


def parse_semgrep(data: Any) -> list[NormalizedFinding]:
    """Parse Semgrep JSON object (`results` list)."""
    if not isinstance(data, dict):
        return []
    results = data.get("results")
    if not isinstance(results, list):
        return []
    findings: list[NormalizedFinding] = []
    for idx, item in enumerate(results, start=1):
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        rule_id = str(item.get("check_id") or "semgrep-rule")
        file_path = str(item.get("path") or "unknown").replace("\\", "/")
        start_line = int((item.get("start") or {}).get("line") or 1)
        end_line = int((item.get("end") or {}).get("line") or start_line)
        cwe_raw = metadata.get("cwe")
        if isinstance(cwe_raw, list) and cwe_raw:
            cwe = str(cwe_raw[0])
        elif isinstance(cwe_raw, str):
            cwe = cwe_raw
        else:
            cwe = "CWE-Unknown"
        snippet = redact_secret_value(str(extra.get("lines") or "").strip())
        severity = normalize_severity(str(extra.get("severity") or "MEDIUM"))
        category = "dockerfile" if "dockerfile" in file_path.lower() else "sast"
        fp = _compute_fingerprint("semgrep", rule_id, file_path, start_line)
        findings.append(
            NormalizedFinding(
                finding_id=f"SG-{idx:03d}-{fp[:6]}",
                tool="semgrep",
                rule_id=rule_id,
                severity=severity,
                category=category,
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                title=rule_id.split(".")[-1].replace("-", " ").title(),
                description=redact_secret_value(str(extra.get("message") or "Semgrep SAST finding")),
                cwe_or_cve=cwe,
                code_snippet=snippet,
                fingerprint=fp,
            )
        )
    return findings


def parse_trivy(data: Any) -> list[NormalizedFinding]:
    """Parse Trivy JSON object (`Results` with Misconfigurations, Vulnerabilities, and Secrets)."""
    if not isinstance(data, dict):
        return []
    results = data.get("Results")
    if not isinstance(results, list):
        return []
    findings: list[NormalizedFinding] = []
    counter = 0

    for res in results:
        if not isinstance(res, dict):
            continue
        target = str(res.get("Target") or "unknown").replace("\\", "/")

        for misconf in res.get("Misconfigurations") or []:
            if not isinstance(misconf, dict):
                continue
            counter += 1
            rule_id = str(misconf.get("ID") or misconf.get("AVDID") or "trivy-misconf")
            cause = misconf.get("CauseMetadata") if isinstance(misconf.get("CauseMetadata"), dict) else {}
            start_line = int(cause.get("StartLine") or 1)
            end_line = int(cause.get("EndLine") or start_line)
            severity = normalize_severity(str(misconf.get("Severity") or "MEDIUM"))
            category = "dockerfile" if "dockerfile" in target.lower() else "iac"
            fp = _compute_fingerprint("trivy", rule_id, target, start_line)
            findings.append(
                NormalizedFinding(
                    finding_id=f"TV-{counter:03d}-{fp[:6]}",
                    tool="trivy",
                    rule_id=rule_id,
                    severity=severity,
                    category=category,
                    file_path=target,
                    start_line=start_line,
                    end_line=end_line,
                    title=str(misconf.get("Title") or rule_id),
                    description=redact_secret_value(
                        str(misconf.get("Message") or misconf.get("Description") or "Trivy misconfiguration")
                    ),
                    cwe_or_cve=str(misconf.get("AVDID") or rule_id),
                    code_snippet=redact_secret_value(str(misconf.get("Resolution") or "")),
                    fingerprint=fp,
                )
            )

        for vuln in res.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            counter += 1
            vuln_id = str(vuln.get("VulnerabilityID") or "CVE-UNKNOWN")
            pkg = str(vuln.get("PkgName") or "package")
            installed = str(vuln.get("InstalledVersion") or "?")
            fixed = str(vuln.get("FixedVersion") or "unfixed")
            severity = normalize_severity(str(vuln.get("Severity") or "MEDIUM"))
            fp = _compute_fingerprint("trivy", f"{vuln_id}:{pkg}", target, 1)
            findings.append(
                NormalizedFinding(
                    finding_id=f"TV-{counter:03d}-{fp[:6]}",
                    tool="trivy",
                    rule_id=f"{vuln_id}:{pkg}",
                    severity=severity,
                    category="dependency-cve",
                    file_path=target,
                    start_line=1,
                    end_line=1,
                    title=f"{pkg} {installed} ({vuln_id})",
                    description=f"{vuln.get('Title') or vuln_id}. Upgrade `{pkg}` from `{installed}` to `{fixed}`.",
                    cwe_or_cve=vuln_id,
                    code_snippet=f"{pkg}=={installed} -> {pkg}>={fixed}",
                    fingerprint=fp,
                )
            )

        for sec in res.get("Secrets") or []:
            if not isinstance(sec, dict):
                continue
            counter += 1
            rule_id = str(sec.get("RuleID") or "trivy-secret")
            start_line = int(sec.get("StartLine") or 1)
            end_line = int(sec.get("EndLine") or start_line)
            raw_match = str(sec.get("Match") or "")
            fp = _compute_fingerprint("trivy", rule_id, target, start_line)
            findings.append(
                NormalizedFinding(
                    finding_id=f"TV-{counter:03d}-{fp[:6]}",
                    tool="trivy",
                    rule_id=rule_id,
                    severity="CRITICAL",
                    category="secret",
                    file_path=target,
                    start_line=start_line,
                    end_line=end_line,
                    title=str(sec.get("Title") or f"Secret detected ({rule_id})"),
                    description="Potential hardcoded secret detected by Trivy (redacted).",
                    cwe_or_cve="CWE-798",
                    code_snippet=redact_secret_value(raw_match) or "[REDACTED_SECRET]",
                    fingerprint=fp,
                )
            )

    return findings


def load_scanner_inputs(
    gitleaks_path: Path | None = None,
    semgrep_path: Path | None = None,
    trivy_path: Path | None = None,
) -> list[NormalizedFinding]:
    """Load and normalize any combination of Gitleaks, Semgrep, and Trivy JSON files."""
    findings: list[NormalizedFinding] = []
    if gitleaks_path and gitleaks_path.exists():
        findings.extend(parse_gitleaks(json.loads(gitleaks_path.read_text(encoding="utf-8"))))
    if semgrep_path and semgrep_path.exists():
        findings.extend(parse_semgrep(json.loads(semgrep_path.read_text(encoding="utf-8"))))
    if trivy_path and trivy_path.exists():
        findings.extend(parse_trivy(json.loads(trivy_path.read_text(encoding="utf-8"))))
    return findings


def deduplicate_and_cluster(
    findings: list[NormalizedFinding], line_proximity: int = 3
) -> tuple[list[NormalizedFinding], list[FindingCluster]]:
    """Deterministically deduplicate exact fingerprints and cluster cross-tool overlaps."""
    seen: dict[str, NormalizedFinding] = {}
    for finding in findings:
        if finding.fingerprint not in seen:
            seen[finding.fingerprint] = finding

    unique = sorted(
        seen.values(),
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file_path, f.start_line, f.tool),
    )

    clusters: list[FindingCluster] = []
    for finding in unique:
        matched: FindingCluster | None = None
        for cluster in clusters:
            same_file = cluster.file_path == finding.file_path
            same_category = cluster.category == finding.category
            close_lines = (
                finding.start_line <= cluster.end_line + line_proximity
                and finding.end_line >= cluster.start_line - line_proximity
            )
            if same_file and same_category and close_lines:
                matched = cluster
                break

        if matched is None:
            cid = f"CLU-{len(clusters) + 1:03d}"
            clusters.append(
                FindingCluster(
                    cluster_id=cid,
                    severity=finding.severity,
                    file_path=finding.file_path,
                    start_line=finding.start_line,
                    end_line=finding.end_line,
                    category=finding.category,
                    tools=[finding.tool],
                    rule_ids=[finding.rule_id],
                    findings=[finding],
                )
            )
        else:
            matched.findings.append(finding)
            matched.start_line = min(matched.start_line, finding.start_line)
            matched.end_line = max(matched.end_line, finding.end_line)
            if SEVERITY_RANK.get(finding.severity, 0) > SEVERITY_RANK.get(matched.severity, 0):
                matched.severity = finding.severity
            if finding.tool not in matched.tools:
                matched.tools.append(finding.tool)
            if finding.rule_id not in matched.rule_ids:
                matched.rule_ids.append(finding.rule_id)

    clusters.sort(key=lambda c: (-SEVERITY_RANK.get(c.severity, 0), c.cluster_id))
    return unique, clusters
