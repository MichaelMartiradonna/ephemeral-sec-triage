"""OpenAI-compatible vLLM triage client with deterministic guardrails & fallback."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import urllib.error
import urllib.request
from typing import Any

from .normalizer import FindingCluster

SYSTEM_PROMPT = (
    "You are a senior DevSecOps engineer triaging normalized static-analysis findings. "
    "Return ONLY valid JSON with keys: summary, false_positive_assessment, "
    "proposed_unified_diff, verification_command. "
    "Never invent credentials, never claim a fix was applied, and keep diffs concise."
)


@dataclass(frozen=True)
class TriageRecommendation:
    cluster_id: str
    severity: str
    file_path: str
    line_range: str
    tools: list[str]
    source: str  # "vllm" or "deterministic-fallback"
    review_status: str  # Always "NEEDS_HUMAN_REVIEW" for CRITICAL/HIGH
    summary: str
    false_positive_assessment: str
    proposed_unified_diff: str
    verification_command: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _build_deterministic_fallback(cluster: FindingCluster, reason: str) -> TriageRecommendation:
    """Safe deterministic remediation template when offline or when vLLM fails."""
    primary = cluster.findings[0]
    line_range = f"L{cluster.start_line}-L{cluster.end_line}"

    if cluster.category == "secret":
        diff = (
            f"--- a/{cluster.file_path}\n"
            f"+++ b/{cluster.file_path}\n"
            f"@@ -{cluster.start_line},1 +{cluster.start_line},1 @@\n"
            f"-API_KEY = \"[REDACTED_SECRET]\"\n"
            f"+API_KEY = os.environ[\"API_KEY\"]  # Rotate leaked secret immediately\n"
        )
        verify = "gitleaks detect --source . --no-git"
        summary = f"Hardcoded secret flagged in `{cluster.file_path}` ({', '.join(cluster.tools)}). Rotate credential and move to runtime secret injection."
    elif cluster.category == "dockerfile":
        diff = (
            f"--- a/{cluster.file_path}\n"
            f"+++ b/{cluster.file_path}\n"
            f"@@ -{cluster.start_line},1 +{cluster.start_line},3 @@\n"
            f"-USER root\n"
            f"+RUN adduser --disabled-password --gecos \"\" appuser\n"
            f"+USER appuser\n"
        )
        verify = f"trivy config {cluster.file_path}"
        summary = f"Container privilege risk in `{cluster.file_path}` confirmed by {', '.join(cluster.tools)}. Switch container runtime to a non-root user."
    elif cluster.category == "iac":
        diff = (
            f"--- a/{cluster.file_path}\n"
            f"+++ b/{cluster.file_path}\n"
            f"@@ -{cluster.start_line},1 +{cluster.start_line},1 @@\n"
            f"-  cidr_blocks = [\"0.0.0.0/0\"]\n"
            f"+  cidr_blocks = [var.allowed_operator_cidr]  # Restrict to /32 or remove public ingress\n"
        )
        verify = "trivy config terraform/ && terraform validate"
        summary = f"IaC network/security misconfiguration in `{cluster.file_path}` ({primary.rule_id}). Restrict exposure to least-privilege scope."
    elif cluster.category == "dependency-cve":
        diff = (
            f"--- a/{cluster.file_path}\n"
            f"+++ b/{cluster.file_path}\n"
            f"@@ -{cluster.start_line},1 +{cluster.start_line},1 @@\n"
            f"-{primary.code_snippet.split(' -> ')[0]}\n"
            f"+{primary.code_snippet.split(' -> ')[-1]}\n"
        )
        verify = f"trivy fs {cluster.file_path}"
        summary = primary.description
    else:
        diff = (
            f"--- a/{cluster.file_path}\n"
            f"+++ b/{cluster.file_path}\n"
            f"@@ -{cluster.start_line},1 +{cluster.start_line},1 @@\n"
            f"-{primary.code_snippet or '# insecure pattern'}\n"
            f"+# Replace with parameterized / shell=False safe call per {primary.cwe_or_cve}\n"
        )
        verify = f"semgrep --config auto {cluster.file_path}"
        summary = f"{primary.title} in `{cluster.file_path}` ({primary.cwe_or_cve}): {primary.description}"

    return TriageRecommendation(
        cluster_id=cluster.cluster_id,
        severity=cluster.severity,
        file_path=cluster.file_path,
        line_range=line_range,
        tools=list(cluster.tools),
        source="deterministic-fallback",
        review_status="NEEDS_HUMAN_REVIEW",
        summary=summary,
        false_positive_assessment=f"Deterministic fallback ({reason}); requires human review before applying patch.",
        proposed_unified_diff=diff,
        verification_command=verify,
    )


def _call_vllm_chat_completions(
    endpoint: str,
    model: str,
    cluster: FindingCluster,
    timeout_seconds: float = 30.0,
) -> dict[str, Any]:
    url = endpoint.rstrip("/") + "/chat/completions"
    if not url.startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
        raise ValueError(f"Refusing unsafe vLLM endpoint scheme/host: {endpoint!r}")
    user_payload = {
        "cluster_id": cluster.cluster_id,
        "severity": cluster.severity,
        "file_path": cluster.file_path,
        "lines": f"{cluster.start_line}-{cluster.end_line}",
        "tools": cluster.tools,
        "findings": [
            {
                "tool": f.tool,
                "rule_id": f.rule_id,
                "cwe_or_cve": f.cwe_or_cve,
                "title": f.title,
                "description": f.description,
                "code_snippet": f.code_snippet,
            }
            for f in cluster.findings
        ],
    }

    body = json.dumps(
        {
            "model": model,
            "temperature": 0.1,
            "max_tokens": 512,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(user_payload)},
            ],
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected  # enforced https:// or loopback http:// above
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        raw = json.loads(resp.read().decode("utf-8"))

    content = raw["choices"][0]["message"]["content"]
    # Strip optional markdown code fences if a model wraps JSON
    stripped = content.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        stripped = "\n".join(lines[1:-1] if lines[-1].startswith("```") else lines[1:]).strip()
    parsed = json.loads(stripped)
    if not isinstance(parsed, dict):
        raise ValueError("vLLM response JSON must be an object")
    required = {"summary", "false_positive_assessment", "proposed_unified_diff", "verification_command"}
    if not required.issubset(parsed.keys()):
        raise ValueError(f"vLLM response missing required keys: {required - set(parsed.keys())}")
    return parsed


def triage_clusters(
    clusters: list[FindingCluster],
    vllm_endpoint: str | None = None,
    model: str = "Qwen/Qwen2.5-Coder-7B-Instruct-AWQ",
    dry_run: bool = True,
    timeout_seconds: float = 30.0,
) -> list[TriageRecommendation]:
    """Triage finding clusters via vLLM with fail-safe deterministic fallback."""
    recommendations: list[TriageRecommendation] = []
    for cluster in clusters:
        line_range = f"L{cluster.start_line}-L{cluster.end_line}"
        if dry_run or not vllm_endpoint:
            recommendations.append(_build_deterministic_fallback(cluster, "offline dry-run mode"))
            continue

        try:
            parsed = _call_vllm_chat_completions(
                endpoint=vllm_endpoint,
                model=model,
                cluster=cluster,
                timeout_seconds=timeout_seconds,
            )
            # Guardrail: CRITICAL and HIGH findings can never be auto-dismissed by an LLM.
            review_status = (
                "NEEDS_HUMAN_REVIEW"
                if cluster.severity in {"CRITICAL", "HIGH"}
                else "HUMAN_APPROVAL_REQUIRED_BEFORE_APPLY"
            )
            recommendations.append(
                TriageRecommendation(
                    cluster_id=cluster.cluster_id,
                    severity=cluster.severity,
                    file_path=cluster.file_path,
                    line_range=line_range,
                    tools=list(cluster.tools),
                    source="vllm",
                    review_status=review_status,
                    summary=str(parsed["summary"]),
                    false_positive_assessment=str(parsed["false_positive_assessment"]),
                    proposed_unified_diff=str(parsed["proposed_unified_diff"]),
                    verification_command=str(parsed["verification_command"]),
                )
            )
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
            recommendations.append(
                _build_deterministic_fallback(cluster, f"vLLM unavailable/invalid JSON: {exc}")
            )

    return recommendations
