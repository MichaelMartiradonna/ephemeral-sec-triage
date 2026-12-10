# Security Triage Executive Summary

- **Generated (UTC):** 2026-12-10 23:25:29Z
- **Execution Mode:** `live-tunnel-g5.xlarge`
- **Dead-Man's-Switch TTL:** `30 minutes max`

## Headline Metrics

| Metric | Count |
|---|---:|
| Raw Scanner Findings | 7 |
| Exact-Deduplicated Findings | 6 |
| Actionable Clusters (Cross-Tool Merged) | 5 |
| Multi-Tool Corroborated Clusters | 1 |

## Severity Breakdown (Deduped Clusters)

| Severity | Clusters | Action Priority |
|---|---:|---|
| CRITICAL | 1 | Immediate block & credential rotation |
| HIGH | 3 | Remediate before merge/deploy |
| MEDIUM | 1 | Schedule fix in current sprint |
| LOW / INFO | 0 | Hygiene backlog |

## Scanner Coverage

- **Gitleaks:** 1 unique finding(s) *(raw secrets redacted before triage)*
- **Semgrep:** 2 unique finding(s)
- **Trivy:** 3 unique finding(s)

## Priority Action List

1. **[CRITICAL] CLU-001** (`app/webhook_client.py` L14-L14, via gitleaks): A generic API key is detected in the webhook client code.
1. **[HIGH] CLU-002** (`Dockerfile` L12-L12, via trivy, semgrep): Both Trivy and Semgrep have flagged the absence of a non-root user in the Dockerfile, which is a security best practice to avoid running containers with unnecessary privileges.
1. **[HIGH] CLU-003** (`app/import_runner.py` L42-L42, via semgrep): The code uses subprocess.run with shell=True, which can lead to command injection vulnerabilities.
1. **[HIGH] CLU-004** (`infra/security_group.tf` L18-L23, via trivy): The security group rule in 'infra/security_group.tf' allows ingress from the public internet (0.0.0.0/0) on port 22, which is a high-risk configuration.
1. **[MEDIUM] CLU-005** (`requirements.txt` L1-L1, via trivy): The finding indicates that the 'requests' library version 2.31.0 is used, which is vulnerable to CVE-2024-35195. The vulnerability is due to the lack of verification of requests after making the first request with verify=False. The recommended fix is to upgrade 'requests' to version 2.32.2 or later.

---
*Full unified diffs and verification commands are in `remediation-diffs.md`.*
