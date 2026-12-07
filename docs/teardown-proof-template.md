# Live One-Shot Ephemeral GPU Triage & Teardown Proof (Template)

> **Status:** Offline verification complete; live cloud GPU spin-up awaits explicit operator approval (`--confirm-spend`). Replace placeholders below only after running a live ~$1–$3 test and confirming `resources_remaining: 0`. Redact all AWS account IDs, emails, and private IPs before committing.

## 1. Pre-Launch Budget & Dead-Man's-Switch Preflight
- **Target Provider:** `terraform` (`aws` `g5.xlarge` or `g4dn.xlarge`) or `runpod`
- **Hard Dead-Man's-Switch TTL:** `30 minutes` (`shutdown -h +30` + `instance_initiated_shutdown_behavior = "terminate"` + Python `finally` destroy hook)
- **Budget Ceiling Configured:** `$3.00` max (`--max-budget-usd 3.00`)
- **Pre-Launch Account Spend / Budget Alert Status:** `<VERIFY $0.00 / ACTIVE BUDGET ALERT>`

## 2. Provisioning & Live vLLM Triage Run
- **Start (UTC):** `<YYYY-MM-DDTHH:MM:SSZ>`
- **Model Served (localhost-only `127.0.0.1:8000`):** `Qwen/Qwen2.5-Coder-7B-Instruct-AWQ`
- **Input Scanner Artifacts:** Gitleaks + Semgrep + Trivy JSON (raw secrets redacted prior to prompt construction)
- **Result Summary:** `<X raw -> Y unique -> Z clusters triaged>`

## 3. Immediate Teardown Proof
- **End (UTC):** `<YYYY-MM-DDTHH:MM:SSZ>`
- **Total Runtime:** `<MM min SS sec>`
- **Destroy Output:** `Destroy complete! Resources: <N> destroyed.` (`terraform state list` empty)
- **Estimated / Billed Cost:** `<$X.XX>`
- **Sanitized `teardown-receipt.json`:**

```json
{
  "destroy_hook_invoked": true,
  "destroy_succeeded": true,
  "resources_remaining": 0
}
```
