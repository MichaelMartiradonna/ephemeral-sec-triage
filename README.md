# Ephemeral Security Triage — Dead-Man's-Switch GPU Pipeline (Terraform / OpenTofu + vLLM)

> **Status:** Verified live on AWS (`us-east-1`, `g5.xlarge` NVIDIA A10G 24GB, 2026-12-10) and torn down immediately (`5` resources destroyed, `0` remaining, ~12 min active GPU time, ~\$0.20 estimated cost). Offline unit tests (`11/11`), fixture dry-run, `terraform fmt -check`, and `terraform validate` all pass.

A lean, cost-capped DevSecOps triage pipeline that normalizes deterministic scanner JSON (**Gitleaks**, **Semgrep**, **Trivy**), masks raw secrets before any LLM sees them, deduplicates and clusters cross-tool overlaps, and optionally spins up **1× ephemeral on-demand GPU running containerized `vLLM`** to draft unified remediation diffs and an executive summary — protected by a **hard 30-minute dead-man's-switch** and destroy hook.

## Architecture & Safety Model

```mermaid
flowchart LR
    GL["Gitleaks JSON<br/>(Secrets)"] --> NORM["normalizer.py<br/>Redact Secrets + Dedupe + Cluster"]
    SG["Semgrep JSON<br/>(SAST)"] --> NORM
    TV["Trivy JSON<br/>(IaC / Container / CVE)"] --> NORM

    NORM --> WRAP["provisioner.py (Cloud Wrapper)<br/>Hard <=30m TTL · $3 Budget Cap · --confirm-spend Lock"]
    WRAP -->|"Terraform / OpenTofu / RunPod"| GPU["1x Ephemeral GPU Host<br/>127.0.0.1:8000 vLLM Container<br/>shutdown -h +30 + EC2 Terminate"]
    GPU -->|"OpenAI-compat /v1/chat/completions<br/>(+ deterministic fallback)"| ENG["triage_engine.py<br/>Never auto-applies · CRITICAL/HIGH locked to human review"]
    ENG --> OUT["Dual Outputs<br/>remediation-diffs.md + executive-summary.md"]
    WRAP -->|"try / finally + SIGINT/SIGTERM"| DESTROY["terraform destroy / podTerminate<br/>+ teardown-receipt.json"]
```

## Guardrails Built Into Code & IaC

1. **Secret Redaction Before Inference:** `normalizer.py` scrubs Gitleaks `Secret`/`Match` values and common token prefixes (`AKIA...`, `ghp_...`, `sk-...`) before building prompts or writing reports.
2. **Triple-Layer 30-Minute Dead-Man's-Switch:**
   - **IaC Validation (`terraform/variables.tf`):** Rejects `ttl_minutes > 30`, rejects `0.0.0.0/0` SSH ingress, and restricts instance types to single-GPU `g5.xlarge` / `g4dn.xlarge`.
   - **OS & Cloud Layer (`terraform/cloud-init/bootstrap-vllm.sh.tftpl` + `main.tf`):** Arms `/sbin/shutdown -h +30` and a backup `systemd` timer *before* pulling Docker images, paired with `instance_initiated_shutdown_behavior = "terminate"` and `delete_on_termination = true` on EBS.
   - **Operator Layer (`provisioner.py`):** Enforces `MAX_TTL_MINUTES = 30`, `--max-budget-usd 3.00`, `--confirm-spend`, and a `try / finally` + `SIGINT`/`SIGTERM` destroy hook that writes `teardown-receipt.json`.
3. **Zero Public vLLM Exposure:** Containerized `vLLM` binds strictly to `127.0.0.1:8000` (zero public port 8000 rules; accessed over a localhost tunnel — the live run used an SSH port-forward restricted to one `/32` operator IP with a temporary key pair, and the IAM role also attaches AWS SSM Session Manager support).
4. **Deterministic Fallback ("The AI Drafts, The Rules Decide"):** If `vLLM` is offline, times out, or returns malformed JSON, deterministic templates still produce safe reviewable diffs, and `CRITICAL`/`HIGH` findings can never be silently dismissed.

## Quickstart (Offline $0 Dry-Run on Sample Fixtures)

```powershell
$env:PYTHONPATH = "src"
python -m ephemeral_sec_triage `
  --gitleaks fixtures/gitleaks-sample.json `
  --semgrep fixtures/semgrep-sample.json `
  --trivy fixtures/trivy-sample.json `
  --output-dir out
```

This runs 100% offline with `--provider mock` (`$0.00`), generating:
- `out/remediation-diffs.md`
- `out/executive-summary.md`
- `out/triage-report.json`
- `out/teardown-receipt.json`

## Running Tests & IaC Validation

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_*.py" -v

cd terraform
terraform fmt -check
terraform init -backend=false
terraform validate
```

## Live One-Shot GPU Run (~$1–$3, Explicit Approval Required)

Do **not** run live cloud commands until you have verified an active AWS Budgets alert (or RunPod spend cap) and confirmed single-GPU quota:

```powershell
$env:PYTHONPATH = "src"
python -m ephemeral_sec_triage `
  --gitleaks fixtures/gitleaks-sample.json `
  --semgrep fixtures/semgrep-sample.json `
  --trivy fixtures/trivy-sample.json `
  --provider terraform `
  --instance-type g5.xlarge `
  --ttl-minutes 30 `
  --max-budget-usd 3.00 `
  --confirm-spend `
  --output-dir out-live
```

## Verified Live AWS GPU Run & Immediate Teardown (2026-12-10)

Full redacted verification and teardown record in [docs/teardown-proof.md](docs/teardown-proof.md):

- **Provisioned (`us-east-1`, Terraform `v1.17.2`):** `5 resources added` (`g5.xlarge`, `NVIDIA A10G` 24 GB VRAM, `19,433 / 23,028 MiB` VRAM loaded with `Qwen/Qwen2.5-Coder-7B-Instruct-AWQ` inside `vllm/vllm-openai:v0.6.6.post1` bound strictly to `127.0.0.1:8000`).
  ![Redacted AWS EC2 console showing ephemeral g5.xlarge instance Running with 3/3 checks passed in us-east-1b](docs/screenshots/01-ec2-g5-xlarge-live.png)
- **Dead-man's-switch verified armed on host (did not fire):** `/run/systemd/shutdown/scheduled` confirmed `MODE=poweroff` (`30m`) alongside backup `ephemeral-deadman.timer` (`18min left`).
- **Live `vLLM` triage on the 7 sample fixture findings (17 seconds over `/32` SSH localhost tunnel):** Triaged `7 raw -> 6 unique -> 5 clusters` (`5/5` answered by `vllm`, zero raw secrets sent to model). Archived outputs: [executive-summary.md](docs/live-run-outputs/executive-summary.md) · [remediation-diffs.md](docs/live-run-outputs/remediation-diffs.md).
- **Immediate manual teardown (~12 min active GPU time, ~\$0.20 est.):** Executed manual `terraform destroy -auto-approve` right after triage → **`Destroy complete! Resources: 5 destroyed.`** (`terraform state list` empty, temporary EC2 key pair deleted, `describe-instances` = `[]`).

## License

MIT — see [LICENSE](LICENSE).
