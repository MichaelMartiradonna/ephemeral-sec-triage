# Live AWS GPU Verification & Immediate Teardown Proof (2026-12-10)

All 12-digit AWS account IDs, operator IPv4 addresses, and instance public IPs are redacted.

## 1. Live Terraform Provisioning (`us-east-1`, `g5.xlarge`)

- **Terraform:** `v1.17.2` · **AWS Provider:** `v5.100.0`
- **AMI:** `ami-00aaf3176b93e9f42` (`Deep Learning Base OSS Nvidia Driver GPU AMI (Ubuntu 22.04) 20261204`)
- **Applied at:** `2026-12-10T23:13:20Z` (`Apply complete! Resources: 5 added, 0 changed, 0 destroyed.`)
  - `aws_iam_role.gpu_triage` + `AmazonSSMManagedInstanceCore` attachment + `aws_iam_instance_profile.gpu_triage`
  - `aws_security_group.gpu_triage` (strictly scoped `/32` operator SSH tunnel + VPC DNS port `53` + HTTPS `443` egress; zero public `vLLM` ports)
  - `aws_instance.gpu_triage` (`g5.xlarge`, `instance_initiated_shutdown_behavior = "terminate"`, encrypted 100 GB GP3 root volume with `delete_on_termination = true`)

![Redacted AWS EC2 console showing ephemeral g5.xlarge instance Running with 3/3 checks passed in us-east-1b](screenshots/01-ec2-g5-xlarge-live.png)

## 2. Hard 30-Minute Dead-Man's-Switch & Localhost-Only GPU Container Proof

Verified live on the provisioned `g5.xlarge` host prior to triage:

```text
# OS-level shutdown timer (/run/systemd/shutdown/scheduled)
MODE=poweroff
WALL_MESSAGE=Ephemeral GPU triage dead-man's-switch triggered after 30m

# Backup systemd timer
NEXT                        LEFT       LAST PASSED UNIT                    ACTIVATES
Thu 2026-12-10 23:43:38 UTC 18min left n/a  n/a    ephemeral-deadman.timer ephemeral-deadman.service

# NVIDIA GPU & VRAM telemetry
name, memory.used [MiB], memory.total [MiB], utilization.gpu [%]
NVIDIA A10G, 19433 MiB, 23028 MiB, 0 %

# Containerized vLLM bound strictly to localhost (127.0.0.1:8000)
NAMES         IMAGE                           PORTS                      STATUS
vllm-triage   vllm/vllm-openai:v0.6.6.post1   127.0.0.1:8000->8000/tcp   Up 8 minutes
```

## 3. Live `vLLM` Security Triage Execution (17 Seconds)

Executed `ephemeral-sec-triage` over an SSH localhost port-forward (`127.0.0.1:18000 -> 127.0.0.1:8000`) against the Gitleaks, Semgrep, and Trivy fixtures:

- **Model served:** `Qwen/Qwen2.5-Coder-7B-Instruct-AWQ` (`max_model_len=8192`)
- **Result:** `7 raw -> 6 unique -> 5 clusters` triaged in **17 seconds** (`5/5` clusters answered by `vllm`, zero fallback needed).
- **Honest AI evaluation note:** On `CLU-001` (Gitleaks hardcoded key), because `normalizer.py` scrubbed the raw secret to `[REDACTED_SECRET]` before inference, `vLLM` flagged it as a genuine critical risk (`NEEDS_HUMAN_REVIEW`) and returned an empty diff block rather than inventing fake credentials. On `CLU-002` (multi-tool corroborated Trivy + Semgrep `Dockerfile` root user), `CLU-003` (`subprocess.run(..., shell=True)`), `CLU-004` (`0.0.0.0/0` SSH Security Group rule), and `CLU-005` (`requests==2.31.0` CVE-2024-35195), `vLLM` produced concrete unified remediation diffs and verification commands — all gated behind human approval.

Sanitized live outputs are archived in:
- [docs/live-run-outputs/executive-summary.md](live-run-outputs/executive-summary.md)
- [docs/live-run-outputs/remediation-diffs.md](live-run-outputs/remediation-diffs.md)

## 4. Immediate Teardown Proof (`$0.00` Ongoing Spend)

Executed `terraform destroy -auto-approve` immediately after triage (~12 minutes active GPU billing, estimated cost **~\$0.20** at `~$1.006/hr` on-demand `g5.xlarge` in `us-east-1`):

```text
Plan: 0 to add, 0 to change, 5 to destroy.
...
aws_instance.gpu_triage: Destruction complete after 5m14s
aws_iam_instance_profile.gpu_triage: Destruction complete after 0s
aws_iam_role.gpu_triage: Destruction complete after 1s
aws_security_group.gpu_triage: Destruction complete after 1s

Destroy complete! Resources: 5 destroyed.
```

- `terraform state list`: *(empty — 0 managed resources)*
- Temporary EC2 key pair (`ephemeral-sec-triage-tmp`) deleted via `aws ec2 delete-key-pair` and local `.pem` removed.
- `aws ec2 describe-instances` filtered on `tag:Project=ephemeral-sec-triage` (`pending,running,stopping,stopped`): **`[]`** (0 remaining instances).
