# Deduped Remediation Diffs (Human Review Required)

> **Guardrail:** Proposed patches are generated for operator review only and are **never auto-applied**.

## CLU-001 — `CRITICAL` · `app/webhook_client.py` (L14-L14)

- **Detectors:** gitleaks
- **Triage Engine:** `vllm`
- **Gate Status:** `NEEDS_HUMAN_REVIEW`
- **Summary:** A generic API key is detected in the webhook client code.
- **False-Positive Assessment:** No, this is a genuine security finding. Hardcoding API keys is a significant security risk.

```diff

```

**Verification Command:** `grep -r 'API_KEY =' app/webhook_client.py`

## CLU-002 — `HIGH` · `Dockerfile` (L12-L12)

- **Detectors:** trivy, semgrep
- **Triage Engine:** `vllm`
- **Gate Status:** `NEEDS_HUMAN_REVIEW`
- **Summary:** Both Trivy and Semgrep have flagged the absence of a non-root user in the Dockerfile, which is a security best practice to avoid running containers with unnecessary privileges.
- **False-Positive Assessment:** No evidence of a false positive. The absence of a non-root user is a known security risk.

```diff
diff --git a/Dockerfile b/Dockerfile
--- a/Dockerfile
+++ b/Dockerfile
@@ -12,6 +12,7 @@
 # Other Dockerfile instructions
 
 # Add a non-root user and switch to that user
+USER myuser
 CMD ["python", "-m", "app.server"]
```

**Verification Command:** `docker build -t testimage . && docker run --rm testimage id -u`

## CLU-003 — `HIGH` · `app/import_runner.py` (L42-L42)

- **Detectors:** semgrep
- **Triage Engine:** `vllm`
- **Gate Status:** `NEEDS_HUMAN_REVIEW`
- **Summary:** The code uses subprocess.run with shell=True, which can lead to command injection vulnerabilities.
- **False-Positive Assessment:** No, this is not a false positive. The use of shell=True with user input is a known security risk.

```diff
diff --git a/app/import_runner.py b/app/import_runner.py
--- a/app/import_runner.py
+++ b/app/import_runner.py
@@ -42,7 +42,7 @@ def process_file(user_file):
     try:
-        subprocess.run(f"cat {user_file}", shell=True, check=True)
+        subprocess.run(['cat', user_file], check=True)
     except subprocess.CalledProcessError as e:
         print(f"Error processing file: {e}")
```

**Verification Command:** `python -c "import subprocess; subprocess.run(['cat', '/tmp/testfile'], check=True)"`

## CLU-004 — `HIGH` · `infra/security_group.tf` (L18-L23)

- **Detectors:** trivy
- **Triage Engine:** `vllm`
- **Gate Status:** `NEEDS_HUMAN_REVIEW`
- **Summary:** The security group rule in 'infra/security_group.tf' allows ingress from the public internet (0.0.0.0/0) on port 22, which is a high-risk configuration.
- **False-Positive Assessment:** No, this is not a false positive. The rule allows unrestricted access to the SSH port, which is a significant security risk.

```diff
diff --git a/infra/security_group.tf b/infra/security_group.tf
--- a/infra/security_group.tf
+++ b/infra/security_group.tf
@@ -18,7 +18,7 @@ resource "aws_security_group" "example" {
   ingress {
     from_port   = 22
     to_port     = 22
-    cidr_blocks = ["0.0.0.0/0"]
+    cidr_blocks = ["10.0.0.0/8"]
   }

   egress {
```

**Verification Command:** `terraform apply -var-file=infra.tfvars`

## CLU-005 — `MEDIUM` · `requirements.txt` (L1-L1)

- **Detectors:** trivy
- **Triage Engine:** `vllm`
- **Gate Status:** `HUMAN_APPROVAL_REQUIRED_BEFORE_APPLY`
- **Summary:** The finding indicates that the 'requests' library version 2.31.0 is used, which is vulnerable to CVE-2024-35195. The vulnerability is due to the lack of verification of requests after making the first request with verify=False. The recommended fix is to upgrade 'requests' to version 2.32.2 or later.
- **False-Positive Assessment:** No, this is not a false positive. The CVE is well-documented and the code snippet confirms the vulnerable version is being used.

```diff
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1 +1 @@
-requests==2.31.0
+requests>=2.32.2
```

**Verification Command:** `pip install requests==2.32.2 && python -c 'import requests; print(requests.__version__)'`
