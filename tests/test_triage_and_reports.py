"""Unit tests for vLLM client mocking, deterministic fallback, and dual report outputs."""

import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from ephemeral_sec_triage.normalizer import (  # noqa: E402
    deduplicate_and_cluster,
    load_scanner_inputs,
)
from ephemeral_sec_triage.reporters import write_triage_outputs  # noqa: E402
from ephemeral_sec_triage.triage_engine import triage_clusters  # noqa: E402


class _FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args) -> None:
        return None


class TestTriageAndReports(unittest.TestCase):
    def setUp(self) -> None:
        fixtures = REPO_ROOT / "fixtures"
        self.raw = load_scanner_inputs(
            gitleaks_path=fixtures / "gitleaks-sample.json",
            semgrep_path=fixtures / "semgrep-sample.json",
            trivy_path=fixtures / "trivy-sample.json",
        )
        self.unique, self.clusters = deduplicate_and_cluster(self.raw)

    def test_vllm_valid_json_response_and_human_review_lock(self) -> None:
        fake_llm_json = {
            "summary": "Rotate leaked key and load from environment.",
            "false_positive_assessment": "True positive (secret literal in source).",
            "proposed_unified_diff": "--- a/app/webhook_client.py\n+++ b/app/webhook_client.py\n-API_KEY = '[REDACTED_SECRET]'\n+API_KEY = os.environ['API_KEY']\n",
            "verification_command": "gitleaks detect --source . --no-git",
        }
        openai_envelope = {
            "choices": [{"message": {"content": json.dumps(fake_llm_json)}}]
        }

        with patch(
            "urllib.request.urlopen",
            return_value=_FakeHTTPResponse(openai_envelope),
        ):
            recs = triage_clusters(
                clusters=self.clusters[:1],
                vllm_endpoint="http://127.0.0.1:8000/v1",
                dry_run=False,
            )

        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].source, "vllm")
        self.assertEqual(recs[0].review_status, "NEEDS_HUMAN_REVIEW")
        self.assertIn("os.environ", recs[0].proposed_unified_diff)

    def test_vllm_malformed_json_falls_back_deterministically(self) -> None:
        bad_envelope = {"choices": [{"message": {"content": "not valid json"}}]}
        with patch(
            "urllib.request.urlopen",
            return_value=_FakeHTTPResponse(bad_envelope),
        ):
            recs = triage_clusters(
                clusters=self.clusters[:1],
                vllm_endpoint="http://127.0.0.1:8000/v1",
                dry_run=False,
            )

        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].source, "deterministic-fallback")
        self.assertEqual(recs[0].review_status, "NEEDS_HUMAN_REVIEW")

    def test_reports_written_without_raw_secrets(self) -> None:
        recs = triage_clusters(self.clusters, dry_run=True)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            paths = write_triage_outputs(
                output_dir=out_dir,
                raw_findings=self.raw,
                unique_findings=self.unique,
                clusters=self.clusters,
                recommendations=recs,
                run_metadata={"mode": "offline-dry-run", "ttl_minutes": 30},
            )
            diffs_text = paths["remediation_diffs"].read_text(encoding="utf-8")
            summary_text = paths["executive_summary"].read_text(encoding="utf-8")

            self.assertIn("Deduped Remediation Diffs", diffs_text)
            self.assertIn("Security Triage Executive Summary", summary_text)
            self.assertIn("Multi-Tool Corroborated Clusters | 1", summary_text)
            self.assertNotIn("EXAMPLE_FAKE_API_KEY_NOT_REAL_9999", diffs_text)
            self.assertNotIn("EXAMPLE_FAKE_API_KEY_NOT_REAL_9999", summary_text)


if __name__ == "__main__":
    unittest.main()
