"""Unit tests for Gitleaks, Semgrep, and Trivy normalization, redaction, and dedupe."""

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from ephemeral_sec_triage.normalizer import (  # noqa: E402
    deduplicate_and_cluster,
    load_scanner_inputs,
)


class TestNormalizer(unittest.TestCase):
    def test_loads_and_redacts_secrets_from_fixtures(self) -> None:
        fixtures = REPO_ROOT / "fixtures"
        raw = load_scanner_inputs(
            gitleaks_path=fixtures / "gitleaks-sample.json",
            semgrep_path=fixtures / "semgrep-sample.json",
            trivy_path=fixtures / "trivy-sample.json",
        )
        # 2 gitleaks (1 dup) + 2 semgrep + 3 trivy = 7 raw findings
        self.assertEqual(len(raw), 7)

        # Raw secret must NEVER survive into normalized snippets or descriptions
        for finding in raw:
            self.assertNotIn("EXAMPLE_FAKE_API_KEY_NOT_REAL_9999", finding.code_snippet)
            self.assertNotIn("EXAMPLE_FAKE_API_KEY_NOT_REAL_9999", finding.description)

        gitleaks_hits = [f for f in raw if f.tool == "gitleaks"]
        self.assertEqual(len(gitleaks_hits), 2)
        self.assertIn("[REDACTED_SECRET]", gitleaks_hits[0].code_snippet)

    def test_deduplicates_exact_hits_and_clusters_cross_tool_dockerfile_overlap(self) -> None:
        fixtures = REPO_ROOT / "fixtures"
        raw = load_scanner_inputs(
            gitleaks_path=fixtures / "gitleaks-sample.json",
            semgrep_path=fixtures / "semgrep-sample.json",
            trivy_path=fixtures / "trivy-sample.json",
        )
        unique, clusters = deduplicate_and_cluster(raw)

        # Duplicate gitleaks hit removed: 7 -> 6 unique
        self.assertEqual(len(unique), 6)
        # Semgrep + Trivy both flag Dockerfile L12 -> merged into 1 cluster: 6 -> 5 clusters
        self.assertEqual(len(clusters), 5)

        dockerfile_clusters = [c for c in clusters if c.file_path == "Dockerfile"]
        self.assertEqual(len(dockerfile_clusters), 1)
        self.assertEqual(set(dockerfile_clusters[0].tools), {"semgrep", "trivy"})
        # Highest severity (HIGH from Trivy vs MEDIUM from Semgrep) wins
        self.assertEqual(dockerfile_clusters[0].severity, "HIGH")


if __name__ == "__main__":
    unittest.main()
