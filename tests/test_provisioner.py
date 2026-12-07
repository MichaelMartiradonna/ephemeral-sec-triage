"""Unit tests for the hard 30-min dead-man's-switch, budget cap, and destroy hook."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from ephemeral_sec_triage.provisioner import (  # noqa: E402
    BaseProvider,
    EphemeralConfig,
    ProvisionedNode,
    run_with_dead_mans_switch,
    validate_guardrails,
)


class _SpyProvider(BaseProvider):
    def __init__(self) -> None:
        self.provisioned = False
        self.destroyed = False

    def provision(self, cfg: EphemeralConfig) -> ProvisionedNode:
        self.provisioned = True
        return ProvisionedNode(
            provider="spy",
            node_id="spy-node-01",
            vllm_endpoint=None,
            dead_mans_switch_cmd=f"shutdown -h +{cfg.ttl_minutes}",
            started_at_utc="2026-12-06T00:00:00Z",
        )

    def destroy(self, cfg: EphemeralConfig, node: ProvisionedNode) -> bool:
        self.destroyed = True
        return True


class TestProvisionerGuardrails(unittest.TestCase):
    def test_rejects_ttl_over_30_minutes(self) -> None:
        cfg = EphemeralConfig(provider="mock", ttl_minutes=31)
        with self.assertRaises(ValueError):
            validate_guardrails(cfg)

    def test_rejects_zero_ttl(self) -> None:
        cfg = EphemeralConfig(provider="mock", ttl_minutes=0)
        with self.assertRaises(ValueError):
            validate_guardrails(cfg)

    def test_rejects_live_provider_without_confirm_spend(self) -> None:
        cfg = EphemeralConfig(provider="terraform", ttl_minutes=30, confirm_spend=False)
        with self.assertRaises(PermissionError):
            validate_guardrails(cfg)

    def test_rejects_estimated_cost_over_budget_cap(self) -> None:
        cfg = EphemeralConfig(
            provider="terraform",
            instance_type="g5.xlarge",
            ttl_minutes=30,
            max_budget_usd=0.25,
            confirm_spend=True,
        )
        with self.assertRaises(ValueError):
            validate_guardrails(cfg)

    def test_destroy_hook_runs_on_normal_exit_and_writes_receipt(self) -> None:
        spy = _SpyProvider()
        cfg = EphemeralConfig(provider="mock", ttl_minutes=30)
        with tempfile.TemporaryDirectory() as tmp:
            receipt_dir = Path(tmp)
            result, receipt = run_with_dead_mans_switch(
                cfg=cfg,
                workload=lambda node: f"triaged-on-{node.node_id}",
                provider=spy,
                receipt_dir=receipt_dir,
            )
            self.assertEqual(result, "triaged-on-spy-node-01")
            self.assertTrue(spy.provisioned)
            self.assertTrue(spy.destroyed)
            self.assertTrue(receipt.destroy_hook_invoked)
            self.assertTrue(receipt.destroy_succeeded)
            self.assertEqual(receipt.resources_remaining, 0)

            saved = json.loads((receipt_dir / "teardown-receipt.json").read_text(encoding="utf-8"))
            self.assertTrue(saved["destroy_succeeded"])
            self.assertEqual(saved["ttl_minutes"], 30)

    def test_destroy_hook_still_runs_when_workload_crashes(self) -> None:
        spy = _SpyProvider()
        cfg = EphemeralConfig(provider="mock", ttl_minutes=20)
        with tempfile.TemporaryDirectory() as tmp:
            receipt_dir = Path(tmp)

            def _boom(_node: ProvisionedNode) -> None:
                raise RuntimeError("simulated vLLM crash")

            with self.assertRaises(RuntimeError):
                run_with_dead_mans_switch(
                    cfg=cfg,
                    workload=_boom,
                    provider=spy,
                    receipt_dir=receipt_dir,
                )

            self.assertTrue(spy.destroyed)
            saved = json.loads((receipt_dir / "teardown-receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["status"], "failed_but_destroyed")
            self.assertTrue(saved["destroy_succeeded"])
            self.assertEqual(saved["resources_remaining"], 0)


if __name__ == "__main__":
    unittest.main()
