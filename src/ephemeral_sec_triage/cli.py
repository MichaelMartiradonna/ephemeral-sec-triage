"""CLI entrypoint for ephemeral-sec-triage."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .normalizer import deduplicate_and_cluster, load_scanner_inputs
from .provisioner import DEFAULT_MAX_BUDGET_USD, EphemeralConfig, run_with_dead_mans_switch
from .reporters import write_triage_outputs
from .triage_engine import triage_clusters


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ephemeral-sec-triage",
        description="Normalize Gitleaks/Semgrep/Trivy JSON and triage with an ephemeral, 30-min dead-man's-switch GPU.",
    )
    parser.add_argument("--gitleaks", type=Path, help="Path to Gitleaks JSON output")
    parser.add_argument("--semgrep", type=Path, help="Path to Semgrep JSON output")
    parser.add_argument("--trivy", type=Path, help="Path to Trivy JSON output")
    parser.add_argument("--output-dir", type=Path, default=Path("out"), help="Output directory")
    parser.add_argument(
        "--provider",
        choices=["mock", "terraform", "tofu", "runpod"],
        default="mock",
        help="Provisioning backend (default: mock offline $0 dry-run)",
    )
    parser.add_argument("--instance-type", default="g5.xlarge", help="Single-GPU instance type")
    parser.add_argument(
        "--ttl-minutes",
        type=int,
        default=30,
        help="Hard dead-man's-switch TTL in minutes (1-30 max)",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=DEFAULT_MAX_BUDGET_USD,
        help="Maximum estimated run cost allowed before refusing launch (default: $3.00)",
    )
    parser.add_argument(
        "--vllm-model",
        default="Qwen/Qwen2.5-Coder-7B-Instruct-AWQ",
        help="Open-weight coding/security model served by vLLM",
    )
    parser.add_argument(
        "--vllm-endpoint",
        default=None,
        help="Optional existing OpenAI-compatible vLLM endpoint (e.g. http://127.0.0.1:8000/v1 over an SSM/SSH tunnel)",
    )
    parser.add_argument(
        "--confirm-spend",
        action="store_true",
        help="Required explicit flag to permit live cloud GPU provisioning",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    raw_findings = load_scanner_inputs(
        gitleaks_path=args.gitleaks,
        semgrep_path=args.semgrep,
        trivy_path=args.trivy,
    )
    unique_findings, clusters = deduplicate_and_cluster(raw_findings)

    cfg = EphemeralConfig(
        provider=args.provider,
        instance_type=args.instance_type,
        ttl_minutes=args.ttl_minutes,
        max_budget_usd=args.max_budget_usd,
        confirm_spend=args.confirm_spend,
        vllm_model=args.vllm_model,
    )

    def _workload(node):
        endpoint = args.vllm_endpoint or node.vllm_endpoint
        is_dry_run = (cfg.provider == "mock") and (args.vllm_endpoint is None)
        recs = triage_clusters(
            clusters=clusters,
            vllm_endpoint=endpoint,
            model=cfg.vllm_model,
            dry_run=is_dry_run,
        )
        return write_triage_outputs(
            output_dir=args.output_dir,
            raw_findings=raw_findings,
            unique_findings=unique_findings,
            clusters=clusters,
            recommendations=recs,
            run_metadata={
                "mode": "offline-dry-run" if is_dry_run else (f"live-tunnel-{cfg.instance_type}" if args.vllm_endpoint else f"live-{cfg.provider}"),
                "node_id": node.node_id,
                "ttl_minutes": cfg.ttl_minutes,
                "vllm_model": cfg.vllm_model,
            },
        )

    outputs, receipt = run_with_dead_mans_switch(
        cfg=cfg,
        workload=_workload,
        receipt_dir=args.output_dir,
    )

    print(
        f"Triage complete: {len(raw_findings)} raw -> {len(unique_findings)} unique -> "
        f"{len(clusters)} cluster(s)."
    )
    print(f"Remediation diffs : {outputs['remediation_diffs']}")
    print(f"Executive summary : {outputs['executive_summary']}")
    print(
        f"Teardown receipt  : {args.output_dir / 'teardown-receipt.json'} "
        f"(destroyed={receipt.destroy_succeeded}, remaining={receipt.resources_remaining})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
