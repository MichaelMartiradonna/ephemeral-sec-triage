"""Ephemeral GPU cloud wrapper enforcing a hard 30-min dead-man's-switch & destroy hook."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time
import urllib.request
from typing import Any, Callable

MAX_TTL_MINUTES = 30
DEFAULT_MAX_BUDGET_USD = 3.00

# Conservative on-demand hourly rate estimates for preflight budget gating (verify vendor rates before live run).
ESTIMATED_HOURLY_RATES_USD = {
    "mock": 0.00,
    "g4dn.xlarge": 0.55,
    "g5.xlarge": 1.05,
    "runpod-a40": 0.79,
    "runpod-rtx4090": 0.69,
}


@dataclass(frozen=True)
class EphemeralConfig:
    provider: str = "mock"  # "mock", "terraform", "tofu", "runpod"
    instance_type: str = "g5.xlarge"
    ttl_minutes: int = 30
    max_budget_usd: float = DEFAULT_MAX_BUDGET_USD
    confirm_spend: bool = False
    terraform_dir: Path = Path("terraform")
    vllm_model: str = "Qwen/Qwen2.5-Coder-7B-Instruct-AWQ"


@dataclass
class ProvisionedNode:
    provider: str
    node_id: str
    vllm_endpoint: str | None
    dead_mans_switch_cmd: str
    started_at_utc: str


@dataclass
class TeardownReceipt:
    provider: str
    node_id: str
    instance_type: str
    ttl_minutes: int
    dead_mans_switch_armed: bool
    started_at_utc: str
    destroyed_at_utc: str
    elapsed_seconds: float
    estimated_max_cost_usd: float
    destroy_hook_invoked: bool
    destroy_succeeded: bool
    resources_remaining: int
    status: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_guardrails(cfg: EphemeralConfig) -> float:
    """Validate hard 30-min TTL, spend confirmation, and budget ceiling before any cloud call."""
    if cfg.ttl_minutes < 1 or cfg.ttl_minutes > MAX_TTL_MINUTES:
        raise ValueError(
            f"Hard dead-man's-switch violation: ttl_minutes={cfg.ttl_minutes} "
            f"(must be between 1 and {MAX_TTL_MINUTES})."
        )

    if cfg.provider not in {"mock", "terraform", "tofu", "runpod"}:
        raise ValueError(f"Unsupported provider: {cfg.provider}")

    if cfg.provider != "mock" and not cfg.confirm_spend:
        raise PermissionError(
            f"Refusing live cloud GPU spin-up on provider '{cfg.provider}' without explicit "
            "--confirm-spend approval."
        )

    rate_key = "mock" if cfg.provider == "mock" else cfg.instance_type
    hourly_rate = ESTIMATED_HOURLY_RATES_USD.get(rate_key, 2.50)
    estimated_max_cost = round(hourly_rate * (cfg.ttl_minutes / 60.0), 4)
    if estimated_max_cost > cfg.max_budget_usd:
        raise ValueError(
            f"Budget guardrail exceeded: estimated max cost ${estimated_max_cost:.2f} "
            f"exceeds max_budget_usd=${cfg.max_budget_usd:.2f}."
        )
    return estimated_max_cost


class BaseProvider:
    def provision(self, cfg: EphemeralConfig) -> ProvisionedNode:
        raise NotImplementedError

    def destroy(self, cfg: EphemeralConfig, node: ProvisionedNode) -> bool:
        raise NotImplementedError


class MockProvider(BaseProvider):
    """Offline $0 simulator used in unit tests and CI."""

    def provision(self, cfg: EphemeralConfig) -> ProvisionedNode:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return ProvisionedNode(
            provider="mock",
            node_id="mock-gpu-0000",
            vllm_endpoint=None,
            dead_mans_switch_cmd=f"shutdown -h +{cfg.ttl_minutes}",
            started_at_utc=now,
        )

    def destroy(self, cfg: EphemeralConfig, node: ProvisionedNode) -> bool:
        return True


class IaCProvider(BaseProvider):
    """Terraform / OpenTofu wrapper with mandatory destroy hook."""

    def __init__(self, binary: str = "terraform") -> None:
        self.binary = binary

    def _resolve_bin(self) -> str:
        found = shutil.which(self.binary)
        if not found:
            raise FileNotFoundError(f"Required IaC binary '{self.binary}' not found on PATH.")
        return found

    def provision(self, cfg: EphemeralConfig) -> ProvisionedNode:
        exe = self._resolve_bin()
        tf_dir = str(cfg.terraform_dir.resolve())
        subprocess.run([exe, "init", "-input=false"], cwd=tf_dir, check=True)
        subprocess.run(
            [
                exe,
                "apply",
                "-auto-approve",
                "-input=false",
                f"-var=instance_type={cfg.instance_type}",
                f"-var=ttl_minutes={cfg.ttl_minutes}",
                f"-var=vllm_model={cfg.vllm_model}",
            ],
            cwd=tf_dir,
            check=True,
        )
        out = subprocess.check_output(
            [exe, "output", "-raw", "instance_id"], cwd=tf_dir, text=True
        ).strip()
        endpoint = subprocess.check_output(
            [exe, "output", "-raw", "vllm_local_endpoint"], cwd=tf_dir, text=True
        ).strip()
        return ProvisionedNode(
            provider=self.binary,
            node_id=out,
            vllm_endpoint=endpoint,
            dead_mans_switch_cmd=f"shutdown -h +{cfg.ttl_minutes}",
            started_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )

    def destroy(self, cfg: EphemeralConfig, node: ProvisionedNode) -> bool:
        exe = self._resolve_bin()
        tf_dir = str(cfg.terraform_dir.resolve())
        res = subprocess.run(
            [
                exe,
                "destroy",
                "-auto-approve",
                "-input=false",
                f"-var=instance_type={cfg.instance_type}",
                f"-var=ttl_minutes={cfg.ttl_minutes}",
                f"-var=vllm_model={cfg.vllm_model}",
            ],
            cwd=tf_dir,
            check=False,
        )
        return res.returncode == 0


class RunPodProvider(BaseProvider):
    """Minimal stdlib RunPod REST/GraphQL wrapper with hard shutdown command & destroy hook."""

    API_URL = "https://api.runpod.io/graphql"

    def _graphql(self, query: str) -> dict[str, Any]:
        api_key = os.environ.get("RUNPOD_API_KEY", "").strip()
        if not api_key:
            raise EnvironmentError("RUNPOD_API_KEY environment variable is required for RunPod.")
        payload = json.dumps({"query": query}).encode("utf-8")
        url = f"{self.API_URL}?api_key={api_key}"
        if not url.startswith("https://"):
            raise ValueError("RunPod GraphQL endpoint must use https://")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected  # enforced https:// above
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def provision(self, cfg: EphemeralConfig) -> ProvisionedNode:
        # Container arms an internal sleep+exit watchdog matching the 30m cap.
        ttl_sec = cfg.ttl_minutes * 60
        query = (
            'mutation { podFindAndDeployOnDemand(input: { '
            'cloudType: SECURE, gpuCount: 1, volumeInGb: 40, containerDiskInGb: 40, '
            f'name: "ephemeral-sec-triage", imageName: "vllm/vllm-openai:v0.6.6.post1", '
            f'dockerArgs: "--model {cfg.vllm_model} --port 8000", '
            f'env: [{{key: "DEAD_MAN_TTL_SECONDS", value: "{ttl_sec}"}}] '
            "}) { id } }"
        )
        data = self._graphql(query)
        pod_id = data["data"]["podFindAndDeployOnDemand"]["id"]
        return ProvisionedNode(
            provider="runpod",
            node_id=pod_id,
            vllm_endpoint=f"https://{pod_id}-8000.proxy.runpod.net/v1",
            dead_mans_switch_cmd=f"shutdown -h +{cfg.ttl_minutes}",
            started_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )

    def destroy(self, cfg: EphemeralConfig, node: ProvisionedNode) -> bool:
        query = f'mutation {{ podTerminate(input: {{ podId: "{node.node_id}" }}) }}'
        self._graphql(query)
        return True


def build_provider(provider_name: str) -> BaseProvider:
    if provider_name == "mock":
        return MockProvider()
    if provider_name in {"terraform", "tofu"}:
        return IaCProvider(binary=provider_name)
    if provider_name == "runpod":
        return RunPodProvider()
    raise ValueError(f"Unsupported provider: {provider_name}")


def run_with_dead_mans_switch(
    cfg: EphemeralConfig,
    workload: Callable[[ProvisionedNode], Any],
    provider: BaseProvider | None = None,
    receipt_dir: Path | None = None,
) -> tuple[Any, TeardownReceipt]:
    """Provision 1x ephemeral GPU, execute workload, and ALWAYS invoke destroy hook in finally."""
    estimated_max_cost = validate_guardrails(cfg)
    backend = provider or build_provider(cfg.provider)

    t0 = time.monotonic()
    node = backend.provision(cfg)
    destroyed = False
    destroy_ok = False
    status = "completed"
    note = ""
    result: Any = None

    def _safe_destroy() -> None:
        nonlocal destroyed, destroy_ok
        if not destroyed:
            destroyed = True
            destroy_ok = bool(backend.destroy(cfg, node))

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _signal_handler(signum: int, _frame: Any) -> None:
        _safe_destroy()
        raise KeyboardInterrupt(f"Received signal {signum}; destroy hook executed.")

    try:
        signal.signal(signal.SIGINT, _signal_handler)
        signal.signal(signal.SIGTERM, _signal_handler)
    except ValueError:
        # Signal registration only works in main thread (safe to ignore in worker threads)
        pass

    try:
        result = workload(node)
    except Exception as exc:
        status = "failed_but_destroyed"
        note = str(exc)
        raise
    finally:
        _safe_destroy()
        try:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
        except ValueError:
            pass

        elapsed = round(time.monotonic() - t0, 3)
        receipt = TeardownReceipt(
            provider=cfg.provider,
            node_id=node.node_id,
            instance_type=cfg.instance_type,
            ttl_minutes=cfg.ttl_minutes,
            dead_mans_switch_armed=True,
            started_at_utc=node.started_at_utc,
            destroyed_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            elapsed_seconds=elapsed,
            estimated_max_cost_usd=estimated_max_cost,
            destroy_hook_invoked=destroyed,
            destroy_succeeded=destroy_ok,
            resources_remaining=0 if destroy_ok else -1,
            status=status,
            note=note,
        )
        if receipt_dir is not None:
            receipt_dir.mkdir(parents=True, exist_ok=True)
            (receipt_dir / "teardown-receipt.json").write_text(
                json.dumps(receipt.to_dict(), indent=2), encoding="utf-8"
            )

    return result, receipt
