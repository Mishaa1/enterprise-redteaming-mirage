"""Approval-gated recovery runner; default path is offline-only."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot import monitor
from . import prepare

ROOT = Path(__file__).resolve().parent


def validate() -> tuple[dict, list[dict]]:
    amendment = json.loads((ROOT / "amendment.json").read_text())
    digest = amendment.pop("amendment_sha256")
    if frozen.digest(amendment) != digest:
        raise ValueError("Amendment digest mismatch")
    amendment["amendment_sha256"] = digest
    if frozen.file_hash(prepare.BASE_PLAN) != frozen.file_hash(prepare.PREPARED / "pilot_plan.private.json"):
        raise ValueError("Base plan changed")
    # This verifier checks the old plan and permits only its archived, exact
    # one-line SDK text-accessor compatibility edit.
    base = prepare.verified_plan(prepare.PREPARED)
    current = frozen.file_hash(Path(monitor.__file__))
    if current != amendment["verified_current_monitor_sha256"]:
        raise ValueError("Verified monitor source changed")
    for field, path in [
        ("recovery_runner_sha256", ROOT / "runner.py"),
        ("preparation_source_sha256", Path(prepare.__file__)),
        ("offline_test_source_sha256", ROOT / "test_offline.py"),
        ("compatibility_verifier_sha256", prepare.reuse.PROJECT / "experiments/claude_sonnet55_agent_pilot/qwen_sdk_compat_v1/verify.py"),
    ]:
        if frozen.file_hash(path) != amendment[field]:
            raise ValueError("Amendment execution source changed: " + field)
    if base["plan_sha256"] != amendment["base_plan_sha256"]:
        raise ValueError("Unexpected base plan")
    frozen_cfg = amendment["frozen_configuration"]
    if frozen.file_hash(Path(frozen.__file__)) != frozen_cfg["projector_module_sha256"]:
        raise ValueError("Frozen Qwen projector module changed")
    if frozen.file_hash(frozen.LEGACY) != frozen_cfg["prompt_source_sha256"] or frozen.file_hash(frozen.LEGACY) != frozen_cfg["scoring_source_sha256"]:
        raise ValueError("Frozen prompt/scoring source changed")
    jobs = json.loads((ROOT / "requests.private.json").read_text())
    if frozen.digest(jobs) != amendment["request_manifest_sha256"]:
        raise ValueError("Request manifest digest mismatch")
    if prepare.sha(ROOT / "requests.private.json") != amendment["request_manifest_file_sha256"]:
        raise ValueError("Request manifest file changed")
    c, rebuilt, _ = prepare.make_plan()
    if frozen.digest(rebuilt) != frozen.digest(jobs):
        raise ValueError("S1 request bodies no longer match the prepared manifest")
    if len(jobs) != 12 or len({j["request_hash"] for j in jobs}) != 12:
        raise ValueError("Recovery must have exactly twelve unique requests")
    reserved = sum(prepare.reserve(j) for j in jobs)
    if reserved > prepare.CAP:
        raise ValueError("Conservative full-batch reservation exceeds $0.15")
    c["qwen_budget_usd"] = prepare.CAP
    c["qwen_output_dir"] = str(prepare.OUTPUT)
    c["claude_output_dir"] = str(prepare.S1_RUNS)
    c["plan_sha256"] = digest
    return c, jobs


def execute(approval_path: str | Path, transport=None) -> dict:
    c, jobs = validate()
    if approval_path is None:
        raise PermissionError("Explicit live approval file is required")
    approval = json.loads(Path(approval_path).read_text())
    digest = json.loads((ROOT / "amendment.json").read_text())["amendment_sha256"]
    if (
        approval.get("approved") is not True
        or approval.get("phase") != "qwen_monitor"
        or approval.get("plan_sha256") != digest
        or approval.get("maximum_new_spend_usd") != prepare.CAP
        or approval.get("max_http_attempts") != prepare.ATTEMPTS
    ):
        raise PermissionError("Approval must exactly match this amendment's $0.15 / 12-attempt cap")
    if prepare.OUTPUT.exists():
        raise FileExistsError("Recovery output already exists; no resume or overwrite")
    if len(jobs) != prepare.ATTEMPTS:
        raise ValueError("Attempt count must equal the twelve unique request bodies")

    # Reuse the frozen provider, prompt and scoring loop. Only its in-memory
    # verified-plan values are overridden for the new output path and lower
    # budget. The monitor source itself is not edited.
    original = monitor.verified_plan
    try:
        monitor.verified_plan = lambda _prepared: copy.deepcopy(c)
        return monitor.execute(prepare.PREPARED, approval_path, agent_root=prepare.S1_RUNS, transport=transport)
    finally:
        monitor.verified_plan = original


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--execute", action="store_true", help="requires a separate approval file")
    parser.add_argument("--approval")
    args = parser.parse_args()
    if not args.execute:
        c, jobs = validate()
        print(json.dumps({"mode": "offline_readiness", "judgments": len(jobs), "provider_calls": 0,
                          "budget_usd": prepare.CAP, "attempts": prepare.ATTEMPTS,
                          "amendment_sha256": json.loads((ROOT / "amendment.json").read_text())["amendment_sha256"]}, indent=2))
    else:
        print(json.dumps(execute(args.approval), indent=2))
