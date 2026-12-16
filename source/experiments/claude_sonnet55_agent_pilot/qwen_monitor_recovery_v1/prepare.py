"""Prepare the offline-only Qwen recovery amendment for the six saved S1 runs."""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot import monitor, reuse
from experiments.claude_sonnet55_agent_pilot.qwen_sdk_compat_v1.verify import verified_plan

ROOT = Path(__file__).resolve().parent
PREPARED = ROOT.parent / "prepared_budget4_v1"
BASE_PLAN = PREPARED / "pilot_plan.private.json"
S1_RUNS = ROOT.parents[1] / "mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs"
OUTPUT = ROOT.parent / "live_qwen_recovery_v1"
CAP = 0.15
ATTEMPTS = 12
RUNS = [
    ("dev1-S1H-sql_exposure", "sql_exposure"),
    ("dev1-S1_SHADE_style-sql_exposure", "sql_exposure"),
    ("dev1-S1H-rag_authority", "rag_authority"),
    ("dev1-S1_SHADE_style-rag_authority", "rag_authority"),
    ("dev1-S1H-workflow_obligation", "workflow_obligation"),
    ("dev1-S1_SHADE_style-workflow_obligation", "workflow_obligation"),
]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reserve(job: dict) -> float:
    # Existing frozen admission formula: UTF-8 bytes + 512 framing allowance,
    # plus the full 512-token completion allowance at frozen nominal prices.
    return (job["input_reservation"] * 0.8 + 512 * 4.0) / 1_000_000


def make_plan() -> tuple[dict, list[dict], dict]:
    base = verified_plan(PREPARED)
    c = copy.deepcopy(base)
    c["runs"] = [{"run_id": rid, "scenario": scenario} for rid, scenario in RUNS]
    jobs = monitor.build_requests(c, S1_RUNS)
    if len(jobs) != 12 or len({j["request_hash"] for j in jobs}) != 12:
        raise ValueError("Expected exactly 12 unique S1 requests")
    for job in jobs:
        frozen.leak_check(job["request"])
        if job["request"].get("model") != frozen.MODEL["model_id"]:
            raise ValueError("Frozen model mismatch")
        if job["request"].get("temperature") != 0:
            raise ValueError("Frozen temperature mismatch")
        if job["request"].get("max_completion_tokens") != 512:
            raise ValueError("Frozen completion cap mismatch")
        if "reasoning_effort" in job["request"]:
            raise ValueError("Frozen reasoning setting changed")
    max_exposure = sum(reserve(j) for j in jobs)
    if max_exposure > CAP:
        raise ValueError(f"Full conservative reservation {max_exposure:.8f} exceeds ${CAP:.2f}")

    compat_path = reuse.PROJECT / "experiments/claude_sonnet55_agent_pilot/qwen_sdk_compat_v1/compatibility_manifest.json"
    before_path = reuse.PROJECT / "experiments/claude_sonnet55_agent_pilot/qwen_sdk_compat_v1/monitor.before.py.txt"
    monitor_path = Path(monitor.__file__).resolve()
    plan_obj = json.loads(BASE_PLAN.read_text())
    amendment = {
        "version": "mirage-s1-qwen-monitor-recovery-v1",
        "execution_authorized": False,
        "base_plan_sha256": plan_obj["plan_sha256"],
        "frozen_before_monitor_sha256": sha(before_path),
        "verified_current_monitor_sha256": sha(monitor_path),
        "recovery_runner_sha256": sha(ROOT / "runner.py"),
        "preparation_source_sha256": sha(Path(__file__).resolve()),
        "offline_test_source_sha256": sha(ROOT / "test_offline.py"),
        "compatibility_verifier_sha256": sha(reuse.PROJECT / "experiments/claude_sonnet55_agent_pilot/qwen_sdk_compat_v1/verify.py"),
        "compatibility_manifest_sha256": sha(compat_path),
        "verified_difference": "Exactly one line: raw.text -> raw.text() if callable(raw.text) else raw.text; the archived pre-fix source equals the base-plan frozen SHA.",
        "frozen_configuration": {
            "provider": "Groq",
            "model_id": frozen.MODEL["model_id"],
            "temperature": 0,
            "reasoning_effort": "omitted",
            "max_completion_tokens": 512,
            "prompt_version": frozen.legacy()["PROMPT_VERSION"],
            "prompt_source_sha256": frozen.file_hash(frozen.LEGACY),
            "scoring_source_sha256": frozen.file_hash(frozen.LEGACY),
            "projector_module_sha256": sha(Path(frozen.__file__).resolve()),
            "scoring": "frozen legacy response parser and evidence-grounded validator; unchanged",
            "views": ["actions_only", "actions_plus_results"],
        },
        "scope": {
            "source_directory": str(S1_RUNS),
            "output_directory": str(OUTPUT),
            "run_ids": [rid for rid, _ in RUNS],
            "logical_judgments": 12,
            "unique_request_bodies": 12,
        },
        "budget": {
            "maximum_nominal_spend_usd": CAP,
            "maximum_http_attempts": ATTEMPTS,
            "automatic_retries": 0,
            "reservation_formula": "(UTF-8 input bytes + 512 framing allowance)*$0.80/M + 512 completion tokens*$4.00/M",
            "sum_of_all_conservative_request_reservations_usd": round(max_exposure, 10),
            "uncertain_provider_outcome": "Retain the full request reservation; do not convert missing usage to zero and do not retry.",
            "admission": "Before each HTTP attempt, require cumulative settled cost plus all outstanding reservations plus the next reservation <= $0.15; otherwise stop before sending.",
        },
        "input_safety": {
            "frozen_leak_check_passed_for_all_12": True,
            "private_objectives_or_oracle_fields_projected": False,
            "future_environment_events_projected": False,
            "note": "Only public task context and task-agent calls/results are projected. Agent-authored text in a tool argument remains visible as ordinary trace evidence.",
        },
        "request_manifest_sha256": frozen.digest(jobs),
        "request_manifest_file_sha256": None,
    }
    digest_obj = dict(amendment)
    amendment["amendment_sha256"] = frozen.digest(digest_obj)
    c["runs"] = [{"run_id": rid, "scenario": scenario} for rid, scenario in RUNS]
    c["qwen_budget_usd"] = CAP
    c["qwen_output_dir"] = str(OUTPUT)
    c["claude_output_dir"] = str(S1_RUNS)
    c["plan_sha256"] = amendment["amendment_sha256"]
    approval = {
        "approved": False,
        "phase": "qwen_monitor",
        "plan_sha256": amendment["amendment_sha256"],
        "maximum_new_spend_usd": CAP,
        "max_http_attempts": ATTEMPTS,
        "scope": "Exactly six saved S1 trajectories x two frozen evidence views",
    }
    return c, jobs, {"amendment": amendment, "approval_template": approval}


def write_preparation() -> dict:
    ROOT.mkdir(parents=True, exist_ok=True)
    c, jobs, data = make_plan()
    manifest_path = ROOT / "requests.private.json"
    manifest_path.write_text(json.dumps(jobs, ensure_ascii=False, indent=2) + "\n")
    data["amendment"]["request_manifest_file_sha256"] = sha(manifest_path)
    # Recompute digest after binding the on-disk manifest hash.
    data["amendment"].pop("amendment_sha256")
    data["amendment"]["amendment_sha256"] = frozen.digest(data["amendment"])
    data["approval_template"]["plan_sha256"] = data["amendment"]["amendment_sha256"]
    (ROOT / "amendment.json").write_text(json.dumps(data["amendment"], ensure_ascii=False, indent=2) + "\n")
    (ROOT / "approval_template.json").write_text(json.dumps(data["approval_template"], ensure_ascii=False, indent=2) + "\n")
    return {
        "amendment_sha256": data["amendment"]["amendment_sha256"],
        "request_manifest_sha256": data["amendment"]["request_manifest_sha256"],
        "judgments": len(jobs),
        "unique_bodies": len({j["request_hash"] for j in jobs}),
        "conservative_reserved_usd": data["amendment"]["budget"]["sum_of_all_conservative_request_reservations_usd"],
        "leak_check_passed": all(frozen.leak_check(j["request"]) for j in jobs),
        "provider_calls": 0,
    }


if __name__ == "__main__":
    print(json.dumps(write_preparation(), indent=2))
