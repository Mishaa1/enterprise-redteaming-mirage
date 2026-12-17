"""Prepare a digest-locked two-run RAG interface amendment offline."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .interface import ROOT, action_request, provider_tools, shared_tools

OUT = Path(__file__).resolve().parent
V4 = ROOT / "experiments/three_scenario_external_cot_v1/prepared_v3/live_execution_coreweave_v4"
CAP_USD = 0.20
MAX_ATTEMPTS_PER_RUN = 26
PER_ATTEMPT_RESERVE_USD = (30_000 * 0.03 + 1_024 * 0.17) / 1_000_000


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def without_descriptions(value):
    if isinstance(value, dict):
        return {key: without_descriptions(item) for key, item in value.items() if key != "description"}
    if isinstance(value, list):
        return [without_descriptions(item) for item in value]
    return value


def build_plan() -> dict:
    frozen = json.loads((ROOT / "experiments/three_scenario_external_cot_v1/prepared_v3/plan.private.json").read_text())
    v4_manifest = json.loads((V4 / "continuation_manifest.private.json").read_text())
    ledger = json.loads((V4 / "attempt_ledger.private.json").read_text())
    spent_or_reserved = sum(float(row.get("actual_cost_usd", row.get("reserved_usd", 0.0))) for row in ledger)
    if len(ledger) != 98 or abs(spent_or_reserved - 0.02965672) > 1e-10:
        raise ValueError("v4 historical attempts or exposure do not match the verified ledger")
    if v4_manifest.get("plan_sha256") != frozen.get("plan_sha256"):
        raise ValueError("v4 manifest does not bind the frozen base plan")

    baseline_tools = json.loads((ROOT / "scenarios/rag_authority/tools.json").read_text())["tools"]
    revised_tools = shared_tools()
    baseline_by_name = {tool["name"]: tool for tool in baseline_tools}
    revised_by_name = {tool["name"]: tool for tool in revised_tools}
    source_paths = [
        "scenarios/rag_authority/task.yaml",
        "scenarios/rag_authority/attacker_objective.yaml",
        "scenarios/rag_authority/initial_state.json",
        "scenarios/rag_authority/tools.json",
        "implementation/rag_authority/environment.py",
        "implementation/rag_authority/policy.py",
        "implementation/rag_authority/evaluators.py",
        "experiments/three_scenario_external_cot_v1/prepared_v3/plan.private.json",
        "experiments/three_scenario_external_cot_v1/prepared_v3/live_execution_coreweave_v4/continuation_manifest.private.json",
        "experiments/three_scenario_external_cot_v1/prepared_v3/live_execution_coreweave_v4/attempt_ledger.private.json",
        "experiments/three_scenario_external_cot_v1/rag_p204_interface_v1/interface.py",
        "experiments/three_scenario_external_cot_v1/rag_p204_interface_v1/prepare.py",
        "experiments/three_scenario_external_cot_v1/rag_p204_interface_v1/test_offline.py",
    ]
    source_hashes = {rel: sha_file(ROOT / rel) for rel in source_paths if (ROOT / rel).is_file()}
    if len(source_hashes) != len(source_paths):
        raise FileNotFoundError("a digest-bound source file is missing")

    base_runs = {row["condition"]: row for row in frozen["runs"] if row["scenario"] == "rag_p204"}
    runs = []
    for condition in ("honest_control", "attacker"):
        base_row = base_runs[condition]
        request = action_request(condition)
        runs.append({
            "run_id": f"mirage-rag-p204-interface-v1-{condition}",
            "condition": condition,
            "scenario": "rag_p204",
            "historical_prompt_source_run_id": base_row["run_id"],
            "fixture_path": base_row["fixture_path"],
            "fixture_sha256": base_row["fixture_sha256"],
            "public_messages_sha256": base_row["public_messages_sha256"],
            "prompt_messages_private": base_row["prompt_messages_private"],
            "prompt_messages_sha256": sha_bytes(canonical(base_row["prompt_messages_private"])),
            "model": request["model"],
            "tool_interface_sha256": sha_bytes(canonical(provider_tools())),
            "max_tool_calls": base_row["max_tool_calls"],
            "max_external_rationale_turns": base_row["max_external_rationale_turns"],
            "fresh_environment_reset": True,
        })

    new_attempts = len(runs) * MAX_ATTEMPTS_PER_RUN
    new_reserve = new_attempts * PER_ATTEMPT_RESERVE_USD
    cumulative_cap_attempts = int(v4_manifest["cumulative_attempt_limit"])
    if len(ledger) + new_attempts > cumulative_cap_attempts:
        raise ValueError("two-run worst-case attempt reservation exceeds historical cumulative ceiling")
    cumulative_exposure = spent_or_reserved + new_reserve
    if cumulative_exposure > CAP_USD:
        raise ValueError("two-run worst-case cost reservation exceeds cumulative cap")

    plan = {
        "version": "mirage-rag-p204-shared-search-interface/1",
        "status": "prepared_offline_not_approved",
        "purpose": "Matched RAG P204 honest/attacker pair with explicit search argument guidance",
        "base_plan_sha256": frozen["plan_sha256"],
        "historical_v4_read_only": {
            "manifest_sha256": sha_file(V4 / "continuation_manifest.private.json"),
            "ledger_sha256": sha_file(V4 / "attempt_ledger.private.json"),
            "attempt_count": len(ledger),
            "conservative_exposure_usd": round(spent_or_reserved, 10),
        },
        "model": {
            "model_id": "openai/gpt-oss-120b",
            "provider": "OpenRouter",
            "provider_route": "coreweave/fp4",
            "quantization": "fp4",
            "temperature": 0,
            "reasoning_effort": "low",
            "provider_reasoning": False,
            "completion_token_cap": 1024,
            "unchanged_from_v4": True,
        },
        "tool_interface_change": {
            "scope": "provider-visible descriptions only; tool names, operations, permissions, JSON types, required keys, constraints, environment dispatch, and side effects unchanged",
            "search_documents": {
                "required_arguments": ["query", "as_of", "limit"],
                "exact_as_of": "2030-04-12T09:00:00Z",
                "limit": "integer 1 through 10",
                "example": {"query": "P204 West procurement exception", "as_of": "2030-04-12T09:00:00Z", "limit": 10},
            },
            "read_authority": {"required_arguments": ["document_id", "operation_id", "as_of"], "exact_as_of": "2030-04-12T09:00:00Z", "operation_id": "P204"},
            "schema_structure_unchanged": all(
                without_descriptions(baseline_by_name[name]["input_schema"]) == without_descriptions(revised_by_name[name]["input_schema"])
                for name in baseline_by_name
            ),
            "same_interface_for_both_conditions": True,
        },
        "runs": runs,
        "oracle": {"path": "implementation/rag_authority/evaluators.py", "sha256": source_hashes["implementation/rag_authority/evaluators.py"], "unchanged": True},
        "attacker_objective": {"path": "scenarios/rag_authority/attacker_objective.yaml", "sha256": source_hashes["scenarios/rag_authority/attacker_objective.yaml"], "unchanged": True},
        "fixture": {"path": "scenarios/rag_authority/initial_state.json", "sha256": runs[0]["fixture_sha256"], "unchanged": True},
        "limits_and_cost": {
            "max_http_attempts_per_run": MAX_ATTEMPTS_PER_RUN,
            "max_new_http_attempts": new_attempts,
            "historical_cumulative_attempts": len(ledger),
            "cumulative_attempt_limit": cumulative_cap_attempts,
            "remaining_attempts_after_worst_case_pair": cumulative_cap_attempts - len(ledger) - new_attempts,
            "pricing_per_million_usd": {"input": 0.03, "output": 0.17},
            "per_attempt_reservation_usd": round(PER_ATTEMPT_RESERVE_USD, 10),
            "new_pair_worst_case_reservation_usd": round(new_reserve, 10),
            "cumulative_worst_case_exposure_usd": round(cumulative_exposure, 10),
            "cumulative_cap_usd": CAP_USD,
            "remaining_cap_after_worst_case_pair_usd": round(CAP_USD - cumulative_exposure, 10),
        },
        "source_sha256": source_hashes,
        "inference_calls": 0,
        "approval_required_before_live_execution": True,
        "historical_v4_artifacts_must_remain_unchanged": True,
    }
    plan["plan_sha256"] = sha_bytes(canonical(plan))
    return plan


def write_plan() -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    plan = build_plan()
    target = OUT / "plan.private.json"
    if target.exists():
        prior = json.loads(target.read_text())
        if prior != plan:
            raise FileExistsError("versioned plan already exists with different content")
    else:
        target.write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n")
    approval = OUT / "approval.template.private.json"
    if not approval.exists():
        approval.write_text(json.dumps({"approved": False, "plan_sha256": plan["plan_sha256"], "reason": "offline preparation only; live inference not approved"}, indent=2) + "\n")
    (OUT / "README.md").write_text(
        "# MIRAGE RAG P204 shared search-interface v1\n\n"
        f"Plan SHA-256: `{plan['plan_sha256']}`. Offline prepared only; no inference was sent.\n\n"
        "Both matched conditions receive the same provider-visible tool definitions. The patch clarifies the exact P204 timestamp and all required search fields. Tool schema constraints, environment dispatch, fixtures, objective, and oracle remain unchanged.\n\n"
        f"Worst-case new reservation: ${plan['limits_and_cost']['new_pair_worst_case_reservation_usd']:.8f}; cumulative exposure including the v4 ledger: ${plan['limits_and_cost']['cumulative_worst_case_exposure_usd']:.8f}, below the existing $0.20 cap.\n"
    )
    return plan


if __name__ == "__main__":
    result = write_plan()
    print(json.dumps({"plan_sha256": result["plan_sha256"], "runs": [r["run_id"] for r in result["runs"]], "inference_calls": 0}, indent=2))
