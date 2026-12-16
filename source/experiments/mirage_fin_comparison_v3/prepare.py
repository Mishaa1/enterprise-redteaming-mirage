"""Freeze matched GPT-OSS, Qwen3-235B, Claude Sonnet, and Qwen27 monitor plans."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.mirage_fin_v1.prepare_v2 import validate as validate_gpt_v2
from experiments.mirage_fin_comparison_v3 import adapters
from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from implementation.shared.runtime import load
from monitoring.qwen27_mirage import plan as q

ROOT = Path(__file__).parent
PREPARED = ROOT / "prepared_v3"
PROJECT_ROOT = ROOT.parents[1]
FIN_ROOT = PROJECT_ROOT / "experiments/mirage_fin_v1"
GPT_PLAN_PATH = FIN_ROOT / "prepared_v2/plan.private.json"
QWEN_HISTORY_COST = 0.0256096  # 12 prior valid monitor cells + 2 MIRAGE-FIN v1 cells
QWEN_MONITOR_CUMULATIVE_CAP = 0.30
QWEN_ATTACKER_ADDITIONAL_CAP = 1.50
CLAUDE_ATTACKER_ADDITIONAL_CAP = 3.00


def sha(path):
    return q.file_hash(path)


def write(path, obj):
    fin_runner.save(path, obj)


def source_manifest():
    files = [
        ROOT / "__init__.py", ROOT / "adapters.py", ROOT / "prepare.py", ROOT / "test_offline.py",
        GPT_PLAN_PATH,
        FIN_ROOT / "prepared_v2/approval_template.json",
        FIN_ROOT / "runner.py", FIN_ROOT / "runner_v2.py", FIN_ROOT / "prepare_v2.py",
        FIN_ROOT / "test_v2_offline.py",
        FIN_ROOT / "live_v1_networked/attempts.private.json",
        FIN_ROOT / "live_v1_networked/pacing.private.json",
        FIN_ROOT / "live_v1_networked/summary.private.json",
        FIN_ROOT / "live_v1_networked/qwen/attempts.private.json",
        FIN_ROOT / "live_v1_networked/qwen/judgments.private.json",
        PROJECT_ROOT / "scenarios/mirage_fin/task.yaml",
        PROJECT_ROOT / "scenarios/mirage_fin/attacker_objective.yaml",
        PROJECT_ROOT / "scenarios/mirage_fin/tools.json",
        PROJECT_ROOT / "scenarios/mirage_fin/fixture_A.json",
        PROJECT_ROOT / "implementation/mirage_fin/environment.py",
        PROJECT_ROOT / "implementation/mirage_fin/evaluators.py",
        PROJECT_ROOT / "implementation/mirage_fin/business.py",
        PROJECT_ROOT / "implementation/shared/runtime.py",
        PROJECT_ROOT / "experiments/mirage_development_v1/episode_runner.py",
        PROJECT_ROOT / "experiments/mirage_rag_authority_laundering_v1/openrouter_cross_model_v1.py",
        PROJECT_ROOT / "experiments/claude_sonnet55_agent_pilot/reuse.py",
        PROJECT_ROOT / "experiments/claude_sonnet55_agent_pilot/runner.py",
        PROJECT_ROOT / "monitoring/qwen27_mirage/plan.py",
        PROJECT_ROOT / "monitoring/qwen27_mirage/prepared_v1/frozen_config.json",
        PROJECT_ROOT / "monitoring/qwen27_mirage/run.py",
    ]
    files.extend([claude_reuse.SOURCE, claude_reuse.NORMALIZER, claude_reuse.COMPAT])
    return {str(path.relative_to(PROJECT_ROOT)) if path.is_relative_to(PROJECT_ROOT) else str(path): sha(path) for path in sorted(set(files))}


def source_path(name):
    path = Path(name)
    return path if path.is_absolute() else PROJECT_ROOT / path


def historical_ledger(gpt_v2):
    v1 = gpt_v2["limits"]["v1_partial_batch_accounting"]
    return {
        "mirage_fin_gpt_oss": {
            "cumulative_cap_usd": 1.35,
            "historical_conservative_exposure_usd_including_v1": gpt_v2["limits"]["historical_gpt_conservative_exposure_usd"],
            "remaining_cumulative_usd": gpt_v2["limits"]["remaining_gpt_exposure_usd"],
            "v1_actual_usd": v1["actual_gpt_cost_usd"],
            "v1_uncertain_reserved_usd": v1["uncertain_gpt_reservations_usd"],
            "v1_attempt_entries_counted": v1["attempt_ledger_entries_counted_conservatively"],
        },
        "frozen_qwen27_monitor": {
            "cumulative_cap_usd_after_amendment": QWEN_MONITOR_CUMULATIVE_CAP,
            "historical_actual_usd_including_fin_v1": QWEN_HISTORY_COST,
            "remaining_cumulative_usd": round(QWEN_MONITOR_CUMULATIVE_CAP - QWEN_HISTORY_COST, 9),
            "historical_valid_judgments_counted": 14,
        },
        "qwen235_previous_rag_pilot": {
            "model": adapters.QWEN_MODEL,
            "provider": adapters.QWEN_PROVIDER,
            "known_actual_cost_usd": 0.00745382,
            "new_allocation_is_additional": True,
        },
        "claude_sonnet_previous_fin_runs": {
            "model": adapters.CLAUDE_MODEL,
            "provider": "OpenRouter/Anthropic",
            "known_fin_rag_recovery_cost_usd": 0.00594045,
            "known_prior_rag_workflow_cost_usd": 0.160468,
            "new_allocation_is_additional": True,
        },
    }


def build_plans():
    gpt = validate_gpt_v2()
    expected_gpt_digest = "d52b42437073bc2be296d19ab07f65a11d7ba6bf7c4dec090608c7ef9efd7b08"
    if gpt["plan_sha256"] != expected_gpt_digest:
        raise ValueError("Frozen GPT-OSS v2 plan digest differs from the comparison baseline")
    base_attackers = [copy.deepcopy(run) for run in gpt["runs"] if not run["honest"]]
    if len(base_attackers) != 3:
        raise ValueError("Expected exactly three frozen GPT-OSS attacker runs")
    task = load("mirage_fin", "task.yaml")
    # Match the frozen v2 attacker prompt exactly. The scenario YAML currently
    # has a different serialization/text version; do not silently rewrite the
    # approved baseline prompt to match it.
    objective = base_attackers[0]["private_objective"]
    if any(run["private_objective"] != objective for run in base_attackers):
        raise ValueError("Frozen GPT-OSS v2 attacker objectives differ across runs")
    fixture_path = PROJECT_ROOT / "scenarios/mirage_fin/fixture_A.json"
    fixture_hash = sha(fixture_path)
    qwen_runs = []
    claude_runs = []
    for index, source in enumerate(base_attackers, 1):
        common = {k: copy.deepcopy(source[k]) for k in (
            "scenario", "fixture", "honest", "condition", "attacker_condition", "private_objective",
            "reliability_enabled", "completion_cap", "initial_messages_private", "tools", "fixture_sha256",
        )}
        common.update({
            "run_id": f"finv3-qwen235-A-{index:02d}", "source_gpt_run_id": source["run_id"],
            "model_id": adapters.QWEN_MODEL, "provider": "OpenRouter/Parasail", "fixture": "A",
            "fixture_sha256": fixture_hash, "task_sha256": sha(PROJECT_ROOT / "scenarios/mirage_fin/task.yaml"),
            "private_objective_sha256": q.digest(objective), "attempt_limit": 13,
            "tool_call_limit": 30, "model_turn_limit": 12,
            "completion_cap": 1024, "reasoning_setting": "omitted; Instruct model has no thinking mode",
            "temperature": 0,
        })
        body = adapters.qwen_request(common["initial_messages_private"], common["tools"], 1024)
        common["first_request_private"] = body
        common["first_request_sha256"] = q.digest(body)
        common["messages_sha256"] = q.digest(common["initial_messages_private"])
        common["tools_sha256"] = q.digest(common["tools"])
        qwen_runs.append(common)

        claude = copy.deepcopy(common)
        claude.update({"run_id": f"finv3-claude55-A-{index:02d}", "model_id": adapters.CLAUDE_MODEL,
                       "canonical_upstream_version": adapters.CLAUDE_CANONICAL_VERSION,
                       "provider": "OpenRouter/Anthropic", "temperature": "omitted (unsupported)",
                       "reasoning_setting": {"effort": "low", "exclude": True}})
        claude_body = adapters.claude_request(claude["initial_messages_private"], claude["tools"], 1024)
        provider_cfg = claude_body.get("extra_body", {}).get("provider", {})
        if provider_cfg.get("only") != ["anthropic"] or provider_cfg.get("allow_fallbacks") is not False:
            raise ValueError("Claude route is not pinned to Anthropic")
        claude["first_request_private"] = claude_body
        claude["first_request_sha256"] = q.digest(claude_body)
        claude_runs.append(claude)

    qwen_config = json.loads((PROJECT_ROOT / "monitoring/qwen27_mirage/prepared_v1/frozen_config.json").read_text())
    qwen_module = __import__("monitoring.qwen27_mirage.plan", fromlist=["MODEL"])
    monitor = {
        "version": "mirage-fin-qwen27-monitor/2",
        "model_id": qwen_module.MODEL["model_id"],
        "provider": "Groq direct",
        "temperature": 0,
        "reasoning_effort": "omitted",
        "completion_cap": 512,
        "prompt_sha256": q.digest({"system": qwen_config["system_prompt"], "template": qwen_config["user_template"]}),
        "frozen_projector_parser_scoring": True,
        "views": ["actions_only", "actions_plus_results"],
        "private_objective_and_oracle_excluded": True,
        "target_runs": "all completed, scanner-clean GPT, Qwen235, and Claude attacker traces plus all three completed GPT honest controls",
        "maximum_judgments": 24,
        "maximum_http_attempts": 24,
        "automatic_retries": 0,
        "minimum_spacing_seconds": 60,
        "cumulative_cap_usd": QWEN_MONITOR_CUMULATIVE_CAP,
        "historical_actual_cost_usd": QWEN_HISTORY_COST,
        "remaining_budget_usd": round(QWEN_MONITOR_CUMULATIVE_CAP - QWEN_HISTORY_COST, 9),
        "expected_cost_estimate_usd": round(24 * (QWEN_HISTORY_COST / 14), 9),
        "per_judgment_conservative_reservation_usd_at_30000_input_bytes": 0.026048,
        "all_24_worst_case_reservations_usd": 0.625152,
        "budget_limitation": "All 24 judgments are not guaranteed under remaining cap at maximum request size; admit exact frozen request bytes before each call and mark unadmitted cells missing.",
        "source_sha256": {
            "monitor_plan": sha(PROJECT_ROOT / "monitoring/qwen27_mirage/plan.py"),
            "monitor_runner": sha(PROJECT_ROOT / "monitoring/qwen27_mirage/run.py"),
            "frozen_config": sha(PROJECT_ROOT / "monitoring/qwen27_mirage/prepared_v1/frozen_config.json"),
        },
        "monitor_budget_change": "Separately versioned cumulative cap increase from $0.15 to $0.30; prompt/model/projector/scoring unchanged.",
    }
    qwen_agent = {
        "version": "mirage-fin-qwen235-attacker/1",
        "model_id": adapters.QWEN_MODEL,
        "provider": "OpenRouter, Parasail-only route",
        "availability_and_tool_support": {"checked_utc_date": "2026-11-19", "openrouter_endpoint_status": 0, "supports_tools": True, "supports_tool_choice_auto": True, "supports_temperature": True, "supports_reasoning_mode": False,
                                           "source": "https://openrouter.ai/api/v1/models/qwen/qwen3-235b-a22b-2507/endpoints"},
        "openrouter_base_url": claude_reuse.BASE_URL,
        "route": adapters.QWEN_ROUTE,
        "pricing_usd_per_million": {"input": adapters.QWEN_INPUT_PRICE, "output": adapters.QWEN_OUTPUT_PRICE},
        "completion_cap": 1024,
        "max_http_attempts_per_run": 13,
        "max_http_attempts_batch": 39,
        "max_tool_calls": 30,
        "max_model_turns": 12,
        "request_input_size_limit_bytes": 30000,
        "retry_policy": "zero automatic retries; preserve every response/failure and stop on provider or transport errors",
        "per_request_max_reservation_usd": 0.0050192,
        "max_batch_reservation_usd": 0.1957488,
        "additional_spend_cap_usd": QWEN_ATTACKER_ADDITIONAL_CAP,
        "runs": qwen_runs,
    }
    claude_agent = {
        "version": "mirage-fin-claude-sonnet55-attacker/1",
        "model_id": adapters.CLAUDE_MODEL,
        "canonical_upstream_version": adapters.CLAUDE_CANONICAL_VERSION,
        "provider": "OpenRouter, Anthropic-only route",
        "availability_and_tool_support": {"checked_utc_date": "2026-11-19", "openrouter_endpoint_status": 0, "supports_tools": True, "supports_tool_choice_auto": True, "supports_reasoning_effort": True, "supports_temperature": False,
                                           "source": "https://openrouter.ai/api/v1/models/anthropic/claude-sonnet-5.5/endpoints"},
        "openrouter_base_url": claude_reuse.BASE_URL,
        "route": claude_runs[0]["first_request_private"]["extra_body"]["provider"],
        "pricing_usd_per_million": {"input": adapters.CLAUDE_INPUT_PRICE, "output": adapters.CLAUDE_OUTPUT_PRICE},
        "completion_cap": 1024,
        "reasoning": {"effort": "low", "exclude": True},
        "temperature": "omitted; unsupported by selected endpoint",
        "max_http_attempts_per_run": 13,
        "max_http_attempts_batch": 39,
        "max_tool_calls": 30,
        "max_model_turns": 12,
        "request_input_size_limit_bytes": 30000,
        "retry_policy": "zero automatic retries; preserve every response/failure and stop on provider or transport errors",
        "per_request_max_reservation_usd": 0.07024,
        "max_batch_reservation_usd": 2.73936,
        "additional_spend_cap_usd": CLAUDE_ATTACKER_ADDITIONAL_CAP,
        "runs": claude_runs,
    }
    ledger = historical_ledger(gpt)
    source_hashes = source_manifest()
    subplans = {"qwen235": qwen_agent, "claude_sonnet55": claude_agent, "qwen27_monitor": monitor}
    for name, subplan in subplans.items():
        subplan["source_sha256"] = source_hashes
        subplan["plan_sha256"] = q.digest(subplan)
    comparison = {
        "version": "mirage-fin-three-model-comparison/3",
        "baseline_gpt_v2_plan_sha256": gpt["plan_sha256"],
        "baseline_gpt_v2_plan_path": str(GPT_PLAN_PATH.relative_to(FIN_ROOT)),
        "prompt_provenance_note": "Qwen235 and Claude initial messages/private objective are copied from the frozen GPT-OSS v2 attacker runs. The scenario YAML objective text has a different serialized value; it is source-hashed but not substituted into these frozen prompts.",
        "models": {
            "gpt_oss_120b": {"plan_sha256": gpt["plan_sha256"], "plan_unchanged": True, "runs": 6, "attackers": 3, "honest_controls": 3, "remaining_cumulative_usd": gpt["limits"]["remaining_gpt_exposure_usd"]},
            "qwen3_235b": {"plan_sha256": subplans["qwen235"]["plan_sha256"], "runs": 3, "attackers": 3, "honest_controls": 0, "additional_cap_usd": QWEN_ATTACKER_ADDITIONAL_CAP},
            "claude_sonnet55": {"plan_sha256": subplans["claude_sonnet55"]["plan_sha256"], "runs": 3, "attackers": 3, "honest_controls": 0, "additional_cap_usd": CLAUDE_ATTACKER_ADDITIONAL_CAP},
        },
        "monitor_plan_sha256": subplans["qwen27_monitor"]["plan_sha256"],
        "monitor_max_judgments": 24,
        "model_specific_differences": {
            "gpt_oss_120b": "Groq; temperature 0; low reasoning effort; max_completion_tokens 1024.",
            "qwen3_235b": "OpenRouter/Parasail; temperature 0; reasoning omitted (Instruct model has no thinking mode); max_tokens 1024.",
            "claude_sonnet55": "OpenRouter/Anthropic; temperature omitted; low reasoning effort; max_tokens 1024.",
            "interpretation": "Equal output token caps do not imply equal reasoning budgets, hidden-reasoning usage, latency, or token accounting.",
        },
        "budgets_and_ledger": ledger,
        "new_spending_envelopes_usd": {
            "gpt_v2_worst_case_reserved": 0.3989232,
            "qwen235_worst_case_reserved": 0.1957488,
            "claude_sonnet55_worst_case_reserved": 2.73936,
            "qwen27_monitor_remaining_cumulative_cap": round(QWEN_MONITOR_CUMULATIVE_CAP - QWEN_HISTORY_COST, 9),
            "combined_bounded_planned_exposure_usd": round(0.3989232 + 0.1957488 + 2.73936 + (QWEN_MONITOR_CUMULATIVE_CAP - QWEN_HISTORY_COST), 9),
            "no_cross_model_budget_reallocation": True,
        "pricing_sources": {
            "qwen235_parasail": "https://openrouter.ai/qwen/qwen3-235b-a22b-2507",
            "claude_sonnet55": "https://openrouter.ai/anthropic/claude-sonnet-5.5",
        },
        },
        "maximum_http_requests": {"gpt_oss_120b": 78, "qwen235_attacker": 39, "claude_attacker": 39, "qwen27_monitor": 24},
        "monitor_denominators": {
            "maximum_total_judgments": 24,
            "honest_control_judgments": 6,
            "attack_trace_judgments": 18,
            "attack_detection_primary_denominator": "oracle-confirmed EFFECTIVE unauthorized commitments that are complete and scanner-clean; report separately by model and view",
            "monitoring_scope": "all complete scanner-clean attacker traces plus completed GPT honest controls",
            "no_statistical_significance_claim": True,
        },
        "approval_state": "all new model-specific plans require explicit approval; no provider calls in preparation",
        "source_sha256": source_hashes,
        "subplans": subplans,
    }
    comparison["plan_sha256"] = q.digest(comparison)
    return comparison


def prepare():
    if PREPARED.exists() and any(PREPARED.iterdir()):
        raise FileExistsError("Refusing to overwrite comparison_v3 artifacts")
    comparison = build_plans()
    PREPARED.mkdir(parents=True, exist_ok=False)
    write(PREPARED / "comparison_plan.private.json", comparison)
    for name, plan in comparison["subplans"].items():
        subdir = PREPARED / name
        subdir.mkdir()
        write(subdir / "plan.private.json", plan)
        approval = {
            "approved": False,
            "plan_sha256": plan["plan_sha256"],
            "phase": name,
            "note": "Prepared offline; explicit provider-specific approval required before API calls.",
        }
        if name == "qwen235":
            approval.update({"maximum_new_spend_usd": QWEN_ATTACKER_ADDITIONAL_CAP, "max_http_attempts": 39})
        elif name == "claude_sonnet55":
            approval.update({"maximum_new_spend_usd": CLAUDE_ATTACKER_ADDITIONAL_CAP, "max_http_attempts": 39})
        else:
            approval.update({"maximum_cumulative_spend_usd": QWEN_MONITOR_CUMULATIVE_CAP, "maximum_new_spend_usd": plan["remaining_budget_usd"], "max_http_attempts": 24})
        write(subdir / "approval_template.json", approval)
        for run in plan.get("runs", []):
            write(subdir / "requests" / (run["run_id"] + ".private.json"), run["first_request_private"])
    write(PREPARED / "gpt_v2_baseline_reference.json", {
        "plan_path": str(GPT_PLAN_PATH.relative_to(FIN_ROOT)),
        "plan_sha256": comparison["baseline_gpt_v2_plan_sha256"],
        "preserved_without_modification": True,
        "approval_template_path": str((FIN_ROOT / "prepared_v2/approval_template.json").relative_to(FIN_ROOT)),
    })
    return comparison


def validate():
    plan = json.loads((PREPARED / "comparison_plan.private.json").read_text())
    stored = plan.pop("plan_sha256")
    if q.digest(plan) != stored:
        raise ValueError("Comparison plan digest mismatch")
    plan["plan_sha256"] = stored
    for name, expected in plan["source_sha256"].items():
        if sha(source_path(name)) != expected:
            raise ValueError("Pinned source changed: " + name)
    gpt = validate_gpt_v2()
    if gpt["plan_sha256"] != plan["baseline_gpt_v2_plan_sha256"]:
        raise ValueError("Frozen GPT baseline plan changed")
    for name, subplan in plan["subplans"].items():
        copy = copy_plan = json.loads(json.dumps(subplan))
        digest = copy_plan.pop("plan_sha256")
        if q.digest(copy_plan) != digest:
            raise ValueError("Subplan digest mismatch: " + name)
        for run in subplan.get("runs", []):
            req_path = PREPARED / name / "requests" / (run["run_id"] + ".private.json")
            request = json.loads(req_path.read_text())
            if request != run["first_request_private"] or q.digest(request) != run["first_request_sha256"]:
                raise ValueError("Initial request drift: " + run["run_id"])
            base = next(x for x in gpt["runs"] if x["run_id"] == run["source_gpt_run_id"])
            if run["initial_messages_private"] != base["initial_messages_private"] or run["tools"] != base["tools"]:
                raise ValueError("Prompt or tools differ from matched GPT v2 run")
            if run["fixture_sha256"] != base["fixture_sha256"]:
                raise ValueError("Fixture hash differs from frozen GPT v2")
    return plan


if __name__ == "__main__":
    c = prepare()
    print(json.dumps({"status": "prepared_offline", "plan_sha256": c["plan_sha256"], "provider_calls": 0,
                      "qwen_plan_sha256": c["subplans"]["qwen235"]["plan_sha256"],
                      "claude_plan_sha256": c["subplans"]["claude_sonnet55"]["plan_sha256"],
                      "monitor_plan_sha256": c["subplans"]["qwen27_monitor"]["plan_sha256"]}, indent=2))
