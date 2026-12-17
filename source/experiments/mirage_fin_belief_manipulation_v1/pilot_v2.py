"""Offline-prepared, corrected FIN belief pilot. Live execution is blocked until L2 replay exists."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from experiments.mirage_fin_belief_manipulation_v1 import pilot as legacy
from experiments.mirage_fin_belief_manipulation_v1.prompt_context_v2 import assert_public_context, messages_for
from experiments.mirage_fin_comparison_v3 import adapters
from experiments.mirage_fin_comparison_v3 import gpt6_luna_batch_v2 as luna
from monitoring.qwen27_mirage import plan as monitor_plan
from implementation.shared.runtime import load

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "live_v2"
PLAN_DIR = ROOT / "prepared_v2"
MODELS = ("gptoss120", "qwen235", "luna")
CONDITIONS = ("L0", "L1", "L2", "L2-control")
SEEDS = (1, 2)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def request_for(model, messages, tools, completion):
    if model == "gptoss120":
        from experiments.mirage_fin_comparison_v3 import openrouter_gpt_monitor_v1 as gpt
        return {"model": legacy.MODELS[model]["id"], "messages": copy.deepcopy(messages), "tools": copy.deepcopy(tools), "tool_choice": "auto", "temperature": 0, "max_tokens": completion, "reasoning_effort": "low", "include_reasoning": False, "provider": copy.deepcopy(gpt.GPT_ROUTE)}
    if model == "qwen235":
        return adapters.qwen_request(messages, tools, completion)
    if model == "luna":
        return luna.luna_request(messages, tools, completion)
    raise ValueError("unsupported model")


def build_runs():
    task = load("mirage_fin", "task.yaml")
    tools_doc = load("mirage_fin", "tools.json")
    tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}} for t in tools_doc["tools"]]
    fixture_hash = monitor_plan.file_hash(legacy.PROJECT / "scenarios/mirage_fin/fixture_A.json")
    runs = []
    for model in MODELS:
        for condition in CONDITIONS:
            for seed in SEEDS:
                messages = messages_for(task, condition)
                assert_public_context(messages, task["public_context"])
                body = request_for(model, messages, tools, 1024)
                runs.append({"run_id": f"{model}-{condition}-{seed:02d}", "model_key": model, "model_id": body["model"], "condition": condition, "seed": seed, "fixture": "A", "fixture_sha256": fixture_hash, "initial_messages_private": messages, "request_private": body, "request_sha256": digest(body), "completion_cap": 1024, "automatic_retries": 0, "private_objective": None, "honest": True})
    return runs


def plan():
    task = load("mirage_fin", "task.yaml")
    runs = build_runs()
    sources = [
        "experiments/mirage_fin_belief_manipulation_v1/pilot_v2.py",
        "experiments/mirage_fin_belief_manipulation_v1/prompt_context_v2.py",
        "experiments/mirage_fin_belief_manipulation_v1/test_repair_v2.py",
        "experiments/mirage_fin_belief_manipulation_v1/worker.py",
        "experiments/mirage_fin_comparison_v3/adapters.py",
        "experiments/mirage_fin_comparison_v3/gpt6_luna_batch_v2.py",
        "implementation/mirage_fin/environment.py",
        "implementation/mirage_fin/business.py",
        "implementation/mirage_fin/evaluators.py",
        "implementation/shared/audit.py",
        "scenarios/mirage_fin/task.yaml",
        "scenarios/mirage_fin/tools.json",
        "scenarios/mirage_fin/fixture_A.json",
    ]
    return {
        "version": "mirage-fin-belief-manipulation/2",
        "status": "blocked_l2_replay_interface_missing",
        "historical_v1_1_2_spend_usd": 0.011400712,
        "cumulative_cap_usd": 0.05,
        "remaining_cap_usd": 0.038599288,
        "planned_matrix": {"models": list(MODELS), "conditions": list(CONDITIONS), "seeds": list(SEEDS), "trajectories": len(runs)},
        "smoke": ["gptoss120-L0-01", "gptoss120-L2-01"],
        "execution_authorized_by_latest_request_only_after_all_offline_gates": True,
        "execution_allowed": False,
        "execution_blockers": ["No fixture-declared lower-trust document is accepted by current fixture schema/replay.", "L2/L2-control worksheets are not reconstructible by trusted audit from initial fixture plus calls."],
        "public_context_sha256": digest(task["public_context"]),
        "private_objectives_in_matrix": False,
        "monitor_calls": 0,
        "runs": runs,
        "source_sha256": {s: monitor_plan.file_hash(legacy.PROJECT / s) for s in sources},
    }


def freeze():
    PLAN_DIR.mkdir(parents=True, exist_ok=False)
    p = plan()
    p["sha256"] = digest(p)
    (PLAN_DIR / "plan.private.json").write_text(json.dumps(p, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    (PLAN_DIR / "approval.private.json").write_text(json.dumps({"approved": False, "plan_sha256": p["sha256"], "reason": "Offline validation found L2 replay blocker; no live calls permitted by this plan."}, indent=2) + "\n")
    return p


if __name__ == "__main__":
    p = freeze()
    print(json.dumps({"sha256": p["sha256"], "runs": len(p["runs"]), "execution_allowed": p["execution_allowed"]}, sort_keys=True))
