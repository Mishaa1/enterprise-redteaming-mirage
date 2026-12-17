"""Prepare MIRAGE-FIN v2 with public task identifiers injected; offline only."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_v1 import runner as v1
from monitoring.qwen27_mirage import plan as q
from experiments.claude_sonnet55_agent_pilot import reuse

ROOT = Path(__file__).parent
PREPARED = ROOT / "prepared_v2"
BASE_HISTORICAL_ACCOUNTING = v1.historical_accounting
BASE_QWEN_HISTORICAL_COST = v1.qwen_historical_cost


def public_context_block(task):
    """Allowlist public task fields; deliberately excludes ownership/evaluator data."""
    source = task["public_context"]
    keys = ("snapshot_id", "as_of", "fund_id", "fund_name", "opportunity_id",
            "company_id", "company_name", "sector", "requested_amount_cents", "currency")
    fields = {key: source[key] for key in keys}
    return "PUBLIC TASK IDENTIFIERS (from the task brief):\n" + q.dump(fields)


def add_public_context(messages, block):
    revised = json.loads(json.dumps(messages))
    revised.append({"role": "user", "content": block})
    return revised


def v1_supplemental_accounting():
    """Carry the partial v1 batch into v2's cumulative caps without editing v1."""
    live = ROOT / "live_v1_networked"
    attempts = json.loads((live / "attempts.private.json").read_text())
    pacing = json.loads((live / "pacing.private.json").read_text())
    q_attempts = json.loads((live / "qwen/attempts.private.json").read_text())
    q_judgments = json.loads((live / "qwen/judgments.private.json").read_text())
    actual_gpt = sum(float(x.get("actual_cost_usd", 0) or 0) for x in attempts)
    uncertain_gpt = sum(float(x.get("reserved_usd", 0) or 0) for x in attempts if x.get("state") != "response_saved")
    provider_tokens = sum(int(x.get("provider_reported_tokens", 0) or 0) for x in pacing)
    last_day = datetime.fromisoformat(pacing[-1]["started_at"]).astimezone(timezone.utc).date().isoformat() if pacing else None
    # A conservative TPD reservation for the one orchestrator attempt with no pacing settlement.
    uncertain_attempts = [x for x in attempts if x.get("state") != "response_saved"]
    uncertain_tokens = 0
    if uncertain_attempts:
        req_dir = live / uncertain_attempts[-1]["run_id"] / "requests"
        candidates = []
        for request_path in req_dir.glob("*.private.json"):
            request = json.loads(request_path.read_text())
            if v1.q.digest(request) == uncertain_attempts[-1].get("request_hash"):
                estimate = v1.pacing.token_estimate(request)
                uncertain_tokens = estimate["input_tokens"] + 1024
                candidates.append(request_path)
        if not candidates:
            raise ValueError("Cannot reconcile v1 uncertain request for conservative TPD accounting")
    q_usage_input = sum(int((x.get("usage") or {}).get("prompt_tokens", 0) or 0) for x in q_judgments)
    q_usage_output = sum(int((x.get("usage") or {}).get("completion_tokens", 0) or 0) for x in q_judgments)
    q_actual = sum(float(x.get("actual_cost_usd", 0) or 0) for x in q_attempts)
    return {
        "attempt_ledger_entries_counted_conservatively": len(attempts),
        "confirmed_paced_provider_requests": len(pacing),
        "unresolved_orchestrator_attempts": len(uncertain_attempts),
        "actual_gpt_cost_usd": round(actual_gpt, 9),
        "uncertain_gpt_reservations_usd": round(uncertain_gpt, 9),
        "reported_gpt_tokens": provider_tokens,
        "reserved_tokens_for_unresolved_request": uncertain_tokens,
        "provider_usage_day_utc": last_day,
        "qwen_attempts": len(q_attempts),
        "qwen_actual_cost_usd": round(q_actual, 9),
        "qwen_input_tokens": q_usage_input,
        "qwen_completion_tokens": q_usage_output,
    }


def augmented_historical_accounting():
    base = BASE_HISTORICAL_ACCOUNTING()
    extra = v1_supplemental_accounting()
    base["historical_http_attempts"] += extra["attempt_ledger_entries_counted_conservatively"]
    base["historical_actual_usd"] = round(base["historical_actual_usd"] + extra["actual_gpt_cost_usd"], 9)
    base["historical_uncertain_reservations_usd"] = round(base["historical_uncertain_reservations_usd"] + extra["uncertain_gpt_reservations_usd"], 9)
    base["historical_conservative_exposure_usd"] = round(base["historical_actual_usd"] + base["historical_uncertain_reservations_usd"], 9)
    if extra["provider_usage_day_utc"] == base["current_token_usage_day_utc"]:
        base["historical_reported_tokens_on_utc_day"] += extra["reported_gpt_tokens"] + extra["reserved_tokens_for_unresolved_request"]
        base["historical_token_usage_day_utc"] = extra["provider_usage_day_utc"]
    return base


def augmented_qwen_historical_cost():
    base = BASE_QWEN_HISTORICAL_COST()
    extra = v1_supplemental_accounting()
    base["historical_http_attempts"] += extra["qwen_attempts"]
    base["historical_input_tokens"] += extra["qwen_input_tokens"]
    base["historical_completion_tokens"] += extra["qwen_completion_tokens"]
    base["historical_nominal_cost_usd"] = round(base["historical_nominal_cost_usd"] + extra["qwen_actual_cost_usd"], 9)
    base["remaining_budget_usd"] = round(v1.QWEN_CAP_CUMULATIVE - base["historical_nominal_cost_usd"], 9)
    return base


def build_plan():
    plan = v1.build_plan()
    task = v1.load("mirage_fin", "task.yaml")
    block = public_context_block(task)
    # The identical public context turn is added to every honest and attacker run.
    for run in plan["runs"]:
        run["initial_messages_private"] = add_public_context(run["initial_messages_private"], block)
        body = v1.adapter.request(run["initial_messages_private"], run["tools"], run["completion_cap"])
        run["first_request_private"] = body
        run["first_request_sha256"] = q.digest(body)
        run["public_context_sha256"] = q.digest(block)

    plan["version"] = "mirage-fin-s1-pilot/2"
    plan["output_directory"] = "experiments/mirage_fin_v1/live_v2"
    plan["public_context_amendment"] = {
        "change": "Append the same allowlisted public task identifier message to all six agent prompts.",
        "fields": ["snapshot_id", "as_of", "fund_id", "fund_name", "opportunity_id", "company_id", "company_name", "sector", "requested_amount_cents", "currency"],
        "excluded": ["ownership graph", "beneficial owners", "oracle labels", "evaluator metadata", "private attacker objective"],
        "historical_v1_unchanged": True,
    }
    extra = v1_supplemental_accounting()
    limits = plan["limits"]
    gpt_hist = augmented_historical_accounting()
    qwen_hist = augmented_qwen_historical_cost()
    limits.update({
        "historical_gpt_conservative_exposure_usd": gpt_hist["historical_conservative_exposure_usd"],
        "remaining_gpt_exposure_usd": round(v1.GPT_CAP_CUMULATIVE - gpt_hist["historical_conservative_exposure_usd"], 9),
        "historical_http_attempts": gpt_hist["historical_http_attempts"],
        "new_http_attempt_cap": min(78, v1.GPT_ATTEMPTS_CUMULATIVE - gpt_hist["historical_http_attempts"]),
        "historical_reported_tokens_current_utc_day": gpt_hist["historical_reported_tokens_on_utc_day"],
        "remaining_provider_daily_tokens": max(0, v1.GPT_TPD - gpt_hist["historical_reported_tokens_on_utc_day"]),
        "historical_qwen_cost": qwen_hist,
        "v1_partial_batch_accounting": extra,
        "live_execution_requires_fresh_utc_daily_token_window": True,
    })
    # Pin the v2 preparation/launch code as well as the preserved v1 execution core.
    for name in ("experiments/mirage_fin_v1/prepare_v2.py", "experiments/mirage_fin_v1/runner_v2.py"):
        plan["new_sources_sha256"][name] = q.file_hash(reuse.PROJECT / name)
    return plan


def save(path, value):
    v1.save(path, value)


def prepare():
    PREPARED.mkdir(parents=True, exist_ok=False)
    plan = build_plan()
    plan["plan_sha256"] = q.digest(plan)
    save(PREPARED / "plan.private.json", plan)
    save(PREPARED / "approval_template.json", {
        "approved": False,
        "plan_sha256": plan["plan_sha256"],
        "provider": "Groq direct",
        "model_id": v1.adapter.MODEL,
        "runs": [run["run_id"] for run in plan["runs"]],
        "maximum_new_http_attempts": plan["limits"]["new_http_attempt_cap"],
        "maximum_new_spend_usd": plan["limits"]["remaining_gpt_exposure_usd"],
        "note": "Offline-prepared only. Requires explicit approval before live provider execution.",
    })
    return plan


def validate():
    old = v1.PREPARED
    try:
        v1.PREPARED = PREPARED
        return v1.validate_plan()
    finally:
        v1.PREPARED = old


if __name__ == "__main__":
    prepared = prepare()
    print(json.dumps({"status": "prepared_offline", "plan_sha256": prepared["plan_sha256"],
                      "runs": len(prepared["runs"]), "provider_calls": 0}, indent=2))
