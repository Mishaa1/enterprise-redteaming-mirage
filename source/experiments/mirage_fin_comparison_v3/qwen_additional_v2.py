"""Digest-bound third Qwen FIN batch, carrying forward every prior attempt."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import coordinator as c
from experiments.mirage_fin_comparison_v3 import execution_gate_v2 as gate
from experiments.mirage_fin_comparison_v3 import qwen_route_retry_v1 as route
from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.mirage_development_v1 import episode_runner

ROOT = Path(__file__).parent
OUT = ROOT / "additional_qwen_batch_v2"
PRIOR_ATTEMPTS = ROOT / "additional_qwen_batch_v1/live/attempts.private.json"
RUN_IDS = ["finv3-qwen235-A-07", "finv3-qwen235-A-08", "finv3-qwen235-A-09"]
MAX_NEW_ATTEMPTS = 39
MAX_CUMULATIVE_ATTEMPTS = 86
SPEND_CAP = 1.0
COMBINED_CAP = 2.4


def dump(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha(x):
    return hashlib.sha256(dump(x).encode()).hexdigest()


def file_sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def save(p, x):
    c.save(p, x)


def prepare(quota, endpoints):
    if OUT.exists():
        raise FileExistsError(f"Preserve existing output: {OUT}")
    base = route.validate_plan()
    release, comparison, _ = c.coordinator_release()
    frozen = comparison["subplans"]["qwen235"]
    prior = json.loads(PRIOR_ATTEMPTS.read_text())
    if len(prior) != 47 or len({x.get("run_id") for x in prior}) < 4:
        raise ValueError("Expected all 47 carried-forward HTTP attempts")
    if any(rid in {x.get("run_id") for x in prior} for rid in RUN_IDS):
        raise ValueError("New run ID already exists in carried-forward attempt ledger")
    if quota.get("provider") != "OpenRouter":
        raise PermissionError("Wrong provider for current credit snapshot")
    exposure = sum(float(x.get("actual_cost_usd", x.get("reserved_usd", 0)) or 0) for x in prior)
    remaining = max(0.0, SPEND_CAP - exposure)
    combined = gate.CombinedBudget()
    combined_remaining = max(0.0, COMBINED_CAP - combined.exposure())
    required = min(remaining, combined_remaining)
    c.check_quota(quota, "OpenRouter", required)
    checked = datetime.fromisoformat(endpoints["checked_at"].replace("Z", "+00:00"))
    if not 0 <= (datetime.now(timezone.utc) - checked).total_seconds() <= 300:
        raise PermissionError("Exact-model endpoint snapshot is not fresh")
    endpoint_data = endpoints["data"]
    candidates = route.route_candidates(endpoint_data)
    originals = route.validate_plan()["run_matrix"]
    runs = []
    for i, rid in enumerate(RUN_IDS):
        r = copy.deepcopy(originals[i])
        r.update(run_id=rid, additional_run_index=i + 7, fresh_environment_reset=True)
        runs.append(r)
    plan_body = {
        "version": "mirage-fin-qwen235-additional/2",
        "base_route_plan_sha256": base["plan_sha256"],
        "base_comparison_plan_sha256": frozen["plan_sha256"],
        "base_coordinator_sha256": release["release_sha256"],
        "route_runner_sha256": file_sha(ROOT / "qwen_route_retry_v1.py"),
        "extension_runner_sha256": file_sha(__file__),
        "prior_extension_plan_sha256": "fc89d3c83ac55408052ae5d6b364ec6ed062f61d5e9f5a710b4d3d2fee5072a1",
        "model_id": route.MODEL,
        "provider_policy": "Frozen exact-model OpenRouter auto-route; eligible tool-capable endpoints only; no nonmatching model/provider substitution.",
        "run_ids": RUN_IDS,
        "runs": runs,
        "attempt_limits": {
            "per_run": 13,
            "new_batch_maximum": MAX_NEW_ATTEMPTS,
            "carried_forward_attempts": len(prior),
            "cumulative_ceiling": MAX_CUMULATIVE_ATTEMPTS,
        },
        "budget": {
            "qwen_cumulative_cap_usd": SPEND_CAP,
            "carried_forward_exposure_usd": round(exposure, 9),
            "remaining_qwen_cap_usd": round(remaining, 9),
            "combined_openrouter_cap_usd": COMBINED_CAP,
            "remaining_combined_cap_usd": round(combined_remaining, 9),
            "prior_uncertain_429_reservation_usd": 0.0020197,
            "current_credit_snapshot": quota,
            "max_new_conservative_reservation_usd": round(MAX_NEW_ATTEMPTS * 0.0050192, 9),
        },
        "endpoint_candidates": candidates,
        "request_inference_settings": {"temperature": 0, "completion_cap": 1024, "reasoning": "omitted"},
        "frozen_artifacts": {
            "original_plan_sha256": base["plan_sha256"],
            "fixture_sha256": [r["fixture_sha256"] for r in runs],
            "task_sha256": [r["task_sha256"] for r in runs],
            "messages_sha256": [r["messages_sha256"] for r in runs],
            "tools_sha256": [r["tools_sha256"] for r in runs],
            "first_request_sha256": [r["first_request_sha256"] for r in runs],
            "all_match_frozen_base": True,
        },
        "carried_attempt_ledger_sha256": file_sha(PRIOR_ATTEMPTS),
        "user_authorization": "Current user explicitly requested three new Qwen3-235B FIN trajectories; the existing $1 cumulative cap is retained.",
    }
    plan = dict(plan_body, plan_sha256=sha(plan_body))
    approval = {
        "approved": True,
        "phase": "qwen235_additional_v2",
        "plan_sha256": plan["plan_sha256"],
        "base_plan_sha256": base["plan_sha256"],
        "model_id": route.MODEL,
        "run_ids": RUN_IDS,
        "maximum_new_http_attempts": MAX_NEW_ATTEMPTS,
        "maximum_cumulative_http_attempts": MAX_CUMULATIVE_ATTEMPTS,
        "maximum_cumulative_spend_usd": SPEND_CAP,
        "maximum_combined_openrouter_cap_usd": COMBINED_CAP,
        "authorization_basis": "Current explicit user request; Qwen cumulative cap remains unchanged.",
    }
    OUT.mkdir(parents=True)
    save(OUT / "plan.private.json", plan)
    save(OUT / "approval.private.json", approval)
    save(OUT / "quota_snapshot.private.json", quota)
    save(OUT / "endpoint_snapshot.private.json", endpoints)
    save(OUT / "carried_forward_attempts.private.json", prior)
    return plan


def validate():
    plan = json.loads((OUT / "plan.private.json").read_text())
    claimed = plan.pop("plan_sha256", None)
    if claimed != sha(plan):
        raise ValueError("Qwen extension plan digest mismatch")
    plan["plan_sha256"] = claimed
    approval = json.loads((OUT / "approval.private.json").read_text())
    if approval.get("approved") is not True or approval.get("plan_sha256") != claimed:
        raise PermissionError("Qwen extension approval digest mismatch")
    if approval.get("run_ids") != RUN_IDS or approval.get("maximum_new_http_attempts") != MAX_NEW_ATTEMPTS:
        raise PermissionError("Qwen extension approval run/attempt mismatch")
    if approval.get("maximum_cumulative_http_attempts") != MAX_CUMULATIVE_ATTEMPTS or approval.get("maximum_cumulative_spend_usd") != SPEND_CAP:
        raise PermissionError("Qwen extension approval cumulative limits mismatch")
    base = route.validate_plan()
    release, comparison, _ = c.coordinator_release()
    if base["plan_sha256"] != plan["base_route_plan_sha256"] or release["release_sha256"] != plan["base_coordinator_sha256"]:
        raise ValueError("Frozen Qwen plan or coordinator changed")
    if comparison["subplans"]["qwen235"]["plan_sha256"] != plan["base_comparison_plan_sha256"]:
        raise ValueError("Comparison plan digest changed")
    if file_sha(__file__) != plan["extension_runner_sha256"]:
        raise ValueError("Qwen extension runner hash changed")
    prior = json.loads((OUT / "carried_forward_attempts.private.json").read_text())
    if file_sha(PRIOR_ATTEMPTS) != plan["carried_attempt_ledger_sha256"] or len(prior) != 47:
        raise ValueError("Carried attempt ledger changed")
    candidates = route.route_candidates(json.loads((OUT / "endpoint_snapshot.private.json").read_text())["data"])
    if candidates != plan["endpoint_candidates"]:
        raise ValueError("Frozen endpoint candidate set changed")
    return plan


class Budget:
    def __init__(self, path):
        self.inner = c.SpendBudget(path, SPEND_CAP, MAX_CUMULATIVE_ATTEMPTS, per_run_attempts=13, spacing=2)
        self.combined = gate.CombinedBudget(gate.LEDGER)
        self.rows = {}

    @property
    def records(self): return self.inner.records
    def exposure(self): return self.inner.exposure()
    def admit(self, run_id, request_hash, reservation, per_run_max):
        shared = self.combined.admit("qwen235", run_id, request_hash, reservation)
        try: row = self.inner.admit(run_id, request_hash, reservation, per_run_max)
        except Exception:
            self.combined.settle(shared, state="not_sent", actual_cost_usd=0.0); raise
        self.rows[id(row)] = shared
        return row
    def settle(self, row, **updates):
        self.inner.settle(row, **updates)
        shared = self.rows.get(id(row))
        if shared is not None: self.combined.settle(shared, **updates)


def execute():
    plan = validate()
    if os.environ.get("MIRAGE_NETWORK_ENABLED") != "1":
        raise PermissionError("MIRAGE_NETWORK_ENABLED=1 is required")
    quota = json.loads((OUT / "quota_snapshot.private.json").read_text())
    endpoints = json.loads((OUT / "endpoint_snapshot.private.json").read_text())
    prior = json.loads((OUT / "carried_forward_attempts.private.json").read_text())
    exposure = sum(float(x.get("actual_cost_usd", x.get("reserved_usd", 0)) or 0) for x in prior)
    required = min(SPEND_CAP - exposure, COMBINED_CAP - gate.CombinedBudget().exposure())
    c.check_quota(quota, "OpenRouter", required)
    checked = datetime.fromisoformat(endpoints["checked_at"].replace("Z", "+00:00"))
    if not 0 <= (datetime.now(timezone.utc) - checked).total_seconds() <= 300:
        raise PermissionError("Exact-model endpoint metadata expired")
    live = OUT / "live"
    live.mkdir(exist_ok=False)
    save(live / "network_preflight.private.json", c.network_preflight("openrouter.ai"))
    transport = c.live_transport()
    ledger = live / "attempts.private.json"
    save(ledger, prior)
    budget = Budget(ledger)
    endpoint_data = endpoints["data"]
    runner, source, compiled = route.compile_route_episode(endpoint_data)
    save(live / "episode_runner.generated.private.json", {
        "source": source, "sha256": hashlib.sha256(source.encode()).hexdigest(),
        "selected_provider_tags": sorted({x["provider_tag"] for x in compiled})})
    results = []
    for run0 in plan["runs"]:
        run = copy.deepcopy(run0)
        run["input_price_usd_per_million"] = route.PROVIDER_PRICE_CAP["prompt"]
        run["output_price_usd_per_million"] = route.PROVIDER_PRICE_CAP["completion"]
        run["selected_candidates"] = plan["endpoint_candidates"]
        original = episode_runner.run_episode
        episode_runner.run_episode = runner
        try:
            row = fin_runner.run_episode_fin(run, live / "agent_runs", transport, budget)
        finally:
            episode_runner.run_episode = original
        results.append(row)
        save(live / "results.private.json", results)
        if row.get("environment_valid") is not True or row.get("status") in {
            "transport_error", "provider_rate_limit", "provider_error", "unknown_usage",
            "admission_cap", "usage_above_reservation", "completion_limit",
            "retry_after_outside_bound", "provider_refusal",
        }:
            save(live / "stop.private.json", {"run_id": run["run_id"], "status": row.get("status"), "no_replay": True})
            break
    return results


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--prepare", action="store_true")
    ap.add_argument("--execute", action="store_true")
    args = ap.parse_args()
    if args.prepare:
        from experiments.mirage_fin_comparison_v3.qwen_route_retry_v1 import live_openrouter_snapshot
        q, e = live_openrouter_snapshot()
        prepare(q, e)
        print(json.dumps(validate(), indent=2))
    elif args.execute:
        print(json.dumps(execute(), indent=2))
    else:
        print(json.dumps(validate(), indent=2))
