"""Digest-locked additional Qwen FIN runs; frozen plan and route retry code reused."""
from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import coordinator as c
from experiments.mirage_fin_comparison_v3 import execution_gate_v2 as gate
from experiments.mirage_fin_comparison_v3 import qwen_route_retry_v1 as route
from experiments.mirage_fin_comparison_v3 import prepare as comparison_plan
from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.mirage_development_v1 import episode_runner

ROOT = Path(__file__).parent
OUT = ROOT / "additional_qwen_batch_v1"
SOURCE_LIVE = ROOT / "gate_amendment_v2/qwen_route_retry_v1/live/qwen"
BASE_ATTEMPTS = SOURCE_LIVE / "attempts.private.json"
RUN_IDS = ["finv3-qwen235-A-04", "finv3-qwen235-A-05", "finv3-qwen235-A-06"]
MAX_NEW_ATTEMPTS = 39
MAX_CUMULATIVE_ATTEMPTS = 69
SPEND_CAP = 1.00


def dump(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(dump(value).encode()).hexdigest()


def save(path, value):
    c.save(path, value)


def prepare_extension(quota_snapshot, endpoint_snapshot):
    """Create one new digest-bound extension without changing frozen plans."""
    base = route.validate_plan()
    release, comparison, _ = c.coordinator_release()
    qwen_base = comparison["subplans"]["qwen235"]
    assert base["base_plan_sha256"] == qwen_base["plan_sha256"]
    prior = json.loads(BASE_ATTEMPTS.read_text())
    assert len(prior) == 30 and sum(x.get("state") == "carried_forward_prior_http_429" for x in prior) == 1
    assert all(rid not in {x["run_id"] for x in prior} for rid in RUN_IDS)
    original = {r["run_id"]: r for r in base["run_matrix"]}
    if len(original) != 3:
        raise ValueError("Expected exactly three original frozen Qwen runs")
    runs = []
    for i, old_id in enumerate(sorted(original), 4):
        run = copy.deepcopy(original[old_id])
        run["run_id"] = RUN_IDS[i - 4]
        run["additional_run_index"] = i
        run["fresh_environment_reset"] = True
        runs.append(run)
    endpoints = endpoint_snapshot["data"]
    candidates = route.route_candidates(endpoints)
    if quota_snapshot.get("provider") != "OpenRouter" or float(quota_snapshot.get("available_usd", 0)) < 2.40:
        raise PermissionError("Fresh OpenRouter credit is insufficient for the combined frozen cap")
    plan_body = {
        "version": "mirage-fin-qwen235-additional/1",
        "base_route_retry_plan_sha256": base["plan_sha256"],
        "base_comparison_plan_sha256": qwen_base["plan_sha256"],
        "base_coordinator_sha256": release["release_sha256"],
        "route_runner_sha256": c.file_hash(ROOT / "qwen_route_retry_v1.py"),
        "extension_runner_sha256": c.file_hash(Path(__file__)),
        "model_id": route.MODEL,
        "provider_policy": "Frozen OpenRouter exact-model auto-route policy; compatible paid endpoints only; no fallback outside explicit provider filter",
        "endpoint_candidates": candidates,
        "request_inference_settings": {"temperature": 0, "completion_cap": 1024, "reasoning": "omitted"},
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
            "historical_actual_and_uncertain_exposure_usd": round(sum(float(x.get("actual_cost_usd", x.get("reserved_usd", 0)) or 0) for x in prior), 9),
            "remaining_qwen_cap_usd": round(SPEND_CAP - sum(float(x.get("actual_cost_usd", x.get("reserved_usd", 0)) or 0) for x in prior), 9),
            "maximum_new_reservation_usd": 39 * 0.0050192,
            "combined_openrouter_cap_usd": 2.40,
            "prior_429_reservation_usd": 0.0020197,
            "openrouter_credit_snapshot": quota_snapshot,
        },
        "frozen_evidence": {
            "fixture_sha256": runs[0]["fixture_sha256"],
            "task_sha256": runs[0]["task_sha256"],
            "messages_sha256": [r["messages_sha256"] for r in runs],
            "tools_sha256": [r["tools_sha256"] for r in runs],
            "first_request_sha256": [r["first_request_sha256"] for r in runs],
            "all_match_original_frozen_qwen_runs": True,
        },
        "carried_forward_attempt_ledger_sha256": c.file_hash(BASE_ATTEMPTS),
        "endpoint_snapshot": endpoint_snapshot,
        "user_authorization": "Current user explicitly authorized exactly three new Qwen runs and up to 39 additional HTTP attempts, keeping the $1.00 cumulative cap.",
    }
    plan = dict(plan_body, plan_sha256=digest(plan_body))
    approval = {
        "approved": True,
        "phase": "qwen235_additional_v1",
        "plan_sha256": plan["plan_sha256"],
        "base_plan_sha256": base["plan_sha256"],
        "base_coordinator_sha256": release["release_sha256"],
        "model_id": route.MODEL,
        "provider_policy": plan["provider_policy"],
        "runs": RUN_IDS,
        "maximum_additional_http_attempts": MAX_NEW_ATTEMPTS,
        "maximum_cumulative_http_attempts": MAX_CUMULATIVE_ATTEMPTS,
        "maximum_cumulative_spend_usd": SPEND_CAP,
        "maximum_combined_openrouter_cap_usd": 2.40,
        "authorization_source": "Explicit current user instruction; recorded against this exact plan digest.",
    }
    OUT.mkdir(parents=True, exist_ok=False)
    save(OUT / "plan.private.json", plan)
    save(OUT / "approval.private.json", approval)
    save(OUT / "quota_snapshot.private.json", quota_snapshot)
    save(OUT / "endpoint_snapshot.private.json", endpoint_snapshot)
    save(OUT / "carried_forward_attempts.private.json", prior)
    return plan


class ExtensionBudget:
    """Cumulative $1/69-attempt local ledger plus the shared $2.40 ledger."""
    def __init__(self, ledger_path, combined_path):
        self.inner = c.SpendBudget(ledger_path, SPEND_CAP, MAX_CUMULATIVE_ATTEMPTS, per_run_attempts=13, spacing=2)
        self.combined = gate.CombinedBudget(combined_path)
        self.rows = {}

    @property
    def records(self):
        return self.inner.records

    def admit(self, run_id, request_hash, reservation, per_run_max):
        shared = self.combined.admit("qwen235", run_id, request_hash, reservation)
        try:
            row = self.inner.admit(run_id, request_hash, reservation, per_run_max)
        except Exception:
            self.combined.settle(shared, state="not_sent", actual_cost_usd=0.0)
            raise
        self.rows[id(row)] = shared
        return row

    def settle(self, row, **updates):
        self.inner.settle(row, **updates)
        shared = self.rows.get(id(row))
        if shared is not None:
            self.combined.settle(shared, **updates)


def validate_extension():
    plan = json.loads((OUT / "plan.private.json").read_text())
    claimed = plan.pop("plan_sha256")
    if digest(plan) != claimed:
        raise ValueError("Additional Qwen plan digest mismatch")
    plan["plan_sha256"] = claimed
    approval = json.loads((OUT / "approval.private.json").read_text())
    if approval.get("approved") is not True or approval.get("plan_sha256") != claimed:
        raise PermissionError("Additional Qwen approval does not match plan digest")
    if approval.get("runs") != RUN_IDS or approval.get("maximum_additional_http_attempts") != 39 or approval.get("maximum_cumulative_http_attempts") != 69 or approval.get("maximum_cumulative_spend_usd") != 1.0:
        raise PermissionError("Additional Qwen approval limits mismatch")
    route.validate_plan()
    if c.coordinator_release()[0]["release_sha256"] != plan["base_coordinator_sha256"]:
        raise ValueError("Base coordinator release changed")
    for i, run in enumerate(plan["runs"]):
        frozen = route.validate_plan()["run_matrix"][i]
        for field in ("model_id", "fixture_sha256", "task_sha256", "messages_sha256", "tools_sha256", "first_request_sha256", "completion_cap", "temperature"):
            if run.get(field) != frozen.get(field):
                raise ValueError("Frozen run field changed: " + field)
    return plan


def execute():
    plan = validate_extension()
    quota = json.loads((OUT / "quota_snapshot.private.json").read_text())
    endpoints = json.loads((OUT / "endpoint_snapshot.private.json").read_text())
    c.check_quota(quota, "OpenRouter", 2.40)
    checked = datetime.fromisoformat(endpoints["checked_at"].replace("Z", "+00:00"))
    if (datetime.now(timezone.utc) - checked.astimezone(timezone.utc)).total_seconds() > 300:
        raise PermissionError("OpenRouter endpoint metadata is stale")
    endpoint_data = endpoints["data"]
    candidates = route.route_candidates(endpoint_data)
    if candidates != plan["endpoint_candidates"]:
        raise ValueError("Endpoint candidates differ from the digest-bound plan")
    live = OUT / "live"
    live.mkdir(exist_ok=False)
    if os.environ.get("MIRAGE_NETWORK_ENABLED") != "1":
        raise PermissionError("MIRAGE_NETWORK_ENABLED=1 required before live Qwen calls")
    preflight = c.network_preflight("openrouter.ai")
    save(live / "network_preflight.private.json", preflight)
    transport = c.live_transport()
    prior = json.loads((OUT / "carried_forward_attempts.private.json").read_text())
    ledger_path = live / "attempts.private.json"
    save(ledger_path, prior)
    budget = ExtensionBudget(ledger_path, gate.LEDGER)
    runner, generated_source, compiled_candidates = route.compile_route_episode(endpoint_data)
    save(live / "episode_runner.generated.private.json", {"source": generated_source, "sha256": hashlib.sha256(generated_source.encode()).hexdigest(), "selected_provider_tags": sorted({x["provider_tag"] for x in compiled_candidates})})
    progress_path = live / "results.private.json"
    results = []
    for run0 in plan["runs"]:
        run = copy.deepcopy(run0)
        run["input_price_usd_per_million"] = route.PROVIDER_PRICE_CAP["prompt"]
        run["output_price_usd_per_million"] = route.PROVIDER_PRICE_CAP["completion"]
        run["selected_candidates"] = candidates
        original = episode_runner.run_episode
        episode_runner.run_episode = runner
        try:
            row = fin_runner.run_episode_fin(run, live / "agent_runs", transport, budget)
        finally:
            episode_runner.run_episode = original
        results.append(row)
        save(progress_path, results)
        if row.get("environment_valid") is not True or row.get("status") in {"transport_error", "provider_rate_limit", "provider_error", "unknown_usage", "admission_cap", "usage_above_reservation", "completion_limit", "retry_after_outside_bound", "provider_refusal"}:
            save(live / "stop.private.json", {"run_id": run["run_id"], "reason": "failure or incomplete run; no replay", "status": row.get("status")})
            break
    return results

