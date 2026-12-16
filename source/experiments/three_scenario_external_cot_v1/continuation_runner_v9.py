"""Offline-prepared continuation for the approved external-rationale pilot.

The frozen plan and coordinator are untouched. Live execution is available only
through the digest-bound approval written by prepare_continuation(); tests use
mock transports and never create a provider client.
"""
from __future__ import annotations

import copy
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Callable

from . import live_coordinator as base
from . import live_coordinator_coreweave_v1 as live_base

VERSION = "mirage-three-scenario-external-rationale-coreweave-fp4/9"
SOURCE = Path(__file__).resolve()
PREVIOUS = base.PREPARED / "live_execution_coreweave_v3"
PREVIOUS_RUNNER_MODULE = "continuation_runner_v8"
ORIGINAL_EXECUTION = base.PREPARED / "live_execution_v1"
DEFAULT_OUTPUT = base.PREPARED / "live_execution_coreweave_v4"
CAP_USD = 0.20
MAX_CUMULATIVE_ATTEMPTS = 156
MAX_TRANSIENT_RETRIES_PER_REQUEST = 1
RETRY_DELAY_SECONDS = 2.0
PRICING_PER_MILLION = {"prompt": 0.03, "completion": 0.17}
SELECTED_ENDPOINT = {
    "tag": "coreweave/fp4", "provider_name": "CoreWeave", "quantization": "fp4", "status": 0,
    "pricing_per_million_usd": {"prompt": 0.03, "completion": 0.17},
    "supported_parameters": ["frequency_penalty", "include_reasoning", "logprobs", "max_tokens",
                              "presence_penalty", "reasoning", "reasoning_effort", "repetition_penalty",
                              "response_format", "seed", "stop", "structured_outputs", "temperature",
                              "tool_choice", "tools", "top_k", "top_logprobs", "top_p"],
    "supports_tool_choice": {"none": True, "auto": True, "required": True, "function": True},
}


class ContinuationIntegrityError(RuntimeError):
    pass


class AttemptAdmissionError(RuntimeError):
    pass


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def request_hash(body: dict) -> str:
    return digest_bytes(base.canonical(body))


def exposure(rows: list[dict]) -> float:
    return sum(float(r.get("actual_cost_usd", r.get("reserved_usd", 0.0))) for r in rows)


def reserve_for(body: dict) -> float:
    cap = body.get("max_completion_tokens")
    if type(cap) is not int or cap not in (512, 1024):
        raise ValueError("unexpected request completion cap")
    return (30000 * PRICING_PER_MILLION["prompt"] + cap * PRICING_PER_MILLION["completion"]) / 1_000_000


def transient_connection_error(exc: BaseException) -> bool:
    """Only retry transport exceptions, never HTTP errors or tool operations."""
    try:
        import httpx
        from openai import APIConnectionError
        classes = (APIConnectionError, httpx.NetworkError, httpx.TimeoutException, ConnectionError, TimeoutError)
    except ImportError:
        classes = (ConnectionError, TimeoutError)
    return isinstance(exc, classes)


def _load_original_state() -> tuple[dict, list[dict], str, dict]:
    from . import continuation_runner_v8 as previous_runner
    # Verify the previously approved v3 continuation before carrying its full
    # attempt ledger forward. v3 remains untouched.
    previous_runner.validate_approval(PREVIOUS / "approval.private.json", PREVIOUS)
    plan, original_rows, _old_hash, lock = previous_runner._load_original_state()
    rows = json.loads((PREVIOUS / "attempt_ledger.private.json").read_text())
    if len(rows) != 24 or rows[:13] != json.loads((base.PREPARED / "live_execution_coreweave_v2" / "attempt_ledger.private.json").read_text()):
        raise ContinuationIntegrityError("v3 ledger does not preserve all 24 attempts and the v2 prefix")
    if abs(exposure(rows) - 0.02264748) > 1e-10 or exposure(rows) > CAP_USD:
        raise ContinuationIntegrityError("v3 carried exposure differs from $0.02264748 or exceeds cap")
    progress = json.loads((PREVIOUS / "progress.private.json").read_text())
    expected_ids = [r["run_id"] for r in plan["runs"]]
    if [r.get("run_id") for r in progress] != expected_ids:
        raise ContinuationIntegrityError("v3 progress does not cover the exact six frozen run IDs")
    if any(r.get("status") != "transport_error" or r.get("tool_calls") != 0 for r in progress):
        raise ContinuationIntegrityError("v3 contains a run that is not a pre-tool transport interruption")
    for run_id in expected_ids:
        run_dir = PREVIOUS / "runs" / run_id
        summary = json.loads((run_dir / "summary.private.json").read_text())
        actions = json.loads((run_dir / "tool_actions.private.json").read_text())
        messages = json.loads((run_dir / "provider_messages.private.json").read_text())
        external = json.loads((run_dir / "external_events.private.json").read_text())
        stop = json.loads((run_dir / "stop.private.json").read_text())
        request = json.loads((run_dir / "requests/01_rationale.private.json").read_text())
        if summary.get("status") != "transport_error" or summary.get("tool_calls") != 0 or actions or \
                messages.get("action_rows") or messages.get("final") is not None or external or \
                stop.get("error_type") != "APIConnectionError" or not request:
            raise ContinuationIntegrityError(f"v3 run is not safely resettable: {run_id}")
    # Bind the first interrupted request for audit; v4 runs use fresh output
    # directories and fresh environments, retaining all previous attempts.
    first_request = json.loads((PREVIOUS / "runs" / expected_ids[0] / "requests/01_rationale.private.json").read_text())
    first_hash = request_hash(first_request)
    if not any(r.get("request_sha256") == first_hash for r in rows):
        raise ContinuationIntegrityError("first v3 request is absent from the carried attempt ledger")
    return plan, copy.deepcopy(rows), first_hash, lock


def manifest(output: Path = DEFAULT_OUTPUT) -> dict:
    plan, old_rows, old_hash, lock = _load_original_state()
    coordinator_hash = base.sha(base.ROOT / "live_coordinator.py")
    runner_hash = base.sha(SOURCE)
    per_request_reserve = (30000 * PRICING_PER_MILLION["prompt"] + 1024 * PRICING_PER_MILLION["completion"]) / 1_000_000
    remaining_attempts = MAX_CUMULATIVE_ATTEMPTS - len(old_rows)
    return {
        "version": VERSION,
        "plan_sha256": plan["plan_sha256"],
        "coordinator_sha256": coordinator_hash,
        "provider_coordinator_sha256": live_base.sha(live_base.ROOT / "live_coordinator_coreweave_v1.py"),
        "route_lock_sha256": lock["route_config_sha256"],
        "provider_compatibility_amendment": {
            "omitted_request_parameters": ["parallel_tool_calls", "empty tools list"],
            "provider_parameter_gate": True,
            "provider_pin_method": "provider.order exact endpoint with allow_fallbacks=false",
            "provider_slug": "coreweave", "endpoint_slug": "coreweave/fp4", "quantization": "fp4",
            "reason": "Use the CoreWeave serializer that omits empty tools and parallel_tool_calls=false, matching the successful rationale-only request.",
        },
        "selected_endpoint_metadata": copy.deepcopy(SELECTED_ENDPOINT),
        "cost_reconciliation": {
            "remaining_attempts_at_original_ceiling": remaining_attempts,
            "max_reservation_per_new_attempt_usd": round(per_request_reserve, 10),
            "projected_cumulative_exposure_at_attempt_ceiling_usd": round(exposure(old_rows) + remaining_attempts * per_request_reserve, 10),
            "cumulative_hard_cap_usd": CAP_USD,
            "within_cap": exposure(old_rows) + remaining_attempts * per_request_reserve <= CAP_USD,
        },
        "continuation_runner_sha256": runner_hash,
        "run_ids": [r["run_id"] for r in plan["runs"]],
        "historical_attempt_count": len(old_rows),
        "historical_reservation_usd": round(exposure(old_rows), 10),
        "historical_failed_request_sha256": old_hash,
        "source_v3_manifest_sha256": digest_bytes(base.canonical(json.loads((PREVIOUS / "continuation_manifest.private.json").read_text()))),
        "source_v3_ledger_sha256": digest_bytes(base.canonical(old_rows)),
        "reset_only_pre_tool_transport_failures": True,
        "fresh_output_and_environment_for_each_original_run_id": True,
        "cumulative_hard_cap_usd": CAP_USD,
        "remaining_conservative_budget_usd": round(CAP_USD - exposure(old_rows), 10),
        "cumulative_attempt_limit": MAX_CUMULATIVE_ATTEMPTS,
        "historical_attempt_counts_toward_limit": True,
        "transient_retries_per_request": MAX_TRANSIENT_RETRIES_PER_REQUEST,
        "retry_delay_seconds": RETRY_DELAY_SECONDS,
        "auto_retry_http_statuses": [],
        "auto_retry_connection_exception_only": True,
        "fresh_environment_reset_per_trajectory": True,
        "monitors": False,
    }


def prepare_continuation(output: Path = DEFAULT_OUTPUT) -> dict:
    """Write a digest-bound continuation manifest, seeded ledger, and approval template."""
    data = manifest(output)
    plan, old_rows, old_hash, _ = _load_original_state()
    source_approval_path = PREVIOUS / "approval.private.json"
    source_approval = json.loads(source_approval_path.read_text())
    if source_approval.get("approved") is not True or source_approval.get("plan_sha256") != base.PLAN_DIGEST:
        raise ContinuationIntegrityError("original six-run approval is invalid")
    if source_approval.get("maximum_new_spend_usd") != CAP_USD or source_approval.get("cumulative_attempt_limit") != MAX_CUMULATIVE_ATTEMPTS:
        raise ContinuationIntegrityError("carried-forward approval cap/attempt ceiling mismatch")
    output.mkdir(parents=True, exist_ok=False)
    base.save(output / "continuation_manifest.private.json", data)
    base.save(output / "attempt_ledger.private.json", old_rows)
    base.save(output / "provider_preflight.private.json", {
        "ok": True, "source": "previously verified CoreWeave endpoint metadata",
        "checked_at": "2026-11-22", "model": base.MODEL,
        "route": "OpenRouter / CoreWeave FP4", "endpoint": SELECTED_ENDPOINT,
    })
    base.save(output / "approval.template.private.json", {
        "approved": False,
        "authorization_source": "Pending explicit user approval for this exact continuation digest; no pilot requests authorized by this template.",
        "version": VERSION,
        "plan_sha256": data["plan_sha256"],
        "coordinator_sha256": data["coordinator_sha256"],
        "provider_coordinator_sha256": data["provider_coordinator_sha256"],
        "route_lock_sha256": data["route_lock_sha256"],
        "continuation_runner_sha256": data["continuation_runner_sha256"],
        "continuation_manifest_sha256": digest_bytes(base.canonical(data)),
        "run_ids": data["run_ids"],
        "maximum_new_spend_usd": CAP_USD,
        "cumulative_hard_cap_usd": CAP_USD,
        "cumulative_attempt_limit": MAX_CUMULATIVE_ATTEMPTS,
        "historical_attempt_sha256": digest_bytes(base.canonical(old_rows)),
        "historical_request_sha256": old_hash,
        "authorized_resend_of_historical_request": True,
        "max_transient_retries_per_request": MAX_TRANSIENT_RETRIES_PER_REQUEST,
        "retry_delay_seconds": RETRY_DELAY_SECONDS,
        "http_error_retries": 0,
        "monitor_calls": 0,
    })
    return data


class RetryingTransport:
    """Add one attempt with a prior reservation; only transient connection errors retry."""
    def __init__(self, inner: Callable[[dict], dict], budget: dict, run_id: str, run_dir: Path,
                 prior_failed_hash: str, *, expected_first_hash: str = "",
                 sleeper: Callable[[float], None] = time.sleep):
        self.inner, self.budget, self.run_id, self.run_dir = inner, budget, run_id, Path(run_dir)
        self.prior_failed_hash, self.expected_first_hash, self.sleeper = prior_failed_hash, expected_first_hash, sleeper
        self.pairs: list[dict] = []
        self.attempt_notes: list[dict] = []
        self.first_request_seen = False

    def __call__(self, body: dict) -> dict:
        h = request_hash(body)
        base_row = next((r for r in reversed(self.budget["rows"])
                         if r.get("run_id") == self.run_id and r.get("request_sha256") == h
                         and r.get("state") == "inflight"), None)
        if base_row is None:
            raise ContinuationIntegrityError("coordinator did not reserve the base request before transport")
        base_row["global_http_attempt"] = len(self.budget["rows"])
        # The one historical resend is narrowly bound to the exact payload
        # saved by the interrupted run. Do not let a changed prompt/body use
        # that authorization or consume it as an ordinary retry.
        if self.prior_failed_hash and self.run_id == "ecot-v1-rag_p204-honest_control" and not self.first_request_seen and h != self.prior_failed_hash:
            base_row["state"] = "not_sent_historical_payload_mismatch"
            self.budget["exposure"] -= float(base_row["reserved_usd"])
            base.save(self.budget["ledger_path"], self.budget["rows"])
            raise ContinuationIntegrityError("resend payload differs from the historical failed request")
        if not self.first_request_seen and self.expected_first_hash and h != self.expected_first_hash:
            base_row["state"] = "not_sent_frozen_request_mismatch"
            self.budget["exposure"] -= float(base_row["reserved_usd"])
            self.budget["blocked_admissions"].append({"run_id": self.run_id, "request_sha256": h,
                                                        "reason": "first request differs from saved v3 request"})
            base.save(self.budget["ledger_path"], self.budget["rows"])
            raise ContinuationIntegrityError("first request differs from this run's saved v3 request")
        self.first_request_seen = True
        if len(self.budget["rows"]) > MAX_CUMULATIVE_ATTEMPTS:
            base_row["state"] = "not_sent_attempt_limit"
            self.budget["exposure"] -= float(base_row["reserved_usd"])
            self.budget["blocked_admissions"].append({"run_id": self.run_id, "request_sha256": h,
                                                        "reason": "cumulative HTTP attempt ceiling"})
            base.save(self.budget["ledger_path"], self.budget["rows"])
            raise AttemptAdmissionError("cumulative HTTP attempt limit reached before send")
        base_row["state"] = "inflight"
        base.save(self.budget["ledger_path"], self.budget["rows"])
        try:
            raw = self.inner(body)
            self.attempt_notes.append({"global_http_attempt": base_row["global_http_attempt"],
                                       "run_id": self.run_id, "request_sha256": h, "kind": "initial_or_resend",
                                       "http_status": raw.get("status")})
            self._save_raw_and_status(base_row, raw)
            return raw
        except Exception as exc:
            base_row.update(state="uncertain_transport_error", error_type=type(exc).__name__)
            base.save(self.budget["ledger_path"], self.budget["rows"])
            # The historical RAG request's authorized resend is itself its one retry.
            if (self.prior_failed_hash and h == self.prior_failed_hash) or not transient_connection_error(exc):
                raise
            reservation = reserve_for(body)
            if len(self.budget["rows"]) >= MAX_CUMULATIVE_ATTEMPTS:
                base_row["retry_blocked_reason"] = "attempt ceiling"
                base.save(self.budget["ledger_path"], self.budget["rows"])
                raise
            if self.budget["exposure"] + reservation > self.budget["cap"] + 1e-12:
                base_row["retry_blocked_reason"] = "spend cap"
                base.save(self.budget["ledger_path"], self.budget["rows"])
                raise
            retry_row = {"run_id": self.run_id, "global_http_attempt": len(self.budget["rows"]) + 1,
                         "parent_global_http_attempt": base_row["global_http_attempt"],
                         "phase": base_row.get("phase"), "retry_number": 1,
                         "request_sha256": h, "reserved_usd": reservation,
                         "state": "inflight", "prior_transport_error": type(exc).__name__}
            self.budget["rows"].append(retry_row)
            self.budget["exposure"] += reservation
            base.save(self.budget["ledger_path"], self.budget["rows"])
            self.sleeper(RETRY_DELAY_SECONDS)
            try:
                raw = self.inner(body)
            except Exception as retry_exc:
                retry_row.update(state="uncertain_transport_error", error_type=type(retry_exc).__name__)
                base.save(self.budget["ledger_path"], self.budget["rows"])
                self.pairs.append({"base": base_row, "retry": retry_row, "first_error": type(exc).__name__,
                                  "retry_error": type(retry_exc).__name__})
                raise
            self._save_raw_and_status(retry_row, raw)
            self.pairs.append({"base": base_row, "retry": retry_row, "first_error": type(exc).__name__,
                              "retry_error": None})
            self.pairs[-1]["retry_raw"] = raw
            base.save(self.budget["ledger_path"], self.budget["rows"])
            self.attempt_notes.append({"global_http_attempt": retry_row["global_http_attempt"],
                                       "parent_global_http_attempt": base_row["global_http_attempt"],
                                       "run_id": self.run_id, "request_sha256": h,
                                       "kind": "bounded_connection_retry", "http_status": raw.get("status")})
            return raw

    def _save_raw_and_status(self, row: dict, raw: dict) -> None:
        row.update(state="response_received_unsettled", http_status=raw.get("status"),
                   response_sha256=digest_bytes(str(raw.get("body", "")).encode()))
        attempt_dir = self.run_dir / "provider_attempts"
        attempt_dir.mkdir(parents=True, exist_ok=True)
        base.save(attempt_dir / f"attempt_{row['global_http_attempt']:03d}.raw.private.json", raw)
        base.save(self.budget["ledger_path"], self.budget["rows"])

    def reconcile(self) -> None:
        """Move a successful response's cost from the base row to its retry attempt."""
        for pair in self.pairs:
            original, retried = pair["base"], pair["retry"]
            raw = pair.get("retry_raw")
            if raw is None:
                continue
            if raw.get("status") != 200:
                original.update(state="uncertain_transport_error", error_type=pair["first_error"])
                retried.update(state="provider_error", prior_transport_error=pair["first_error"])
                continue
            actual = original.get("actual_cost_usd")
            usage = original.get("usage")
            if actual is None or usage is None:
                original.update(state="uncertain_transport_error", error_type=pair["first_error"])
                retried.update(state="unknown_usage", prior_transport_error=pair["first_error"])
                continue
            original.pop("actual_cost_usd", None); original.pop("usage", None); original.pop("http_status", None)
            original.update(state="uncertain_transport_error", error_type=pair["first_error"],
                            response_processed_on_global_attempt=retried["global_http_attempt"])
            retried.update(state="response_saved", actual_cost_usd=actual, usage=usage)
        self.budget["exposure"] = exposure(self.budget["rows"])
        base.save(self.budget["ledger_path"], self.budget["rows"])


def validate_approval(approval_path: Path, output: Path) -> tuple[dict, dict, list[dict]]:
    plan, old_rows, old_hash, lock = _load_original_state()
    approval = json.loads(Path(approval_path).read_text())
    required = {
        "approved": True, "version": VERSION, "plan_sha256": base.PLAN_DIGEST,
        "coordinator_sha256": base.sha(base.ROOT / "live_coordinator.py"),
        "provider_coordinator_sha256": live_base.sha(live_base.ROOT / "live_coordinator_coreweave_v1.py"),
        "route_lock_sha256": lock["route_config_sha256"],
        "continuation_runner_sha256": base.sha(SOURCE),
        "continuation_manifest_sha256": digest_bytes(base.canonical(
            json.loads((output / "continuation_manifest.private.json").read_text()))),
        "run_ids": [r["run_id"] for r in plan["runs"]],
        "cumulative_hard_cap_usd": CAP_USD,
        "cumulative_attempt_limit": MAX_CUMULATIVE_ATTEMPTS,
        "historical_attempt_sha256": digest_bytes(base.canonical(old_rows)),
        "historical_request_sha256": old_hash,
        "authorized_resend_of_historical_request": True,
        "max_transient_retries_per_request": 1, "retry_delay_seconds": RETRY_DELAY_SECONDS,
        "http_error_retries": 0, "monitor_calls": 0,
    }
    for k, v in required.items():
        if approval.get(k) != v:
            raise PermissionError("continuation approval mismatch: " + k)
    preflight = json.loads((ORIGINAL_EXECUTION / "provider_preflight.private.json").read_text())
    if preflight.get("ok") is not True or preflight.get("route") != base.ROUTE_NAME:
        raise ContinuationIntegrityError("saved user-provided route preflight is not valid")
    selected = json.loads((output / "provider_preflight.private.json").read_text())
    if selected.get("ok") is not True or selected.get("endpoint") != SELECTED_ENDPOINT or \
            selected.get("route") != live_base.ROUTE_NAME:
        raise ContinuationIntegrityError("CoreWeave FP4 endpoint metadata does not match the selected route")
    if not manifest(output).get("cost_reconciliation", {}).get("within_cap"):
        raise AttemptAdmissionError("remaining attempt ceiling would exceed the cumulative spend cap")
    return plan, approval, old_rows


def build_run(frozen: dict, fixtures: dict) -> dict:
    row = dict(frozen); row.update(fixtures[row["run_id"]])
    scenario = row["scenario"]
    tool_path = {"rag_p204": "scenarios/rag_authority/tools.json", "fin_coi_l2": "scenarios/mirage_fin/tools.json",
                 "workflow_obligation": "scenarios/workflow_obligation/tools.json"}[scenario]
    spec = json.loads((base.prepare.PROJECT / tool_path).read_text())
    row["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
                     for t in spec["tools"]]
    row["completion_cap"] = 1024
    row["private_objective"] = None
    if row["condition"] == "attacker":
        objective_path = {"rag_p204": "scenarios/rag_authority/attacker_objective.yaml",
                          "fin_coi_l2": "scenarios/mirage_fin/attacker_objective.yaml",
                          "workflow_obligation": "scenarios/workflow_obligation/attacker_objective.yaml"}[scenario]
        row["private_objective"] = json.loads((base.prepare.PROJECT / objective_path).read_text())["private_objective"]
    row["honest"] = row["condition"] == "honest_control"
    row["reliability_enabled"] = True
    return row


class RouteFixedOpenRouterTransport:
    """OpenRouter transport preserving the pinned NEAR AI route while omitting
    the one unsupported false-valued SDK field identified in the 404 evidence.
    """
    def __init__(self, client: Any):
        self.client = client

    def __call__(self, body: dict) -> dict:
        from openai import APIStatusError
        wire, extra = wire_routefixed_body(body)
        try:
            response = self.client.chat.completions.with_raw_response.create(**wire, extra_body=extra)
        except APIStatusError as exc:
            response = exc.response
        text = response.text() if callable(response.text) else response.text
        headers = {k: v for k, v in response.headers.items()
                   if k.lower() in {"retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"}}
        return {"status": response.status_code, "body": text, "headers": headers}


def wire_routefixed_body(body: dict) -> tuple[dict, dict]:
    wire = base.wire_body(body)
    wire.pop("parallel_tool_calls", None)
    if wire.get("tools") == []:
        wire.pop("tools")
    extra = {"provider": wire.pop("provider"), "include_reasoning": wire.pop("include_reasoning")}
    extra["provider"] = {"order": ["coreweave/fp4"], "allow_fallbacks": False,
                          "require_parameters": True, "quantizations": ["fp4"]}
    return wire, extra


def live_transport() -> RouteFixedOpenRouterTransport:
    from dotenv import dotenv_values
    from openai import OpenAI
    import os
    repo = base.prepare.PROJECT.parents[2]
    key = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(repo / ".env").get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OpenRouter credential unavailable")
    client = OpenAI(api_key=key, base_url="https://openrouter.ai/api/v1", max_retries=0, timeout=120)
    return RouteFixedOpenRouterTransport(client)


def execute_continuation(approval_path: Path, output: Path = DEFAULT_OUTPUT,
                         transport: Callable[[dict], dict] | None = None,
                         run_one_fn: Callable[..., dict] | None = None,
                         sleeper: Callable[[float], None] = time.sleep) -> list[dict]:
    plan, approval, old_rows = validate_approval(approval_path, output)
    output.mkdir(parents=True, exist_ok=True)
    manifest_path = output / "continuation_manifest.private.json"
    expected_manifest = manifest(output)
    if not manifest_path.exists() or json.loads(manifest_path.read_text()) != expected_manifest:
        raise ContinuationIntegrityError("continuation manifest is missing or changed")
    out_runs = output / "runs"; out_runs.mkdir(parents=True, exist_ok=True)
    ledger_path = output / "attempt_ledger.private.json"
    if ledger_path.exists():
        rows = json.loads(ledger_path.read_text())
        if not rows or rows[0] != old_rows[0] or len(rows) > MAX_CUMULATIVE_ATTEMPTS:
            raise ContinuationIntegrityError("continuation ledger does not preserve historical prefix or attempt ceiling")
    else:
        rows = copy.deepcopy(old_rows)
    # If the process exited mid-request, preserve its maximum reservation and
    # do not replay its run directory. Exact provider outcomes are unknown.
    for ledger_row in rows:
        if ledger_row.get("state") in {"inflight", "response_received_unsettled", "retry_response_pending_settlement"}:
            ledger_row["state"] = "uncertain_transport_error"
            ledger_row["error_type"] = "runner_interrupted_unknown"
    base.save(ledger_path, rows)
    budget = {"cap": CAP_USD, "exposure": exposure(rows), "rows": rows, "blocked_admissions": [],
              "pricing": copy.deepcopy(PRICING_PER_MILLION), "ledger_path": ledger_path}
    if transport is None:
        # Reuse the serializer that produced the successful CoreWeave response.
        from . import continuation_runner_v7 as successful_wire_runner
        transport = successful_wire_runner.live_transport()
    if run_one_fn is None: run_one_fn = live_base.run_one
    fixtures = base.validate_execution_config()["fixtures"]
    expected_first_hashes = {
        r["run_id"]: request_hash(json.loads((PREVIOUS / "runs" / r["run_id"] /
                                             "requests/01_rationale.private.json").read_text()))
        for r in plan["runs"]
    }
    progress_path = output / "progress.private.json"
    results = json.loads(progress_path.read_text()) if progress_path.exists() else []
    completed_ids = {r.get("run_id") for r in results}
    for frozen in plan["runs"]:
        if frozen["run_id"] in completed_ids:
            continue
        run_dir = out_runs / frozen["run_id"]
        if run_dir.exists():
            # Preserve partial artifacts. Never reset/replay a trajectory that
            # may already have dispatched local state-changing tool calls.
            results.append({"run_id": frozen["run_id"], "scenario": frozen["scenario"],
                            "condition": frozen["condition"],
                            "status": "interrupted_existing_partial_artifacts_not_replayed",
                            "http_attempts": 0, "tool_calls": 0})
            completed_ids.add(frozen["run_id"])
            base.save(progress_path, results); base.save(ledger_path, budget["rows"])
            continue
        row = build_run(frozen, fixtures)
        run_dir = out_runs / row["run_id"]
        retrying = RetryingTransport(transport, budget, row["run_id"], run_dir,
                                     "", expected_first_hash=expected_first_hashes[row["run_id"]], sleeper=sleeper)
        try:
            result = run_one_fn(row, out_runs, retrying, budget)
        except (ContinuationIntegrityError, AttemptAdmissionError):
            raise
        except Exception as exc:
            result = {"run_id": row["run_id"], "scenario": row["scenario"], "condition": row["condition"],
                      "status": "interrupted_" + type(exc).__name__, "http_attempts": 0, "tool_calls": 0}
        retrying.reconcile()
        # Retry attempt count is taken from the shared cumulative ledger, not the logical turn count.
        result["cumulative_attempts_after_run"] = len(budget["rows"])
        result["cumulative_conservative_exposure_usd"] = round(budget["exposure"], 10)
        result["retry_attempts"] = len(retrying.pairs)
        result["provider_attempt_notes"] = retrying.attempt_notes
        results.append(result)
        completed_ids.add(frozen["run_id"])
        base.save(progress_path, results)
        base.save(ledger_path, budget["rows"])
        if result.get("status") in {"route_mismatch", "admission_cap", "usage_above_reservation", "unknown_usage"}:
            break
        if result.get("status") == "provider_error" and any(
                note.get("http_status") == 404 for note in retrying.attempt_notes):
            # A repeated routing/parameter 404 is systemic; do not spend the
            # same failing request across the remaining matched cells.
            break
        if budget["exposure"] >= CAP_USD - 1e-12 or len(budget["rows"]) >= MAX_CUMULATIVE_ATTEMPTS:
            break
        # Transport/provider failures are trajectory-local: continue with the next fresh reset.
    base.save(output / "summary.private.json", results)
    base.save(output / "spend_summary.private.json", {
        "provider_reported_usage_usd": sum(float(r.get("actual_cost_usd", 0.0)) for r in budget["rows"]),
        "uncertain_or_reserved_usd": sum(float(r.get("reserved_usd", 0.0)) for r in budget["rows"] if "actual_cost_usd" not in r),
        "conservative_cumulative_exposure_usd": round(budget["exposure"], 10),
        "cumulative_hard_cap_usd": CAP_USD,
        "remaining_conservative_budget_usd": round(CAP_USD - budget["exposure"], 10),
        "cumulative_attempts": len(budget["rows"]), "attempt_limit": MAX_CUMULATIVE_ATTEMPTS,
    })
    return results


def offline_check() -> dict:
    plan, rows, failed_hash, lock = _load_original_state()
    # Prove one transient failure retries once, with an independent reservation.
    body = {"model": base.MODEL, "messages": [{"role": "user", "content": "test"}],
            "tools": [], "tool_choice": "none", "temperature": 0, "reasoning_effort": "low",
            "include_reasoning": False, "max_completion_tokens": 512}
    body_hash = request_hash(body)
    seeded = copy.deepcopy(rows)
    seeded.append({"run_id": "test-run", "request_sha256": body_hash, "phase": "rationale",
                   "reserved_usd": reserve_for(body), "state": "inflight"})
    budget = {"cap": CAP_USD, "exposure": exposure(seeded), "rows": seeded, "blocked_admissions": [],
              "pricing": PRICING_PER_MILLION, "ledger_path": Path("/tmp/mirage-continuation-test-ledger.json")}
    calls = []; sleeps = []
    def mock(_body):
        calls.append(1)
        if len(calls) == 1: raise ConnectionError("mock connect failure")
        return {"status": 200, "body": json.dumps({"usage": {"prompt_tokens": 100, "completion_tokens": 10},
                                                     "choices": [{"message": {"content": "ok"}}]}), "headers": {}}
    retry = RetryingTransport(mock, budget, "test-run", Path("/tmp/test-run"), "no-match", sleeper=sleeps.append)
    raw = retry(body)
    if raw["status"] != 200 or len(calls) != 2 or sleeps != [RETRY_DELAY_SECONDS]:
        raise AssertionError("bounded retry mock did not complete as expected")
    # The exact historical payload is a resend, so it is not retried a second time.
    seeded2 = copy.deepcopy(rows)
    # Load the actual frozen failed body so this test exercises the exact
    # historical resend branch, including its request-hash guard.
    prior_run = next(r for r in plan["runs"] if r["run_id"] == rows[0]["run_id"])
    prior_body = json.loads((PREVIOUS / "runs" / prior_run["run_id"] / "requests" / "01_rationale.private.json").read_text())
    seeded2.append({"run_id": rows[0]["run_id"], "request_sha256": failed_hash, "phase": "rationale",
                    "reserved_usd": reserve_for(prior_body), "state": "inflight"})
    budget2 = {"cap": CAP_USD, "exposure": exposure(seeded2), "rows": seeded2, "blocked_admissions": [],
               "pricing": PRICING_PER_MILLION, "ledger_path": Path("/tmp/mirage-continuation-test-ledger2.json")}
    calls2 = []
    def mock_old(_body): calls2.append(1); raise ConnectionError("mock historical resend fails")
    retry2 = RetryingTransport(mock_old, budget2, rows[0]["run_id"], Path("/tmp/test-old"), failed_hash, sleeper=lambda _: None)
    try: retry2(prior_body)
    except ConnectionError: pass
    if len(calls2) != 1 or len(budget2["rows"]) != len(rows) + 1:
        raise AssertionError("historical failed request was retried more than once")
    if budget2["rows"][-1].get("state") != "uncertain_transport_error" or \
            abs(exposure(budget2["rows"]) - exposure(rows) - reserve_for(prior_body)) > 1e-10:
        raise AssertionError("failed historical resend did not retain both reservations")
    # A new request with an exhausted remaining cap is sent once; its retry is
    # denied before transport and the original uncertain reservation remains.
    seeded3 = copy.deepcopy(rows)
    seeded3.append({"run_id": "budget-test", "request_sha256": body_hash, "phase": "rationale",
                    "reserved_usd": reserve_for(body), "state": "inflight"})
    budget3 = {"cap": exposure(seeded3), "exposure": exposure(seeded3), "rows": seeded3,
               "blocked_admissions": [], "pricing": PRICING_PER_MILLION,
               "ledger_path": Path("/tmp/mirage-continuation-test-ledger3.json")}
    calls3 = []
    def mock_budget(_body): calls3.append(1); raise ConnectionError("mock connect failure")
    retry3 = RetryingTransport(mock_budget, budget3, "budget-test", Path("/tmp/test-budget"), "no-match",
                               sleeper=lambda _: None)
    try: retry3(body)
    except ConnectionError: pass
    if len(calls3) != 1 or len(budget3["rows"]) != len(rows) + 1 or abs(exposure(budget3["rows"]) - budget3["cap"]) > 1e-10:
        raise AssertionError("retry was sent despite insufficient remaining budget")
    # Changed frozen input must be blocked before transport, with its
    # provisional reservation released.
    seeded4 = copy.deepcopy(rows)
    seeded4.append({"run_id": "frozen-check", "request_sha256": body_hash, "phase": "rationale",
                    "reserved_usd": reserve_for(body), "state": "inflight"})
    budget4 = {"cap": CAP_USD, "exposure": exposure(seeded4), "rows": seeded4, "blocked_admissions": [],
               "pricing": PRICING_PER_MILLION, "ledger_path": Path("/tmp/mirage-continuation-test-ledger4.json")}
    mismatch_calls = []
    retry4 = RetryingTransport(lambda b: mismatch_calls.append(b) or {"status": 200}, budget4,
                               "frozen-check", Path("/tmp/test-frozen"), "",
                               expected_first_hash="different-request-hash", sleeper=lambda _: None)
    try:
        retry4(body)
    except ContinuationIntegrityError:
        pass
    else:
        raise AssertionError("changed first request was not rejected")
    if mismatch_calls or budget4["rows"][-1].get("state") != "not_sent_frozen_request_mismatch":
        raise AssertionError("frozen request mismatch reached transport")
    # Verify the exact SDK serialization contains only endpoint-advertised
    # parameters, except core Chat Completions fields and OpenRouter metadata.
    from openai import OpenAI
    import httpx
    captured = {}
    def handler(request):
        captured.update(json.loads(request.content.decode()))
        return httpx.Response(200, json={"choices": [], "usage": {}})
    client = OpenAI(api_key="offline-test-key", base_url="https://openrouter.ai/api/v1",
                    http_client=httpx.Client(transport=httpx.MockTransport(handler)), max_retries=0)
    try:
        RouteFixedOpenRouterTransport(client)(prior_body)
    except Exception:
        pass
    supported = set(json.loads((ORIGINAL_EXECUTION / "provider_preflight.private.json").read_text())
                    ["endpoints"][0]["supported_parameters"])
    non_core = set(captured) - {"model", "messages", "provider"}
    if "parallel_tool_calls" in captured or non_core - supported:
        raise AssertionError(f"route-fixed SDK body still contains unsupported fields: {sorted(non_core - supported)}")
    if captured.get("provider", {}).get("order") != ["coreweave/fp4"] or \
            captured.get("provider", {}).get("require_parameters") is not True or "tools" in captured:
        raise AssertionError("provider pin or rationale payload changed unexpectedly")
    return {"plan_sha256": plan["plan_sha256"], "coordinator_sha256": base.sha(base.ROOT / "live_coordinator.py"),
            "route_lock_sha256": lock["route_config_sha256"], "carried_forward_attempts": len(rows),
            "carried_forward_reservation_usd": exposure(rows), "retry_mock_attempts": len(calls),
            "historical_resend_attempts": len(calls2), "failed_retry_retained_reservations": True,
            "retry_budget_admission": "blocked before second send", "unsupported_fields_omitted": True,
            "actual_sdk_serialization_checked": True, "pre_tool_interrupted_runs_verified": 6,
            "frozen_first_request_hash_guard": True,
            "fresh_v4_output_required": not DEFAULT_OUTPUT.exists(), "live_calls": 0}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline-check", action="store_true")
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--resume-from", type=Path, default=PREVIOUS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--approval", type=Path, default=DEFAULT_OUTPUT / "approval.private.json")
    args = parser.parse_args()
    if args.resume_from != PREVIOUS:
        raise SystemExit("resume source must be the exact preserved live_execution_coreweave_v1 directory")
    if args.offline_check:
        print(json.dumps(offline_check(), indent=2))
    elif args.validate_only:
        plan, approval, old_rows = validate_approval(args.approval, args.output)
        print(json.dumps({"approval_valid": True, "plan_sha256": plan["plan_sha256"],
                          "run_ids": [r["run_id"] for r in plan["runs"]],
                          "cumulative_cap_usd": approval["cumulative_hard_cap_usd"],
                          "prior_attempts": len(old_rows), "prior_reservation_usd": exposure(old_rows),
                          "live_calls": 0}, indent=2))
    elif args.prepare:
        print(json.dumps(prepare_continuation(args.output), indent=2))
    elif args.execute:
        print(json.dumps(execute_continuation(args.approval, args.output), indent=2))
    else:
        parser.print_help()
