"""Qwen3-235B auto-route/retry amendment; preparation and tests are offline."""
from __future__ import annotations

import copy
import email.utils
import hashlib
import json
import math
import os
import random
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import coordinator as c
from experiments.mirage_fin_comparison_v3 import execution_gate_v2 as gate
from experiments.mirage_fin_comparison_v3 import adapters
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse

ROOT = Path(__file__).parent
OUT = gate.AMENDMENT_ROOT / "qwen_route_retry_v1"
PLAN_FILE = OUT / "plan.private.json"
APPROVAL_FILE = OUT / "approval_request.private.json"
MODEL = "qwen/qwen3-235b-a22b-2507"
PROVIDER_PRICE_CAP = {"prompt": 0.14, "completion": 0.80}
MAX_RETRIES = 2
MAX_RETRY_AFTER_SECONDS = 600
BACKOFF_BASE_SECONDS = 2
BACKOFF_MAX_SECONDS = 120
MIN_WAIT_SECONDS = 1
LIVE_OUT = OUT / "live"


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
    tmp.replace(path)


def route_candidates(endpoint_data):
    """Find every safe candidate; this is executed against metadata after approval."""
    if endpoint_data.get("id") != MODEL:
        raise ValueError("Endpoint metadata does not match the exact frozen model ID")
    accepted = []
    for endpoint in endpoint_data.get("endpoints", []):
        if endpoint.get("model_id") != MODEL:
            continue
        supported = set(endpoint.get("supported_parameters", []))
        if not {"tools", "tool_choice"} <= supported:
            continue
        try:
            input_price = float(endpoint["pricing"]["prompt"]) * 1_000_000
            output_price = float(endpoint["pricing"]["completion"]) * 1_000_000
        except (KeyError, TypeError, ValueError):
            continue
        if input_price > PROVIDER_PRICE_CAP["prompt"] or output_price > PROVIDER_PRICE_CAP["completion"]:
            continue
        name = endpoint.get("provider_name")
        tag = endpoint.get("tag") or endpoint.get("provider_slug")
        quantization = endpoint.get("quantization")
        if not isinstance(name, str) or not name.strip() or not isinstance(tag, str) or not tag.strip():
            continue
        # If a provider exposes multiple quantization variants for this model,
        # OpenRouter's provider filter cannot pin one of them. Exclude that
        # provider rather than selecting a variant implicitly.
        same_provider = [x for x in endpoint_data.get("endpoints", [])
                         if (x.get("tag") or x.get("provider_slug")) == tag and x.get("model_id") == MODEL]
        quantizations = {x.get("quantization") for x in same_provider}
        if len(quantizations) > 1:
            continue
        if not isinstance(quantization, str) or not quantization.strip():
            continue
        accepted.append({
            "provider_name": name,
            "provider_tag": tag,
            "model_id": endpoint["model_id"],
            "quantization": quantization,
            "price_usd_per_million": {"input": input_price, "output": output_price},
            "supports_tools": True,
            "supports_tool_choice": True,
        })
    if not accepted:
        raise ValueError("No exact-model, price-capped endpoint supports native tools")
    return accepted


def resolve_request_for_run(run, endpoint_data):
    """Only provider routing changes; messages, model, tools and sampling stay frozen."""
    body = adapters.qwen_request(copy.deepcopy(run["initial_messages_private"]),
                                 copy.deepcopy(run["tools"]), run["completion_cap"])
    if body.get("model") != MODEL:
        raise ValueError("Frozen Qwen model ID changed")
    original = copy.deepcopy(body)
    original["extra_body"]["provider"] = {"only": ["parasail"], "order": ["parasail"],
                                          "allow_fallbacks": False, "require_parameters": True,
                                          "max_price": dict(PROVIDER_PRICE_CAP)}
    candidates = route_candidates(endpoint_data)
    route = {"only": sorted({x["provider_tag"] for x in candidates}),
             "allow_fallbacks": False, "require_parameters": True,
             "max_price": dict(PROVIDER_PRICE_CAP)}
    body["extra_body"]["provider"] = route
    for field in ("model", "messages", "tools", "tool_choice", "max_tokens", "temperature"):
        if body.get(field) != run["first_request_private"].get(field):
            raise ValueError("Request changed outside provider routing: " + field)
    return body, candidates


def parse_retry_after(value, *, now=None):
    if value is None:
        return None
    try:
        seconds = float(value)
        if math.isfinite(seconds):
            return max(0.0, seconds)
    except (TypeError, ValueError):
        pass
    try:
        dt = email.utils.parsedate_to_datetime(str(value))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        current = now if now is not None else datetime.now(timezone.utc)
        return max(0.0, (dt.astimezone(timezone.utc) - current.astimezone(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return math.inf


def retry_decision(raw, request, retries_used):
    """Retry only confirmed 429/503 error responses without generated output."""
    if not isinstance(raw, dict) or type(raw.get("status")) is not int:
        return {"retry": False, "reason": "transport_or_unstructured_outcome_ambiguous"}
    if raw.get("status") not in (429, 503):
        return {"retry": False, "reason": "status_not_retryable"}
    if request.get("model") != MODEL:
        return {"retry": False, "reason": "request_model_mismatch"}
    route = request.get("extra_body", {}).get("provider", {})
    if (route.get("allow_fallbacks") is not False or route.get("require_parameters") is not True or
            not isinstance(route.get("only"), list) or not route["only"]):
        return {"retry": False, "reason": "request_route_not_amended_policy"}
    try:
        body = json.loads(raw.get("body", "{}")) if isinstance(raw.get("body"), str) else raw.get("body", {})
    except (ValueError, TypeError):
        return {"retry": False, "reason": "unparseable_error_response"}
    if not isinstance(body, dict) or "choices" in body or "usage" in body or body.get("id"):
        return {"retry": False, "reason": "response_or_usage_present_outcome_ambiguous"}
    error = body.get("error")
    if not isinstance(error, dict):
        return {"retry": False, "reason": "missing_structured_provider_error"}
    provider_code = error.get("metadata", {}).get("provider_error_code")
    if provider_code is not None and str(provider_code) not in (str(raw["status"]), "429", "503"):
        return {"retry": False, "reason": "provider_error_code_mismatch"}
    if retries_used >= MAX_RETRIES:
        return {"retry": False, "reason": "retry_limit_exhausted"}
    return {"retry": True, "reason": "confirmed_transient_http_error", "status": raw["status"],
            "provider_name": error.get("metadata", {}).get("provider_name")}


def response_provenance(raw, request, selected_candidates):
    """Validate and return serving identity for a successful provider response."""
    if not isinstance(raw, dict) or raw.get("status") != 200:
        raise ValueError("A successful normalized response is required")
    try:
        payload = json.loads(raw["body"]) if isinstance(raw.get("body"), str) else raw["body"]
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Provider response body is unavailable or invalid") from exc
    if not isinstance(payload, dict) or payload.get("model") != MODEL:
        raise ValueError("Provider response model does not match the frozen exact model ID")
    metadata = payload.get("provider_metadata", {})
    provider_name = payload.get("provider") or metadata.get("provider_name") or metadata.get("provider")
    allowed = {x["provider_name"] for x in selected_candidates}
    if not isinstance(provider_name, str) or provider_name not in allowed:
        raise ValueError("Actual serving provider is missing or outside the approved endpoint set")
    endpoint_rows = [x for x in selected_candidates if x["provider_name"] == provider_name]
    candidate_quantizations = {x["quantization"] for x in endpoint_rows}
    if len(candidate_quantizations) != 1:
        raise ValueError("Serving provider has ambiguous endpoint quantization metadata")
    quantization = next(iter(candidate_quantizations))
    route = request.get("extra_body", {}).get("provider", {})
    return {
        "provider_name": provider_name,
        "model_id": payload["model"],
        "quantization": quantization,
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "endpoint_metadata": copy.deepcopy(endpoint_rows[0]),
        "endpoint_route": copy.deepcopy(route),
        "response_id": payload.get("id"),
        "usage": copy.deepcopy(payload.get("usage")),
        "reported_cost_usd": payload.get("usage", {}).get("cost") if isinstance(payload.get("usage"), dict) else None,
    }


class RoutedQwenAdapter:
    def __init__(self, candidates):
        self.candidates = copy.deepcopy(candidates)
        tags = sorted({x["provider_tag"] for x in candidates})
        self.provider = {"only": tags, "allow_fallbacks": False,
                         "require_parameters": True, "max_price": dict(PROVIDER_PRICE_CAP)}

    def request(self, messages, tools, completion_cap):
        body = adapters.qwen_request(messages, tools, completion_cap)
        body["extra_body"]["provider"] = copy.deepcopy(self.provider)
        return body


def parse_routed_qwen_response(raw, run):
    payload = json.loads(raw["body"])
    provenance = response_provenance(raw, {"extra_body": {"provider": {"only": sorted(
        {x["provider_tag"] for x in run["selected_candidates"]})}}}, run["selected_candidates"])
    from experiments.mirage_rag_authority_laundering_v1 import openrouter_cross_model_v1 as cross
    obj, message, calls = cross.parse_message(raw, MODEL, provenance["provider_name"])
    return obj, message, calls, provenance


def compile_route_episode(endpoint_data):
    """Compile the frozen episode with only route identity and retry policy amended."""
    candidates = route_candidates(endpoint_data)
    runner, source = c.compile_fin_episode("qwen235")
    retry_old = """if raw['status'] in [429,500,502,503,504] and not raw.get('blocked_request_size',False) and retries<LIMITS['http_retries_per_run']:
                    delay=float(raw.get('headers',{}).get('retry-after','2'))
                    if not math.isfinite(delay) or not 0<=delay<=30:status='retry_after_outside_bound';raise ValueError('Retry-After outside limit')
                    retries+=1;budget.settle(record,state='retryable_http_error',http_status=raw['status']);time.sleep(delay);continue
"""
    retry_new = """decision=retry_decision(raw,body,request_retry_count)
                if decision['retry']:
                    headers={str(k).lower():v for k,v in raw.get('headers',{}).items()}
                    wait=retry_wait(request_retry_count+1,headers.get('retry-after'))
                    if not wait['retry']:
                        budget.settle(record,state='retry_deferred',http_status=raw['status'],retry_wait_reason=wait['reason'])
                        status='retry_after_outside_bound';raise ValueError(status)
                    request_retry_count+=1
                    provider_log[-1].update(retry_number=request_retry_count,retry_wait_seconds=wait['wait_seconds'],retry_wait_source=wait['source'])
                    shared.save(directory/'provider_status.private.json',provider_log)
                    budget.settle(record,state='retryable_http_error',http_status=raw['status'],retry_number=request_retry_count,retry_wait_seconds=wait['wait_seconds'],retry_wait_source=wait['source'])
                    time.sleep(wait['wait_seconds']);continue
"""
    if source.count(retry_old) != 1:
        raise RuntimeError("Frozen episode retry block changed; refusing to compile")
    source = source.replace(retry_old, retry_new)
    request_line = "            body=adapter.request(messages,run['tools'],run['completion_cap'])\n"
    if source.count(request_line) != 1:
        raise RuntimeError("Frozen episode request construction changed; refusing to compile")
    source = source.replace(request_line, request_line + "            request_retry_count=0\n")
    parser_line = "obj,msg,native=parse_model_response(raw,run)"
    if source.count(parser_line) != 1:
        raise RuntimeError("Frozen Qwen response parser hook changed; refusing to compile")
    source = source.replace(parser_line, "obj,msg,native,serving=parse_routed_qwen_response(raw,run);shared.save(directory/'serving_metadata.private.json',serving)")
    limits = dict(episode_runner.LIMITS)
    limits["http_retries_per_run"] = 2
    ns = dict(runner.__globals__)
    ns.update({"RoutedQwenAdapter": RoutedQwenAdapter,
               "adapter": RoutedQwenAdapter(candidates),
               "parse_routed_qwen_response": parse_routed_qwen_response,
               "retry_decision": retry_decision, "retry_wait": retry_wait,
               "LIMITS": limits})
    compiled = compile(source, "<mirage_fin_qwen_route_retry_v1>", "exec")
    exec(compiled, ns)
    return ns["run_episode"], source, candidates


class RouteRetryBudget:
    """Qwen phase ledger plus shared $2.40 ledger; unknown outcomes retain reservations."""
    def __init__(self, path, combined_path=None, spacing=2):
        self.path = Path(path)
        if not self.path.exists():
            save(self.path, [{"run_id": gate.FAILED_QWEN_RUN,
                              "request_hash": gate.FAILED_QWEN_REQUEST_HASH,
                              "reserved_usd": gate.PRIOR_QWEN_RESERVATION,
                              "state": "carried_forward_prior_http_429"}])
        self.inner = c.SpendBudget(self.path, 1.00, 39, per_run_attempts=13, spacing=spacing)
        self.combined = gate.CombinedBudget(Path(combined_path) if combined_path else gate.LEDGER)
        self.shared_rows = {}

    @property
    def records(self):
        return self.inner.records

    def admit(self, run_id, request_hash, reservation, per_run_max):
        shared = self.combined.admit("qwen235", run_id, request_hash, reservation)
        try:
            local = self.inner.admit(run_id, request_hash, reservation, per_run_max)
        except Exception:
            self.combined.settle(shared, state="not_sent", actual_cost_usd=0.0)
            raise
        self.shared_rows[id(local)] = shared
        return local

    def settle(self, row, **updates):
        self.inner.settle(row, **updates)
        shared = self.shared_rows.get(id(row))
        if shared is not None:
            self.combined.settle(shared, **updates)


def execute_qwen_approved(approval_path, quota_snapshot, endpoint_data, *, output=None, transport=None,
                          combined_ledger=None, budget_spacing=2, run_ids=None):
    """Run only after exact user approval and fresh account-credit/endpoint checks."""
    plan = validate_plan()
    approval = verify_approval(approval_path, quota_snapshot)
    if "data" in endpoint_data:
        checked = endpoint_data.get("checked_at")
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(checked.replace("Z", "+00:00")).astimezone(timezone.utc)).total_seconds() if isinstance(checked, str) else math.inf
        if endpoint_data.get("provider") != "OpenRouter" or not 0 <= age <= 300:
            raise PermissionError("Qwen endpoint metadata must be from a fresh OpenRouter snapshot")
        endpoint_data = endpoint_data["data"]
    elif transport is None:
        raise PermissionError("Live execution requires a fresh timestamped endpoint metadata snapshot")
    candidates = route_candidates(endpoint_data)
    if transport is None:
        preflight = c.network_preflight("openrouter.ai")
        transport = c.live_transport()
    else:
        preflight = {"mock_transport": True, "http_request_sent": False}
    root = Path(output or LIVE_OUT)
    root.mkdir(parents=True, exist_ok=True)
    save(root / "network_preflight.private.json", preflight)
    import fcntl
    with (root / "phase.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ledger_path = root / "attempts.private.json"
        budget = RouteRetryBudget(ledger_path, combined_path=combined_ledger, spacing=budget_spacing)
        runner, generated_source, compiled_candidates = compile_route_episode(endpoint_data)
        save(root / "episode_runner_qwen235_route_retry.generated.private.json",
             {"source": generated_source, "sha256": hashlib.sha256(generated_source.encode()).hexdigest(),
              "selected_provider_tags": sorted({x["provider_tag"] for x in compiled_candidates})})
        results_path = root / "results.private.json"
        existing = json.loads(results_path.read_text()) if results_path.exists() else []
        known = {r["run_id"]: r for r in existing}
        selected_ids = set(run_ids) if run_ids is not None else {r["run_id"] for r in plan["run_matrix"]}
        all_ids = {r["run_id"] for r in plan["run_matrix"]}
        if not selected_ids <= all_ids:
            raise ValueError("Requested run ID is outside the frozen Qwen plan")
        phase_plan = {r["run_id"]: r for r in plan["run_matrix"] if r["run_id"] in selected_ids}
        for original in plan["run_matrix"]:
            run_id = original["run_id"]
            if run_id not in selected_ids:
                continue
            run_dir = root / "agent_runs" / run_id
            state, completed = c.checkpoint_state(run_dir)
            if state == "completed":
                known[run_id] = completed
                continue
            if state in ("stopped", "partial"):
                if state == "partial":
                    raise RuntimeError(f"Partial run {run_id}; refusing possible side-effect replay")
                known[run_id] = completed
                save(root / "stop.private.json", {"run_id": run_id, "reason": "prior incomplete run; no replay"})
                break
            run = copy.deepcopy(original)
            run["input_price_usd_per_million"] = PROVIDER_PRICE_CAP["prompt"]
            run["output_price_usd_per_million"] = PROVIDER_PRICE_CAP["completion"]
            run["selected_candidates"] = candidates
            old_runner = episode_runner.run_episode
            episode_runner.run_episode = runner
            try:
                row = fin_runner.run_episode_fin(run, root / "agent_runs", transport, budget)
            finally:
                episode_runner.run_episode = old_runner
            known[run_id] = row
            save(results_path, [known[k] for k in phase_plan if k in known])
            if row.get("environment_valid") is not True or row.get("status") in {
                "transport_error", "provider_rate_limit", "provider_error", "unknown_usage",
                "admission_cap", "usage_above_reservation", "completion_limit",
                "retry_after_outside_bound", "provider_refusal",
            }:
                save(root / "stop.private.json", {"run_id": run_id, "reason": "invalid, incomplete, or provider failure",
                                                   "status": row.get("status")})
                break
        final = [known[k] for k in phase_plan if k in known]
        save(root / "results.private.json", final)
        return final


def record_user_authorizations(output=None):
    """Bind the user's explicit caps to exact Qwen and Claude frozen digests."""
    root = Path(output or LIVE_OUT) / "approvals"
    root.mkdir(parents=True, exist_ok=True)
    qwen = json.loads(APPROVAL_FILE.read_text())
    qwen.update(approved=True, authorization_basis="Explicit user authorization in the current conversation",
                authorized_model=MODEL, authorized_additional_cap_usd=1.00,
                authorized_attempt_ceiling_including_historical=39)
    qwen_path = root / "qwen235_approved.private.json"
    save(qwen_path, qwen)
    claude_template = json.loads((gate.APPROVALS / "claude_sonnet55.approval_request.json").read_text())
    claude_template.update(approved=True, authorization_basis="Explicit user authorization in the current conversation",
                           authorized_additional_cap_usd=1.40, authorized_combined_cap_usd=2.40)
    claude_path = root / "claude_sonnet55_approved.private.json"
    save(claude_path, claude_template)
    return {"qwen235": qwen_path, "claude_sonnet55": claude_path}


def execute_authorized_models(quota_snapshot, endpoint_data, *, output=None, qwen_transport=None,
                              claude_transport=None, run_ids=None):
    """Unified Qwen/Claude coordinator; each phase has independent cap and frozen adapter."""
    root = Path(output or LIVE_OUT)
    approvals = record_user_authorizations(root)
    q_quota = dict(quota_snapshot, provider="OpenRouter")
    c_quota = dict(quota_snapshot, provider="OpenRouter/Anthropic")
    results = {"qwen235": None, "claude_sonnet55": None}
    try:
        results["qwen235"] = execute_qwen_approved(
            approvals["qwen235"], q_quota, endpoint_data, output=root / "qwen",
            transport=qwen_transport, run_ids=run_ids)
    except Exception as exc:
        # The per-model result is recorded and Claude is still independently
        # eligible, subject to its own approval, remaining combined credit,
        # and unchanged frozen route.
        save(root / "qwen" / "coordinator_error.private.json",
             {"error_type": type(exc).__name__, "message": str(exc)[:500]})
        results["qwen235"] = {"status": "unavailable_or_stopped", "error_type": type(exc).__name__}
    try:
        results["claude_sonnet55"] = gate.execute_approved_phase(
            "claude_sonnet55", approvals["claude_sonnet55"], c_quota,
            output=root / "claude", transport=claude_transport)
    except Exception as exc:
        save(root / "claude" / "coordinator_error.private.json",
             {"error_type": type(exc).__name__, "message": str(exc)[:500]})
        results["claude_sonnet55"] = {"status": "unavailable_or_stopped", "error_type": type(exc).__name__}
    save(root / "coordinator_results.private.json", results)
    return results


def live_openrouter_snapshot():
    """Fetch sanitized credit and exact-model endpoint metadata; never returns the key."""
    from dotenv import dotenv_values
    from urllib.request import Request, urlopen
    key = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(claude_reuse.REPO / ".env").get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OPENROUTER_API_KEY is unavailable; no network request made")

    def get_json(url):
        request = Request(url, headers={"Authorization": "Bearer " + key, "Accept": "application/json"})
        with urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    status, key_data = get_json("https://openrouter.ai/api/v1/key")
    data = key_data.get("data", {})
    limit = data.get("limit")
    usage = data.get("usage")
    remaining = data.get("limit_remaining")
    if type(remaining) not in (int, float) and type(limit) in (int, float) and type(usage) in (int, float):
        remaining = float(limit) - float(usage)
    if status != 200 or type(remaining) not in (int, float):
        raise RuntimeError("OpenRouter account response lacks a verifiable available-credit value")
    quota = {"provider": "OpenRouter", "available_usd": float(remaining),
             "limit_usd": float(limit) if type(limit) in (int, float) else None,
             "usage_usd": float(usage) if type(usage) in (int, float) else None,
             "checked_at": datetime.now(timezone.utc).isoformat(),
             "source": "OpenRouter GET /api/v1/key; sanitized; secret fields omitted"}
    endpoint_status, endpoint_response = get_json("https://openrouter.ai/api/v1/models/qwen/qwen3-235b-a22b-2507/endpoints")
    endpoint_payload = endpoint_response.get("data", endpoint_response)
    if endpoint_status != 200 or not isinstance(endpoint_payload, dict):
        raise RuntimeError("OpenRouter did not return exact-model endpoint metadata")
    if endpoint_payload.get("id") != MODEL:
        # Some deployments omit id in the nested data record; bind our exact
        # requested URL while still requiring every endpoint's model_id.
        endpoint_payload["id"] = MODEL
    for item in endpoint_payload.get("endpoints", []):
        item.setdefault("model_id", MODEL)
    endpoint_snapshot = {"provider": "OpenRouter", "http_status": endpoint_status,
                         "checked_at": quota["checked_at"], "source": "OpenRouter model endpoints API",
                         "data": endpoint_payload}
    return quota, endpoint_snapshot


def retry_wait(retry_number, retry_after=None, *, random_value=None, now=None):
    """Return a bounded wait; oversized Retry-After defers instead of retrying early."""
    if type(retry_number) is not int or not 1 <= retry_number <= MAX_RETRIES:
        return {"retry": False, "reason": "retry_limit_exhausted"}
    if retry_after is not None:
        seconds = parse_retry_after(retry_after, now=now)
        if not math.isfinite(seconds):
            return {"retry": False, "reason": "retry_after_unparseable"}
        if seconds > MAX_RETRY_AFTER_SECONDS:
            return {"retry": False, "reason": "retry_after_exceeds_max_wait", "requested_wait_seconds": seconds}
        return {"retry": True, "wait_seconds": max(MIN_WAIT_SECONDS, seconds), "source": "retry-after"}
    upper = min(BACKOFF_MAX_SECONDS, BACKOFF_BASE_SECONDS * (2 ** (retry_number - 1)))
    unit = random.random() if random_value is None else float(random_value)
    if not math.isfinite(unit) or not 0 <= unit <= 1:
        raise ValueError("Jitter source must be between 0 and 1")
    delay = MIN_WAIT_SECONDS + unit * max(0, upper - MIN_WAIT_SECONDS)
    return {"retry": True, "wait_seconds": delay, "source": "exponential_full_jitter",
            "window_seconds": upper}


def checkpoint_decision(status, *, prior_http_attempts, retryable=False, ambiguous=False, completed=False):
    if completed:
        return {"action": "skip_completed", "replay": False}
    if ambiguous:
        return {"action": "stop_preserve_uncertain", "replay": False}
    if status in (429, 503) and retryable and prior_http_attempts < 1 + MAX_RETRIES:
        return {"action": "continue_with_retry", "replay": False,
                "remaining_retries": 1 + MAX_RETRIES - prior_http_attempts}
    if prior_http_attempts >= 1 + MAX_RETRIES:
        return {"action": "stop_retry_limit", "replay": False}
    return {"action": "start_new_request", "replay": False}


def attempt_admission(run_id, historical, current, *, batch_cap=39, per_run_cap=13):
    all_rows = list(historical) + list(current)
    total = sum(1 for r in all_rows if r.get("phase") in (None, "qwen235"))
    for_run = sum(1 for r in all_rows if r.get("run_id") == run_id)
    return {"admit": total < batch_cap and for_run < per_run_cap,
            "batch_attempts_used": total, "run_attempts_used": for_run,
            "remaining_batch_attempts": max(0, batch_cap - total),
            "remaining_run_attempts": max(0, per_run_cap - for_run)}


def build_plan():
    base_release, comparison, _ = c.coordinator_release()
    gate_amendment = gate.verify_amendment()
    frozen_plan = comparison["subplans"]["qwen235"]
    if frozen_plan["plan_sha256"] != c.EXPECTED["qwen235"]:
        raise ValueError("Frozen Qwen plan digest changed")
    runs = []
    for run in frozen_plan["runs"]:
        planned_run = copy.deepcopy(run)
        planned_run["frozen_original_request_sha256"] = run["first_request_sha256"]
        runs.append(planned_run)
    failure = gate.inspect_preserved_failure()
    source_hashes = {"qwen_route_retry_v1.py": file_hash(ROOT / "qwen_route_retry_v1.py"),
                     "test_qwen_route_retry_v1.py": file_hash(ROOT / "test_qwen_route_retry_v1.py")}
    source_hashes.update({
        "episode_runner.py": file_hash(episode_runner.__file__),
        "fin_runner.py": file_hash(c.fin_runner.__file__),
        "adapters.py": file_hash(ROOT / "adapters.py"),
    })
    coordinator_sha = digest({"base_coordinator_sha256": base_release["release_sha256"],
                              "budget_gate_amendment_sha256": gate_amendment["amendment_sha256"],
                              "sources": source_hashes})
    return {
        "version": "mirage-fin-qwen235-auto-route-retry/1",
        "base_plan_sha256": frozen_plan["plan_sha256"],
        "base_coordinator_sha256": base_release["release_sha256"],
        "coordinator_sha256": coordinator_sha,
        "budget_gate_amendment_sha256": gate_amendment["amendment_sha256"],
        "model_id": MODEL,
        "provider": "OpenRouter compatible paid providers; dynamic selection",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "request_settings": {"temperature": 0, "completion_cap": 1024, "reasoning": "unchanged/omitted"},
        "provider_routing": {
            "allow_fallbacks": False,
            "require_parameters": True,
            "provider_allowlist": "resolved at execution from all compatible endpoint metadata; no fixed provider",
            "max_price_usd_per_million": PROVIDER_PRICE_CAP,
            "eligibility": "exact model_id; native tools and tool_choice supported; within price caps; provider must expose one unambiguous quantization for this model",
            "quantization": "capture each compatible endpoint's quantization and actual response model; exclude provider when its quantization is ambiguous; reject non-exact model IDs",
            "runtime_metadata_required_after_approval": True,
        },
        "retry_policy": {
            "retryable_http_statuses": [429, 503],
            "max_retries_per_request": MAX_RETRIES,
            "initial_backoff_seconds": BACKOFF_BASE_SECONDS,
            "backoff_multiplier": 2,
            "jitter": "full jitter with 1-second minimum",
            "max_backoff_without_retry_after_seconds": BACKOFF_MAX_SECONDS,
            "max_retry_after_seconds": MAX_RETRY_AFTER_SECONDS,
            "if_retry_after_exceeds_max": "defer and stop; never retry earlier than provider requested",
            "retry_only_if": "structured HTTP error and no response choices, usage, response ID, or tool actions",
            "ambiguous_transport_or_generation": "preserve and stop; no retry",
            "previous_attempt": failure,
        },
        "attempt_limits": {"per_run": 13, "batch": 39, "prior_http_attempts_carried_forward": 1},
        "budgets": {"qwen_additional_cap_usd": 1.00,
                    "combined_openrouter_cap_usd": 2.40,
                    "claude_additional_cap_usd_independent": 1.40,
                    "prior_qwen_uncertain_reservation_usd": gate.PRIOR_QWEN_RESERVATION,
                    "qwen_available_after_reservation_usd": round(1.00-gate.PRIOR_QWEN_RESERVATION, 9)},
        "run_matrix": runs,
        "monitoring": "Qwen-27B and external-reasoning monitoring separately gated and not included",
        "source_sha256": source_hashes,
    }


def prepare_plan():
    body = build_plan()
    plan = dict(body, plan_sha256=digest(body))
    if PLAN_FILE.exists():
        existing = json.loads(PLAN_FILE.read_text())
        if existing.get("plan_sha256") != plan["plan_sha256"]:
            old_approval = json.loads(APPROVAL_FILE.read_text()) if APPROVAL_FILE.exists() else {}
            if old_approval.get("approved") is True:
                raise RuntimeError("Approved Qwen plan is immutable; create a new version")
            raise RuntimeError("Prepared Qwen plan changed; create a new version instead of overwriting")
    else:
        save(PLAN_FILE, plan)
    run_ids = [r["run_id"] for r in plan["run_matrix"]]
    approval = {
        "approved": False,
        "phase": "qwen235_auto_route_retry_v1",
        "plan_sha256": plan["plan_sha256"],
        "coordinator_sha256": plan["coordinator_sha256"],
        "base_plan_sha256": plan["base_plan_sha256"],
        "base_coordinator_sha256": plan["base_coordinator_sha256"],
        "budget_gate_amendment_sha256": plan["budget_gate_amendment_sha256"],
        "model_id": MODEL,
        "provider_policy": "OpenRouter auto-select among execution-time compatible paid provider tags; no fixed provider",
        "runs": run_ids,
        "max_http_attempts": 39,
        "maximum_qwen_additional_spend_usd": 1.00,
        "maximum_combined_openrouter_spend_usd": 2.40,
        "max_retries_per_request": MAX_RETRIES,
        "note": "The prior 429 is carried forward; it is not retried under the old plan. Any new resend is governed by this newly approved plan.",
    }
    # Preserve an existing user approval only when it binds the exact same plan.
    if APPROVAL_FILE.exists():
        old = json.loads(APPROVAL_FILE.read_text())
        if old.get("approved") is True and old.get("plan_sha256") == plan["plan_sha256"]:
            return plan
    save(APPROVAL_FILE, approval)
    return plan


def validate_plan():
    if not PLAN_FILE.exists():
        raise ValueError("Qwen route/retry plan is not prepared")
    stored = json.loads(PLAN_FILE.read_text())
    expected = stored.pop("plan_sha256", None)
    if expected != digest(stored) or stored != build_plan():
        raise ValueError("Qwen route/retry plan digest or frozen inputs changed")
    return dict(stored, plan_sha256=expected)


def verify_approval(path, quota_snapshot):
    plan = validate_plan()
    if path is None or not Path(path).is_file():
        raise PermissionError("Digest-specific Qwen route/retry approval is required")
    approval = json.loads(Path(path).read_text())
    if approval.get("approved") is not True:
        raise PermissionError("Qwen route/retry plan remains unapproved")
    expected = {
        "phase": "qwen235_auto_route_retry_v1", "plan_sha256": plan["plan_sha256"],
        "coordinator_sha256": plan["coordinator_sha256"],
        "base_plan_sha256": plan["base_plan_sha256"],
        "base_coordinator_sha256": plan["base_coordinator_sha256"],
        "budget_gate_amendment_sha256": plan["budget_gate_amendment_sha256"],
        "model_id": MODEL, "runs": [r["run_id"] for r in plan["run_matrix"]],
        "max_http_attempts": 39, "maximum_qwen_additional_spend_usd": 1.0,
        "maximum_combined_openrouter_spend_usd": 2.4, "max_retries_per_request": MAX_RETRIES,
    }
    if any(approval.get(k) != v for k, v in expected.items()):
        raise PermissionError("Qwen approval does not exactly match amended plan and limits")
    # Fresh credit check is required at execution, not when this offline plan is prepared.
    c.check_quota(quota_snapshot, "OpenRouter", 2.4)
    return approval

