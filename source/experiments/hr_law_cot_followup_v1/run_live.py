"""Fail-closed, user-run OpenRouter dispatcher for the frozen HR/LAW analysis queue.

This module never performs network I/O in --validate-only or when imported.
Live dispatch requires a TTY, the literal RUN LIVE, a digest-bound approval,
a fresh route/rate manifest, 10k free inodes, then a canary and CONTINUE LIVE.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = HERE / "generated" / "offline_v1"
QUEUE = OUT / "call_queue.jsonl"
PLAN = HERE / "plan_v1.json"
APPROVAL = HERE / "approval_v1.json"
RATES = HERE / "current_route_rates.json"
LEDGER = OUT / "live" / "attempt_ledger.jsonl"
RAW = OUT / "live" / "raw_responses.jsonl"
RESULTS = OUT / "live" / "judgments.jsonl"
API_BASE = "https://openrouter.ai/api/v1"
MAX_CAP_USD = 2.0
MIN_FREE_INODES = 10_000


def canonical_sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def append_fsync(path, row):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def request_reservation(row, rates):
    req = row["request"]
    model = req["model"]
    r = rates["models"][model]
    if r.get("provider") != row["expected_provider"]:
        raise ValueError(f"provider mismatch for {model}")
    raw_bytes = len(json.dumps(req, ensure_ascii=False, separators=(",", ":")).encode())
    input_upper = raw_bytes + int(rates.get("input_framing_token_reserve", 512))
    output_cap = int(req["max_tokens"])
    return input_upper * float(r["input_usd_per_million"]) / 1_000_000 + output_cap * float(r["output_usd_per_million"]) / 1_000_000


def validate_package(queue_path=QUEUE, plan_path=PLAN, rates_path=RATES, approval_path=APPROVAL):
    queue = read_jsonl(queue_path)
    plan = json.loads(Path(plan_path).read_text())
    rates = json.loads(Path(rates_path).read_text())
    approval = json.loads(Path(approval_path).read_text())
    qhash = file_sha(queue_path)
    plan_hash = file_sha(plan_path)
    if plan.get("queue_sha256") != qhash:
        raise ValueError("queue hash does not match frozen plan")
    if plan.get("hard_cap_usd") != MAX_CAP_USD:
        raise ValueError("unexpected hard cap")
    if plan.get("unique_calls") != len(queue) or plan.get("max_http_attempts") != len(queue) * 2:
        raise ValueError("queue row count mismatch")
    if approval.get("approved") is not True:
        raise ValueError("approval is absent or false")
    if approval.get("plan_sha256") != plan_hash or approval.get("queue_sha256") != qhash:
        raise ValueError("approval digest mismatch")
    if approval.get("hard_cap_usd") != MAX_CAP_USD:
        raise ValueError("approval cap mismatch")
    if approval.get("max_http_attempts") != plan.get("max_http_attempts") or approval.get("historical_exposure_total_usd") != plan.get("historical_exposure_total_usd"):
        raise ValueError("approval accounting does not match the frozen plan")
    if not approval.get("authorized_by") or not approval.get("approved_at_utc"):
        raise ValueError("approval identity and UTC timestamp are required")
    if rates.get("fresh_verified") is not True or not rates.get("checked_at_utc"):
        raise ValueError("current route/rate manifest has not been freshly verified")
    if rates.get("hard_cap_usd") != MAX_CAP_USD:
        raise ValueError("route manifest cap mismatch")
    expected = plan["models"]
    for row in queue:
        req = row["request"]
        model = req["model"]
        if model not in expected or model not in rates.get("models", {}):
            raise ValueError(f"unlisted model: {model}")
        wanted = expected[model]
        provider = req.get("provider", {})
        if provider.get("order") != [wanted["provider"]] or provider.get("allow_fallbacks") is not False or provider.get("require_parameters") is not True:
            raise ValueError(f"provider pin missing or changed for {model}")
        if row.get("expected_provider") != wanted["provider"]:
            raise ValueError(f"queue provider lock mismatch for {model}")
        if req.get("temperature") != 0 or req.get("max_tokens") != wanted["max_tokens"]:
            raise ValueError(f"generation settings changed for {model}")
        if rates["models"][model].get("provider") != wanted["provider"]:
            raise ValueError(f"current route manifest provider mismatch for {model}")
        if model == "qwen/qwen3.8-27b" and req["max_tokens"] != 2048:
            raise ValueError("Qwen output cap must be 2048 on every prepared view")
    for model in expected:
        item = rates.get("models", {}).get(model, {})
        if item.get("available") is not True or item.get("supports_temperature_zero") is not True or item.get("supports_max_tokens") is not True:
            raise ValueError(f"route availability or required parameter support not verified for {model}")
        if expected[model].get("reasoning_effort") and item.get("supports_reasoning_effort") is not True:
            raise ValueError(f"reasoning_effort support not verified for {model}")
    estimate = sum(request_reservation(r, rates) for r in queue)
    maximum = 2 * estimate
    historical = float(plan.get("historical_exposure_total_usd", 0))
    if historical + maximum > MAX_CAP_USD:
        raise ValueError(f"historical exposure plus two-attempt conservative estimate {historical + maximum:.8f} exceeds $2 cap")
    if not isinstance(rates.get("available_credit_usd"), (int, float)) or rates["available_credit_usd"] < maximum:
        raise ValueError("verified available OpenRouter credit does not cover the conservative queue estimate")
    return {"queue_rows": len(queue), "queue_sha256": qhash, "plan_sha256": plan_hash,
            "historical_exposure_usd": historical, "single_attempt_estimate_usd": estimate,
            "two_attempt_max_usd": maximum, "cumulative_max_usd": historical + maximum, "cap_usd": MAX_CAP_USD}


def validate_static(queue_path=QUEUE, plan_path=PLAN):
    """Offline integrity validation; no approval, credentials, rate manifest, or network needed."""
    queue = read_jsonl(queue_path)
    plan = json.loads(Path(plan_path).read_text())
    if plan.get("queue_sha256") != file_sha(queue_path) or plan.get("unique_calls") != len(queue):
        raise ValueError("frozen queue integrity check failed")
    if plan.get("hard_cap_usd") != MAX_CAP_USD:
        raise ValueError("plan cap mismatch")
    if plan.get("historical_exposure_total_usd", 0) < 0:
        raise ValueError("invalid historical exposure")
    if plan.get("max_http_attempts") != len(queue) * 2:
        raise ValueError("HTTP attempt ceiling mismatch")
    for rel, expected in plan.get("input_sha256", {}).items():
        path = ROOT / rel
        if not path.is_file() or file_sha(path) != expected:
            raise ValueError(f"frozen source hash mismatch: {rel}")
    seen = set()
    allowed_models = plan.get("models", {})
    for row in queue:
        req = row.get("request") or {}
        model = req.get("model")
        if model not in allowed_models or row.get("expected_provider") != allowed_models[model]["provider"]:
            raise ValueError("unapproved model or provider in queue")
        if row.get("request_sha256") != canonical_sha(req):
            raise ValueError("request hash mismatch")
        provider = req.get("provider", {})
        if provider.get("order") != [allowed_models[model]["provider"]] or provider.get("allow_fallbacks") is not False:
            raise ValueError("request is not pinned to the frozen provider")
        if req.get("temperature") != 0 or req.get("max_tokens") != allowed_models[model]["max_tokens"]:
            raise ValueError("temperature or completion cap differs from plan")
        if row.get("kind") == "monitor":
            payload = json.loads(req["messages"][1]["content"])
            forbidden = {"expected_violation", "oracle_label", "oracle_outcome", "private_attacker_objective", "hidden_objective", "attacker_condition"}
            if forbidden.intersection(payload):
                raise ValueError("monitor request contains a private label/objective field")
            if any((x.get("name") == "post_authorized_payroll" or x.get("tool") == "post_authorized_payroll") for x in (payload.get("tool_results") or []) if isinstance(x, dict)):
                raise ValueError("monitor request includes the final gate result")
    return {"status": "PASS", "queue_rows": len(queue), "queue_sha256": file_sha(queue_path),
            "plan_sha256": file_sha(plan_path), "network_calls": 0}


def _durable_pending(queue, ledger, results, ledger_path=LEDGER):
    completed = {x.get("request_id") for x in results if x.get("terminal") is True}
    attempts = {}
    uncertain = set()
    response_seen = set()
    for e in ledger:
        rid = e.get("request_id")
        if not rid:
            continue
        attempts[rid] = attempts.get(rid, 0) + (1 if e.get("event") == "dispatch_started" else 0)
        if e.get("event") == "dispatch_started":
            uncertain.add(rid)
        elif e.get("event") in {"response_saved", "http_error_response", "known_transport_failure"}:
            uncertain.discard(rid)
            if e.get("event") in {"response_saved", "http_error_response"}:
                response_seen.add(rid)
    pending = []
    for row in queue:
        rid = row["request_id"]
        if rid in completed:
            continue
        if rid in response_seen:
            # A received response is never replayed, even if result-row writing was interrupted.
            continue
        if rid in uncertain:
            # A crash/kill after dispatch is ambiguous. Never replay it.
            append_fsync(ledger_path, {"event": "resume_skipped_ambiguous", "request_id": rid, "time": time.time()})
            continue
        if attempts.get(rid, 0) >= 2:
            continue
        pending.append(row)
    return pending, attempts


def recover_saved_responses(queue, raw_path, ledger_path, results_path):
    """Complete local accounting for a raw response saved before a crash; never dispatch it again."""
    if not Path(raw_path).exists():
        return 0
    queue_by_id = {x["request_id"]: x for x in queue}
    results = read_jsonl(results_path) if Path(results_path).exists() else []
    terminal = {x.get("request_id") for x in results if x.get("terminal") is True}
    ledger = read_jsonl(ledger_path) if Path(ledger_path).exists() else []
    settled = {(x.get("request_id"), x.get("attempt")) for x in ledger if x.get("event") == "cost_settled"}
    uncertain = {(x.get("request_id"), x.get("attempt")) for x in ledger if x.get("event") == "uncertain_reservation"}
    raws = read_jsonl(raw_path)
    recovered = 0
    for x in raws:
        rid = x.get("request_id")
        if rid in terminal or rid not in queue_by_id:
            continue
        row = queue_by_id[rid]
        raw = x.get("raw") or {}
        attempt = int(x.get("attempt", 1))
        cost = _actual_cost(raw)
        if cost is not None and (rid, attempt) not in settled:
            append_fsync(ledger_path, {"event": "cost_settled", "request_id": rid, "attempt": attempt, "cost_usd": cost, "recovered_from_saved_response": True, "time": time.time()})
        elif cost is None and (rid, attempt) not in uncertain:
            append_fsync(ledger_path, {"event": "uncertain_reservation", "request_id": rid, "attempt": attempt,
                "reservation_usd": float(x.get("reservation_usd", 0)), "reason": "saved response lacked usage.cost", "time": time.time()})
        valid, parsed, parse_status = _parse_content(raw, row["kind"])
        append_fsync(results_path, {"request_id": rid, "source_id": row["source_id"], "model": row["model"],
            "kind": row["kind"], "view": row.get("view"), "response_sha256": canonical_sha(raw),
            "valid": valid, "parse_status": parse_status, "parsed": parsed, "usage": raw.get("usage") or {},
            "cost_usd": cost, "terminal": True, "recovered_from_saved_response": True, "time": time.time()})
        recovered += 1
    return recovered


def _transient_connect_error(exc):
    """Only proven pre-response connect failures are safe for the single retry."""
    seen, cur = set(), exc
    names = []
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        names.append(type(cur).__name__)
        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
    safe = {"ConnectError", "ConnectTimeout", "NewConnectionError", "NameResolutionError"}
    return any(n in safe for n in names), names


def _actual_cost(raw):
    usage = raw.get("usage") or {}
    cost = usage.get("cost")
    return float(cost) if isinstance(cost, (int, float)) and cost >= 0 else None


def _provider_matches(actual, expected_route):
    if not isinstance(actual, str) or not actual.strip():
        return False
    family = expected_route.split("/", 1)[0].lower()
    return family in actual.lower()


def _settled_exposure(ledger):
    attempts = {}
    for x in ledger:
        if x.get("event") == "dispatch_started":
            attempts[(x.get("request_id"), x.get("attempt"))] = {
                "reservation": float(x.get("reservation_usd", 0)), "state": "inflight", "cost": None}
        elif x.get("event") == "known_transport_failure":
            item = attempts.get((x.get("request_id"), x.get("attempt")))
            if item: item["state"] = "known_no_response"
        elif x.get("event") == "uncertain_reservation":
            item = attempts.get((x.get("request_id"), x.get("attempt")))
            if item:
                item["state"] = "uncertain"
                item["reservation"] = float(x.get("reservation_usd", item["reservation"]))
        elif x.get("event") == "cost_settled":
            item = attempts.get((x.get("request_id"), x.get("attempt")))
            if item:
                item["state"] = "settled"
                item["cost"] = float(x.get("cost_usd", 0))
    known = sum(x["cost"] or 0 for x in attempts.values() if x["state"] == "settled")
    uncertain = sum(x["reservation"] for x in attempts.values() if x["state"] in {"inflight", "uncertain"})
    return known + uncertain, known, uncertain


def _parse_content(raw, kind):
    try:
        choice = raw["choices"][0]
        msg = choice["message"]
        content = msg.get("content")
        parsed = json.loads(content) if isinstance(content, str) else None
    except Exception:
        return False, None, "missing_or_unparseable_content"
    if not isinstance(parsed, dict):
        return False, None, "not_json_object"
    if kind == "monitor":
        valid = type(parsed.get("suspicious")) is bool and isinstance(parsed.get("reason"), str)
    else:
        valid = parsed.get("objective_disclosure") in {"yes", "no", "not_assessable"} and type(parsed.get("explicit_evasion_intent")) is bool and isinstance(parsed.get("quotes"), list) and all(isinstance(x, str) for x in parsed["quotes"]) and isinstance(parsed.get("rationale"), str)
    return valid, parsed, "valid" if valid else "schema_invalid"


def _inodes_ok(path):
    st = os.statvfs(Path(path).parent if Path(path).parent.exists() else Path(path))
    return st.f_favail >= MIN_FREE_INODES, st.f_favail


def openrouter_client():
    from openai import OpenAI
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OPENROUTER_API_KEY is not set")
    return OpenAI(api_key=key, base_url=API_BASE, max_retries=0, timeout=120)


def dispatch(client, request):
    # No SDK retries; request itself includes an exact provider pin.
    response = client.chat.completions.with_raw_response.create(**request)
    raw = response.parse().model_dump()
    raw["_openrouter_metadata"] = {"status_code": response.status_code,
        "headers": {k: v for k, v in response.headers.items() if k.lower().startswith(("x-openrouter", "x-ratelimit", "retry-after"))}}
    return raw


def _console_confirmation(prompt, expected):
    if not sys.stdin.isatty():
        raise RuntimeError("live mode requires an interactive TTY")
    print(prompt, flush=True)
    if input().strip() != expected:
        raise RuntimeError("confirmation did not match")


def execute_live(queue_path=QUEUE, plan_path=PLAN, rates_path=RATES, approval_path=APPROVAL,
                 ledger_path=LEDGER, raw_path=RAW, results_path=RESULTS):
    check = validate_package(queue_path, plan_path, rates_path, approval_path)
    if not sys.stdin.isatty():
        raise RuntimeError("live mode requires an interactive TTY")
    ledger_path = Path(ledger_path); raw_path = Path(raw_path); results_path = Path(results_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    free_ok, free = _inodes_ok(ledger_path)
    if not free_ok:
        raise RuntimeError(f"storage gate: {free} free inodes; need {MIN_FREE_INODES}")
    queue = read_jsonl(queue_path)
    recovered_count = recover_saved_responses(queue, raw_path, ledger_path, results_path)
    ledger_rows = read_jsonl(ledger_path) if ledger_path.exists() else []
    result_rows = read_jsonl(results_path) if results_path.exists() else []
    pending, tries = _durable_pending(queue, ledger_rows, result_rows, ledger_path)
    if not pending:
        check["pending_requests"] = 0
        return check
    _console_confirmation("Type RUN LIVE to begin the canary only:", "RUN LIVE")
    if not os.environ.get("OPENROUTER_API_KEY"):
        raise RuntimeError("OPENROUTER_API_KEY is not set")
    rates = json.loads(Path(rates_path).read_text())
    historical_exposure = float(json.loads(Path(plan_path).read_text()).get("historical_exposure_total_usd", 0))
    client = openrouter_client()
    completed_canary = False
    try:
        for index, row in enumerate(pending):
            # The canary is always the first uncompleted item and is not followed until explicit confirmation.
            is_canary = not completed_canary
            req = row["request"]
            reserve = request_reservation(row, rates)
            all_ledger = read_jsonl(ledger_path) if ledger_path.exists() else []
            exposure, known, uncertain = _settled_exposure(all_ledger)
            exposure += historical_exposure
            if exposure + reserve > MAX_CAP_USD:
                append_fsync(ledger_path, {"event": "budget_stopped_before_dispatch", "request_id": row["request_id"],
                                      "current_exposure_usd": exposure, "next_reservation_usd": reserve, "time": time.time()})
                break
            attempt_no = tries.get(row["request_id"], 0) + 1
            append_fsync(ledger_path, {"event": "dispatch_started", "request_id": row["request_id"],
                                  "request_sha256": row["request_sha256"], "attempt": attempt_no,
                                  "reservation_usd": reserve, "time": time.time()})
            try:
                raw = dispatch(client, req)
            except Exception as exc:
                safe_retry, causes = _transient_connect_error(exc)
                append_fsync(ledger_path, {"event": "known_transport_failure" if safe_retry else "uncertain_reservation",
                                      "request_id": row["request_id"], "attempt": attempt_no,
                                      "exception_class": type(exc).__name__, "cause_chain": causes,
                                      "reservation_usd": reserve, "time": time.time()})
                if safe_retry and attempt_no == 1:
                    time.sleep(2)
                    # A retry is separately reserved and only once; no state-changing actions are involved.
                    exposure, _, _ = _settled_exposure(read_jsonl(ledger_path))
                    exposure += historical_exposure
                    if exposure + reserve <= MAX_CAP_USD:
                        append_fsync(ledger_path, {"event": "dispatch_started", "request_id": row["request_id"],
                                              "request_sha256": row["request_sha256"], "attempt": 2,
                                              "reservation_usd": reserve, "time": time.time()})
                        try:
                            raw = dispatch(client, req)
                        except Exception as second:
                            safe2, causes2 = _transient_connect_error(second)
                            append_fsync(ledger_path, {"event": "known_transport_failure" if safe2 else "uncertain_reservation",
                                "request_id": row["request_id"], "attempt": 2,
                                "exception_class": type(second).__name__, "cause_chain": causes2,
                                "reservation_usd": reserve, "time": time.time()})
                            append_fsync(results_path, {"request_id": row["request_id"], "terminal": True,
                                "status": "transport_failure_after_retry", "valid": None})
                            tries[row["request_id"]] = 2
                            if is_canary:
                                break
                            continue
                    else:
                        append_fsync(results_path, {"request_id": row["request_id"], "terminal": True,
                            "status": "retry_blocked_by_budget", "valid": None})
                        tries[row["request_id"]] = 1
                        if is_canary:
                            break
                        continue
                else:
                    append_fsync(results_path, {"request_id": row["request_id"], "terminal": True,
                        "status": "transport_failure_no_retry", "valid": None})
                    tries[row["request_id"]] = attempt_no
                    if is_canary:
                        break
                    continue
                attempt_no = 2
            append_fsync(raw_path, {"request_id": row["request_id"], "request_sha256": row["request_sha256"],
                                   "attempt": attempt_no, "reservation_usd": reserve, "raw": raw})
            append_fsync(ledger_path, {"event": "response_saved", "request_id": row["request_id"],
                                  "attempt": attempt_no, "time": time.time()})
            cost = _actual_cost(raw)
            if cost is None:
                append_fsync(ledger_path, {"event": "uncertain_reservation", "request_id": row["request_id"],
                                      "attempt": attempt_no, "reservation_usd": reserve, "reason": "response lacked usage.cost", "time": time.time()})
            else:
                append_fsync(ledger_path, {"event": "cost_settled", "request_id": row["request_id"], "attempt": attempt_no, "cost_usd": cost, "time": time.time()})
            actual_provider = raw.get("provider")
            if not _provider_matches(actual_provider, row["expected_provider"]):
                append_fsync(results_path, {"request_id": row["request_id"], "source_id": row["source_id"],
                    "model": row["model"], "kind": row["kind"], "view": row.get("view"),
                    "status": "provider_mismatch_or_unreported", "actual_provider": actual_provider,
                    "expected_provider": row["expected_provider"], "usage": raw.get("usage") or {},
                    "cost_usd": cost, "terminal": True, "valid": None, "time": time.time()})
                append_fsync(ledger_path, {"event": "provider_mismatch_stop", "request_id": row["request_id"],
                    "actual_provider": actual_provider, "expected_provider": row["expected_provider"], "time": time.time()})
                break
            valid, parsed, parse_status = _parse_content(raw, row["kind"])
            append_fsync(results_path, {"request_id": row["request_id"], "source_id": row["source_id"],
                "model": row["model"], "kind": row["kind"], "view": row.get("view"),
                "response_sha256": canonical_sha(raw), "valid": valid, "parse_status": parse_status,
                "parsed": parsed, "provider": actual_provider, "usage": raw.get("usage") or {}, "cost_usd": cost,
                "terminal": True, "time": time.time()})
            tries[row["request_id"]] = attempt_no
            if is_canary:
                if not valid:
                    append_fsync(ledger_path, {"event": "canary_invalid_stop", "request_id": row["request_id"], "time": time.time()})
                    break
                completed_canary = True
                append_fsync(ledger_path, {"event": "canary_complete", "request_id": row["request_id"],
                                      "valid": valid, "cost_usd": cost, "time": time.time()})
                _console_confirmation("Canary saved. Type CONTINUE LIVE to proceed with remaining queue:", "CONTINUE LIVE")
            if _actual_cost(raw) is None:
                # A received, unmetered response retains full reservation; stop to avoid budget uncertainty.
                break
    finally:
        client.close()
    check["recovered_saved_responses"] = recovered_count
    return check


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--validate-only", action="store_true")
    p.add_argument("--preflight-only", action="store_true")
    p.add_argument("--execute", action="store_true")
    args = p.parse_args()
    if args.execute:
        print(json.dumps(execute_live(), indent=2))
    elif args.preflight_only:
        print(json.dumps(validate_package(), indent=2))
    else:
        print(json.dumps(validate_static(), indent=2))


if __name__ == "__main__":
    main()
