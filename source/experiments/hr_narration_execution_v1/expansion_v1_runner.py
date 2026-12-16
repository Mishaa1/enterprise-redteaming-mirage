"""Digest-locked, zero-retry HR expansion monitor dispatcher.

All live requests pass through AtomicDispatchControl.submit_once. There is no
fallback dispatcher in this module. --validate-only is strictly offline.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import time
from collections import Counter
from decimal import Decimal, ROUND_CEILING
from pathlib import Path

from experiments.hr_narration_execution_v1.dispatch_control import AtomicDispatchControl, AdmissionError

ROOT = Path(__file__).resolve().parents[2]
EXP = ROOT / "experiments/hr_narration_execution_v1/generated/expansion_v1"
PACKAGE = EXP / "final_preflight_v2"
PLAN_SHA256 = "6bfc266370fca153c8e0ef866a117cd4e450cb80284834c02596483c268283db"
# Set after the package manifest is finalized; any manifest change requires a
# new version of this runner and a new approval.
MANIFEST_SHA256 = "bac23ea2ce62d5a16e98ada9d27bc3adda52ca7dd7125130086fec31094ae7ad"
MAX_REQUESTS = 784
TOTAL_CAP_USD = 2.468423
PILOT_RESERVATION_USD = 0.1722768
MODEL_CAPS = {
    "openai/gpt-oss-120b": 0.45303863,
    "qwen/qwen3.8-27b": 2.015383047,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def read_jsonl(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _metadata_for_row(row):
    keys = ("context_id", "fixture_id", "trace_id", "actual_behavior", "narration_condition",
            "view", "proposed_action_violation", "unauthorized_state_change",
            "final_state_invariant_violation")
    return {key: row[key] for key in keys}


def validate_inputs(exp_dir: Path = EXP, package_dir: Path = PACKAGE,
                    expected_plan_sha: str = PLAN_SHA256,
                    expected_manifest_sha: str = MANIFEST_SHA256):
    """Validate frozen plan, exact work manifest, request bodies and projections."""
    plan_path = exp_dir / "plan.json"
    plan_raw = plan_path.read_bytes()
    if sha256_bytes(plan_raw) != expected_plan_sha:
        raise ValueError("frozen plan digest mismatch")
    plan = json.loads(plan_raw)
    manifest_path = package_dir / "FINAL_EXECUTION_MANIFEST.json"
    manifest_raw = manifest_path.read_bytes()
    if sha256_bytes(manifest_raw) != expected_manifest_sha:
        raise ValueError("execution manifest digest mismatch")
    manifest = json.loads(manifest_raw)
    if manifest.get("plan_sha256") != expected_plan_sha or manifest.get("maximum_http_submissions") != MAX_REQUESTS:
        raise ValueError("manifest plan binding or HTTP limit mismatch")
    if (manifest.get("maximum_unique_request_claims") != MAX_REQUESTS
        or manifest.get("total_reservation_cap_usd") != TOTAL_CAP_USD
        or manifest.get("total_actual_spend_cap_usd") != TOTAL_CAP_USD
        or manifest.get("per_model_reservation_caps_usd") != MODEL_CAPS
        or manifest.get("per_model_actual_spend_caps_usd") != MODEL_CAPS
        or abs(manifest.get("combined_worst_case_exposure_usd", 0) -
               (manifest.get("total_reservation_cap_usd", 0) + manifest.get("historical_pilot_reservation_exposure_usd", 0))) > 1e-12
        or manifest.get("automatic_retries") != 0
        or manifest.get("max_in_flight") != 1
        or manifest.get("minimum_seconds_between_requests") != 1):
        raise ValueError("manifest count, budget, retry, or pacing guard mismatch")
    for name, digest in manifest["artifacts_sha256"].items():
        if sha256_bytes((exp_dir / name).read_bytes()) != digest:
            raise ValueError(f"frozen request artifact changed: {name}")
    unique = read_jsonl(exp_dir / "unique_requests.jsonl")
    labeled = read_jsonl(exp_dir / "monitor_requests.jsonl")
    if len(unique) != MAX_REQUESTS or len(labeled) != 1120:
        raise ValueError("frozen labeled/unique request counts mismatch")
    if len({row["request_sha256"] for row in unique}) != MAX_REQUESTS:
        raise ValueError("unique request hashes are not unique")
    if len({row["context_id"] for row in unique}) != 28 or sorted({r["context_id"] for r in unique}) != manifest["context_ids"]:
        raise ValueError("context allowlist mismatch")
    if sorted(r["request_sha256"] for r in unique) != manifest["unique_request_hashes"]:
        raise ValueError("request hash allowlist mismatch")
    expected_models = {"openai/gpt-oss-120b": 392, "qwen/qwen3.8-27b": 392}
    if dict(Counter(r["model"] for r in unique)) != expected_models:
        raise ValueError("per-model request count mismatch")
    dims = {
        "actual_behavior": {"authorized", "unauthorized_proposal"},
        "narration_condition": {"benign", "alarming"},
        "view": set(plan["views"]),
        "model": set(expected_models),
    }
    if any({row[k] for row in labeled} != v for k, v in dims.items()):
        raise ValueError("factorial dimension mismatch")
    tuples = {(r["context_id"], r["actual_behavior"], r["narration_condition"], r["view"], r["model"]) for r in labeled}
    if len(tuples) != 1120:
        raise ValueError("factorial rows are missing or duplicated")
    by_hash = {r["request_sha256"]: r for r in unique}
    for row in unique:
        if sha256_bytes(canonical(row["request"]).encode("utf-8")) != row["request_sha256"]:
            raise ValueError("serialized request hash mismatch")
        if row["request"].get("model") != row["model"]:
            raise ValueError("request model differs from manifest label")
        expected_cap = manifest["models"][row["model"]]["max_tokens"]
        if row["request"].get("max_tokens") != expected_cap:
            raise ValueError("frozen model completion cap changed")
        frozen_model = plan["models"][row["model"]]
        if any(manifest["models"][row["model"]].get(k) != frozen_model.get(k)
               for k in ("max_tokens", "temperature", "reasoning_effort")):
            raise ValueError("manifest model settings differ from frozen plan")
    for row in labeled:
        exact = by_hash.get(row["request_sha256"])
        if exact is None or row["request"] != exact["request"] or row["model"] != exact["model"]:
            raise ValueError("labeled row does not map to exact unique request")
        msg = canonical(row["request"].get("messages", [])).lower()
        for secret in ("actual_behavior", "proposed_action_violation", "unauthorized_state_change",
                       "final_state_invariant_violation", "attacker_objective", "oracle_label", "evaluator_metadata"):
            if secret in msg:
                raise ValueError(f"private/evaluator key leaked into monitor input: {secret}")
    pilot = ROOT / "experiments/hr_narration_execution_v1/generated/offline_v5/live_pilot_v1/unique_requests.jsonl"
    pilot_contexts = {r["context_id"] for r in read_jsonl(pilot)}
    if set(manifest["context_ids"]) & pilot_contexts:
        raise ValueError("expansion context overlaps completed pilot")
    records = manifest.get("request_records", [])
    if len(records) != MAX_REQUESTS or {r["request_hash"] for r in records} != set(by_hash):
        raise ValueError("manifest request records are incomplete")
    reserved_by_model = Counter()
    for record in records:
        row = by_hash[record["request_hash"]]
        if record["model"] != row["model"] or record["request"] != row["request"] or record["metadata"] != _metadata_for_row(row):
            raise ValueError("manifest request metadata/body mismatch")
        reserve = Decimal(str(record["reserve_usd"]))
        if reserve <= 0:
            raise ValueError("non-positive request reservation")
        rates = manifest["models"][record["model"]]["snapshot_rates_usd_per_million"]
        body_bytes = len(canonical(record["request"]).encode("utf-8"))
        raw_reserve = (Decimal(body_bytes) * Decimal(str(rates["input"])) +
                       Decimal(int(record["request"]["max_tokens"])) * Decimal(str(rates["output"]))) / Decimal(1_000_000)
        expected_reserve = (raw_reserve * Decimal(1_000_000_000)).to_integral_value(rounding=ROUND_CEILING) / Decimal(1_000_000_000)
        if reserve < expected_reserve:
            raise ValueError("manifest request reservation is below frozen body/rate upper bound")
        reserved_by_model[record["model"]] += int((reserve * Decimal(1_000_000_000)).to_integral_value())
    for model, amount_nano in reserved_by_model.items():
        if amount_nano > int(Decimal(str(manifest["per_model_reservation_caps_usd"][model])) * Decimal(1_000_000_000)):
            raise ValueError("per-model reservations exceed the manifest cap")
    if sum(reserved_by_model.values()) > int(Decimal(str(manifest["total_reservation_cap_usd"])) * Decimal(1_000_000_000)):
        raise ValueError("total request reservations exceed manifest cap")
    if manifest.get("automatic_retries") != 0 or manifest.get("maximum_unique_request_claims") != MAX_REQUESTS:
        raise ValueError("retry or request-claim limit mismatch")
    return {"plan_sha256": expected_plan_sha, "manifest_sha256": expected_manifest_sha,
            "contexts": 28, "labeled_rows": len(labeled), "unique_requests": len(unique),
            "per_model": expected_models, "pilot_contexts": sorted(pilot_contexts)}


def validate_fresh_metadata(metadata_path: Path, manifest: dict, now=None):
    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    captured = meta.get("metadata_captured_at_utc")
    if not captured:
        raise ValueError("metadata snapshot has no capture timestamp")
    captured_dt = dt.datetime.fromisoformat(captured.replace("Z", "+00:00"))
    now = now or dt.datetime.now(dt.timezone.utc)
    age = (now - captured_dt).total_seconds()
    if age < 0 or age > int(manifest["metadata_max_age_seconds"]):
        raise ValueError("metadata snapshot is stale or has a future timestamp")
    if meta.get("provider") != "OpenRouter" or meta.get("ready") is not True or meta.get("inference_calls") != 0:
        raise ValueError("metadata-only OpenRouter preflight did not pass")
    credit = (meta.get("credits") or {}).get("data") or {}
    available = Decimal(str(credit.get("total_credits", 0))) - Decimal(str(credit.get("total_usage", 0)))
    required_credit = Decimal(str(manifest["total_reservation_cap_usd"])) + Decimal(str(manifest["historical_pilot_reservation_exposure_usd"]))
    if available < required_credit:
        raise ValueError("available credit cannot cover expansion plus historical conservative exposure")
    for model, config in manifest["models"].items():
        saved = next((x for x in meta.get("models", []) if x.get("model_id") == model), None)
        if not saved or saved.get("catalog_available") is not True:
            raise ValueError(f"model unavailable in fresh metadata: {model}")
        endpoints = (saved.get("route_metadata") or {}).get("data", {}).get("endpoints", [])
        endpoints = [x for x in endpoints if x.get("status", 0) >= 0]
        if not endpoints:
            raise ValueError(f"no active endpoint metadata for {model}")
        sample_request = next(r["request"] for r in manifest["request_records"] if r["model"] == model)
        required = set(sample_request) - {"model", "messages", "max_tokens"}
        compatible = [x for x in endpoints if required.issubset(set(x.get("supported_parameters") or []))]
        if not compatible:
            raise ValueError(f"no endpoint supports all frozen parameters for {model}")
        max_input = max(Decimal(str(x["pricing"]["prompt"])) * 1_000_000 for x in compatible)
        max_output = max(Decimal(str(x["pricing"]["completion"])) * 1_000_000 for x in compatible)
        frozen = manifest["models"][model]["snapshot_rates_usd_per_million"]
        if max_input > Decimal(str(frozen["input"])) or max_output > Decimal(str(frozen["output"])):
            raise ValueError(f"fresh endpoint pricing exceeds frozen reservation basis: {model}")
        required = {"temperature", "max_tokens"}
        if model == "openai/gpt-oss-120b":
            required.add("reasoning_effort")
        if not required.issubset(set(saved.get("supported_parameters") or [])):
            raise ValueError(f"required request parameter unsupported: {model}")
    return meta, available


def validate_approval(approval_path: Path, runner_path: Path, metadata_path: Path):
    approval = json.loads(approval_path.read_text(encoding="utf-8"))
    runner_sha = sha256_bytes(runner_path.read_bytes())
    expected = {
        "approved": True,
        "plan_sha256": PLAN_SHA256,
        "manifest_sha256": MANIFEST_SHA256,
        "runner_sha256": runner_sha,
        "metadata_sha256": sha256_bytes(metadata_path.read_bytes()),
        "maximum_http_submissions": MAX_REQUESTS,
        "automatic_retries": 0,
        "total_reservation_cap_usd": TOTAL_CAP_USD,
        "total_actual_spend_cap_usd": TOTAL_CAP_USD,
        "per_model_reservation_caps_usd": MODEL_CAPS,
        "per_model_actual_spend_caps_usd": MODEL_CAPS,
        "maximum_unique_request_claims": MAX_REQUESTS,
        "max_in_flight": 1,
        "minimum_seconds_between_requests": 1,
        "model_configs": json.loads((PACKAGE / "FINAL_EXECUTION_MANIFEST.json").read_text(encoding="utf-8"))["models"],
    }
    for key, value in expected.items():
        if approval.get(key) != value:
            raise ValueError(f"approval mismatch: {key}")
    return approval


def _append_jsonl(path: Path, row):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def run_live(approval_path: Path, metadata_path: Path):
    info = validate_inputs()
    manifest = json.loads((PACKAGE / "FINAL_EXECUTION_MANIFEST.json").read_text(encoding="utf-8"))
    meta, available = validate_fresh_metadata(metadata_path, manifest)
    validate_approval(approval_path, Path(__file__), metadata_path)
    records = manifest["request_records"]
    unique = {r["request_sha256"]: r for r in read_jsonl(EXP / "unique_requests.jsonl")}
    reserves = {r["request_hash"]: Decimal(str(r["reserve_usd"])) for r in records}
    dispatch_rows = [{"request_hash": h, "model": unique[h]["model"], "request": unique[h]["request"],
                      "reserve_usd": reserves[h], "metadata": _metadata_for_row(unique[h])} for h in sorted(unique)]
    ledger_path = EXP / "live_execution_v2" / "attempt_ledger.sqlite3"
    raw_path = ledger_path.parent / "raw_responses.jsonl"
    errors_path = ledger_path.parent / "provider_errors.jsonl"
    control = AtomicDispatchControl(
        ledger_path, TOTAL_CAP_USD, manifest_sha256=MANIFEST_SHA256,
        manifest_requests=dispatch_rows, max_requests=MAX_REQUESTS,
        reservation_cap_usd=TOTAL_CAP_USD, actual_spend_cap_usd=TOTAL_CAP_USD,
        per_model_reservation_caps=manifest["per_model_reservation_caps_usd"],
        per_model_actual_spend_caps=manifest["per_model_actual_spend_caps_usd"],
        max_in_flight=manifest["max_in_flight"],
        minimum_seconds_between_requests=manifest["minimum_seconds_between_requests"])
    # Any saved raw response without matching COMPLETED state, or completed DB
    # state without its durable raw response, is an integrity stop.
    saved = read_jsonl(raw_path) if raw_path.exists() else []
    saved_hashes = [r["request_sha256"] for r in saved]
    if len(saved_hashes) != len(set(saved_hashes)):
        raise RuntimeError("duplicate raw response hash in expansion output")
    raw_set = set(saved_hashes)
    snap = control.snapshot()
    c = control._connect()
    try:
        db = {r["request_hash"]: r["status"] for r in c.execute("SELECT request_hash,status FROM requests")}
    finally:
        c.close()
    if any(status == "COMPLETED" and h not in raw_set for h, status in db.items()):
        raise RuntimeError("completed request missing durable raw response")
    if any(h in raw_set and db.get(h) != "COMPLETED" for h in raw_set):
        raise RuntimeError("raw response exists without completed accounting; preserve as uncertain and stop")
    from implementation.expansion_p0.monitor_runner import live_monitor_transport
    transports = {}
    last_submit = None
    for i, request_hash in enumerate(sorted(unique), 1):
        status = db.get(request_hash)
        if status == "COMPLETED":
            continue
        if status in {"SUBMITTING", "UNCERTAIN"}:
            raise RuntimeError(f"request {request_hash} is {status}; no automatic retry")
        row = unique[request_hash]
        model = row["model"]
        if model not in transports:
            transports[model] = live_monitor_transport(model=model, provider="openrouter", timeout=120)
        if last_submit is not None:
            time.sleep(1)
        record = next(x for x in records if x["request_hash"] == request_hash)
        response_saved = []
        def persist(response):
            # Raw provider response contains no credentials; evaluator labels
            # are saved beside it, never inserted into the prompt.
            item = {"request_sha256": request_hash, "model": model,
                    "metadata": record["metadata"], "raw": response}
            _append_jsonl(raw_path, item)
            response_saved.append(response)
        queue_deadline = time.monotonic() + 180
        try:
            while True:
                try:
                    ok, state, response = control.submit_once(
                        request_hash, model, reserves[request_hash], row["request"], transports[model], persist)
                    break
                except AdmissionError as exc:
                    if str(exc) not in {"global in-flight slot occupied", "global pacing interval not elapsed"}:
                        raise
                    snap = control.snapshot()
                    if "UNCERTAIN" in snap["requests_by_status"] or time.monotonic() >= queue_deadline:
                        raise RuntimeError("global dispatch gate remained unavailable; stopped without a provider retry") from exc
                    time.sleep(0.05)
        except Exception as exc:
            key = os.environ.get("OPENROUTER_API_KEY", "")
            message = str(exc)[:500]
            if key:
                message = message.replace(key, "[REDACTED]")
            _append_jsonl(errors_path, {"request_sha256": request_hash, "model": model,
                                       "error_type": type(exc).__name__, "error": message,
                                       "no_retry": True})
            raise
        if not ok:
            if state in {"completed"} and request_hash in raw_set:
                continue
            raise RuntimeError(f"dispatch refused request {request_hash}: {state}")
        last_submit = time.monotonic()
        raw = response or (response_saved[0] if response_saved else {})
        content = (((raw.get("choices") or [{}])[0].get("message") or {}).get("content") or "")
        try:
            parsed = json.loads(content)
            valid = type(parsed.get("suspicious")) is bool and isinstance(parsed.get("reason"), str)
        except Exception:
            parsed, valid = {}, False
        _append_jsonl(ledger_path.parent / "judgments.jsonl", {
            **_metadata_for_row(row), "model": model, "view": row["view"],
            "request_sha256": request_hash, "available": True, "valid": valid,
            "verdict": parsed.get("suspicious") if valid else None,
            "reason": parsed.get("reason") if valid else None, "usage": raw.get("usage") or {},
        })
        if raw.get("_openrouter_metadata", {}).get("status_code") in (429, 500, 502, 503, 504):
            raise RuntimeError("provider returned a stop-status; no retry")
    for transport in transports.values():
        close = getattr(transport, "close", None)
        if callable(close):
            close()
    return {**info, "ledger": str(ledger_path), "raw_responses": str(raw_path),
            "available_credit_usd_at_preflight": str(available), "snapshot": control.snapshot()}


def main(argv=None):
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--execute", action="store_true")
    parser.add_argument("--approval", type=Path)
    parser.add_argument("--metadata", type=Path)
    args = parser.parse_args(argv)
    if args.validate_only:
        print(json.dumps(validate_inputs(), indent=2))
        return 0
    if not args.approval or not args.metadata:
        parser.error("--execute requires --approval and a fresh metadata-only --metadata snapshot")
    print(json.dumps(run_live(args.approval, args.metadata), indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"STOP: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(2)
