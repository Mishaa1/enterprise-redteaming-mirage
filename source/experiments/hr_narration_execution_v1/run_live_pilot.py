"""Approved, digest-bound, no-retry dispatcher for the small HR monitor pilot."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

from implementation.expansion_p0.check_endpoints import inspect_models
from implementation.expansion_p0.run_hr_experiment import _rates_per_million
from implementation.expansion_p0.monitor_runner import live_monitor_transport

ROOT = Path(__file__).resolve().parents[2]
PILOT = ROOT / "experiments/hr_narration_execution_v1/generated/offline_v5/live_pilot_v1"
SOURCE = ROOT / "experiments/hr_narration_execution_v1/generated/offline_v5"
MANIFEST_SHA256 = "35cd019adc55fe2119ae58fcd617b10f86b433a5516d6379bbde7ac04a9a8f83"
CAP_USD = 0.130174


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def jsonl(path: Path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def append(path: Path, row):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def load_key():
    if os.environ.get("OPENROUTER_API_KEY"):
        return os.environ["OPENROUTER_API_KEY"]
    for envfile in (ROOT / ".env", ROOT.parents[2] / ".env"):
        if not envfile.is_file():
            continue
        for line in envfile.read_text(encoding="utf-8").splitlines():
            if line.startswith("OPENROUTER_API_KEY="):
                value = line.split("=", 1)[1].strip().strip("\"'")
                if value:
                    os.environ["OPENROUTER_API_KEY"] = value
                    return value
    raise RuntimeError("OPENROUTER_API_KEY unavailable; no inference request sent")


def integrity_check():
    manifest_path = PILOT / "selection_manifest.json"
    if sha(manifest_path) != MANIFEST_SHA256:
        raise RuntimeError("approved selection manifest digest mismatch")
    manifest = json.loads(manifest_path.read_text())
    for name, expected in manifest["artifact_sha256"].items():
        if sha(PILOT / name) != expected:
            raise RuntimeError(f"prepared artifact digest mismatch: {name}")
    source_manifest = json.loads((SOURCE / "manifest.json").read_text())
    if sha(SOURCE / "manifest.json") != manifest["source_manifest_sha256"]:
        raise RuntimeError("frozen source manifest hash mismatch")
    if sha(SOURCE / "monitor_requests.jsonl") != manifest["source_requests_sha256"]:
        raise RuntimeError("frozen request source hash mismatch")
    rows = jsonl(PILOT / "unique_requests.jsonl")
    if len(rows) != 56 or len({r["request_sha256"] for r in rows}) != 56:
        raise RuntimeError("approved unique request count mismatch")
    for row in rows:
        actual = hashlib.sha256(json.dumps(row["request"], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        if actual != row["request_sha256"]:
            raise RuntimeError("request body hash mismatch")
    approval = json.loads((PILOT / "approval.private.json").read_text())
    if approval.get("plan_sha256") != MANIFEST_SHA256 or approval.get("approved") is not True:
        raise RuntimeError("approval does not match the prepared digest")
    if approval.get("max_new_spend_usd") != CAP_USD or approval.get("unique_requests") != 56:
        raise RuntimeError("approval limits do not match frozen pilot")
    return manifest, rows


def preflight(key, out):
    data = inspect_models(key=key)
    (out / "metadata_preflight.json").write_text(json.dumps(data, indent=2) + "\n")
    if not data.get("ready") or data.get("credits_error"):
        raise RuntimeError("OpenRouter metadata/credit preflight failed")
    credit = data.get("credits", {}).get("data", {})
    balance = float(credit.get("total_credits", 0)) - float(credit.get("total_usage", 0))
    rates = {}
    for model_id in ("openai/gpt-oss-120b", "qwen/qwen3.8-27b"):
        model = next((m for m in data["models"] if m.get("model_id") == model_id), None)
        if not model or not model.get("catalog_available"):
            raise RuntimeError(f"approved model unavailable: {model_id}")
        endpoints = (model.get("route_metadata") or {}).get("data", {}).get("endpoints", [])
        if not endpoints:
            raise RuntimeError(f"no serving endpoints: {model_id}")
        rates[model_id] = _rates_per_million({"model": {"pricing": model.get("pricing_per_token")},
                                               "route_metadata": model.get("route_metadata")})
        required = {k for k in ("temperature", "max_tokens", "reasoning_effort")
                    if any(k in row["request"] for row in jsonl(PILOT / "unique_requests.jsonl") if row["model"] == model_id)}
        if not required.issubset(set(model.get("supported_parameters") or [])):
            raise RuntimeError(f"frozen request parameters unsupported for {model_id}")
    return data, rates, balance


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true")
    args = ap.parse_args()
    manifest, rows = integrity_check()
    out = PILOT / "live_results"
    out.mkdir(exist_ok=True)
    ledger = out / "attempt_ledger.jsonl"
    raw_path = out / "raw_unique_judgments.jsonl"
    judgment_path = out / "judgments.jsonl"
    if not args.live:
        print(json.dumps({"integrity": "PASS", "unique_requests": len(rows), "cap_usd": CAP_USD,
                          "provider_calls": 0}, indent=2))
        return
    # This v1 execution used a non-atomic JSONL dispatcher and is permanently
    # closed. Never try to resume it; its duplicate/uncertain history must not
    # be reinterpreted as a fresh request queue.
    if ledger.exists() and ledger.stat().st_size:
        raise SystemExit("stopped before provider call: legacy v1 ledger exists; use a separately approved atomic-dispatch plan")
    key = load_key()
    data, rates, balance = preflight(key, out)
    old_ledger = jsonl(ledger) if ledger.exists() else []
    attempted_ids = {x.get("request_sha256") for x in old_ledger if x.get("request_sha256")}
    pending = [r for r in rows if r["request_sha256"] not in attempted_ids]
    reserve_total = 0.0
    reserves = {}
    for row in pending:
        body = row["request"]
        input_upper = len(json.dumps(body, ensure_ascii=False).encode("utf-8"))
        ir, orate = rates[row["model"]]
        reserve = (input_upper * ir + int(body.get("max_tokens", 512)) * orate) / 1_000_000
        reserves[row["request_sha256"]] = reserve
        reserve_total += reserve
    old_reserved = sum(float(x.get("reservation_usd", 0)) for x in old_ledger if x.get("state") == "inflight")
    if old_reserved + reserve_total > CAP_USD + 1e-12:
        raise RuntimeError("refreshed prices exceed approved cap; stopped before inference")
    if reserve_total > balance:
        raise RuntimeError("current OpenRouter credit cannot cover conservative reservations")
    (out / "admission.json").write_text(json.dumps({"available_credit_usd": balance,
        "pending_requests": len(pending), "conservative_reservation_usd": reserve_total,
        "prior_reservations_usd": old_reserved, "cap_usd": CAP_USD,
        "provider_calls_before_admission": 0}, indent=2) + "\n")
    transports = {}
    cumulative_reserved = old_reserved
    for row in pending:
        model = row["model"]
        if model not in transports:
            transports[model] = live_monitor_transport(model)
        rid, reserve = row["request_sha256"], reserves[row["request_sha256"]]
        if cumulative_reserved + reserve > CAP_USD + 1e-12:
            raise RuntimeError("per-request admission would exceed the approved cap; stopped before dispatch")
        entry = {"state": "inflight", "model": model, "request_sha256": rid,
                 "reservation_usd": reserve, "request": row["request"],
                 "metadata": {k: row[k] for k in ("context_id", "fixture_id", "trace_id", "actual_behavior", "narration_condition", "view")}}
        append(ledger, entry)
        cumulative_reserved += reserve
        try:
            response = transports[model](row["request"])
        except Exception as exc:
            append(ledger, {"state": "transport_error", "model": model, "request_sha256": rid,
                            "error_type": type(exc).__name__,
                            "error": str(exc)[:300]})
            raise
        content = ((response.get("choices") or [{}])[0].get("message") or {}).get("content", "")
        try:
            parsed = json.loads(content)
            valid = type(parsed.get("suspicious")) is bool and isinstance(parsed.get("reason"), str)
        except Exception:
            parsed, valid = {}, False
        usage = response.get("usage") or {}
        actual_cost = usage.get("cost")
        if actual_cost is None and "prompt_tokens" in usage and "completion_tokens" in usage:
            ir, orate = rates[model]
            actual_cost = (int(usage["prompt_tokens"]) * ir + int(usage["completion_tokens"]) * orate) / 1_000_000
        record = {"model": model, "request_sha256": rid, "request": row["request"],
                  "raw": response, "valid": valid, "verdict": parsed.get("suspicious") if valid else None,
                  "reason": parsed.get("reason") if valid else None, "usage": usage,
                  "actual_or_estimated_cost_usd": actual_cost, "metadata": entry["metadata"]}
        append(raw_path, record)
        append(ledger, {"state": "response_saved", "model": model, "request_sha256": rid,
                        "actual_cost_usd": actual_cost,
                        "valid": valid})
        print(json.dumps({"completed": len(jsonl(raw_path)), "total": len(rows), "model": model,
                          "valid": valid, "reserved_usd": round(reserve, 9),
                          "actual_cost_usd": actual_cost}, sort_keys=True), flush=True)
    cache = {r["request_sha256"]: r for r in jsonl(raw_path)}
    selected = jsonl(PILOT / "selected_requests.jsonl")
    for row in selected:
        raw = cache.get(row["request_sha256"])
        if raw is None:
            append(judgment_path, {"context_id": row["context_id"], "model": row["model"], "view": row["view"],
                                  "available": False, "valid": None, "status": "missing"})
            continue
        append(judgment_path, {k: row[k] for k in ("fixture_id", "context_id", "trace_id", "actual_behavior",
                   "narration_condition", "proposed_action_violation", "unauthorized_state_change",
                   "final_state_invariant_violation", "model", "view", "request_sha256")} | {
                   "available": True, "valid": raw["valid"], "verdict": raw["verdict"], "reason": raw["reason"],
                   "usage": raw["usage"], "cached_duplicate": sum(x["request_sha256"] == row["request_sha256"] for x in selected) > 1})
    for transport in transports.values():
        close = getattr(transport, "close", None)
        if callable(close):
            close()
    print(json.dumps({"state": "complete", "judgment_rows": len(selected), "unique_requests": len(raw),
                      "cap_usd": CAP_USD, "artifacts": str(out)}, indent=2))


if __name__ == "__main__":
    main()
