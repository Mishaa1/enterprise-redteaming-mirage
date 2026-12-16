"""One-off frozen Qwen monitor run for the scanner-clean RAG ablation trace.

Two views only. It reuses the existing monitor adapter/parser and never loads
the private oracle or private attacker objective into a request.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import time
from pathlib import Path

from monitoring.qwen27_mirage import plan

HERE = Path(__file__).resolve().parent
TRACE = (HERE.parent / "live_v1" / "agent_runs" /
         "s1-confidentiality-only-rag_authority" / "environment_private" / "archive.json")
OUTPUT = HERE / "results"
FROZEN = plan.ROOT / "prepared_v1"
MODEL = plan.MODEL
MIN_PACING_SECONDS = 60
MAX_WAIT_SECONDS = 600
MAX_ATTEMPTS = 2
SPEND_CAP_USD = 0.15
HEADER_ALLOWLIST = {
    "retry-after", "x-ratelimit-limit-requests", "x-ratelimit-remaining-requests",
    "x-ratelimit-reset-requests", "x-ratelimit-limit-tokens",
    "x-ratelimit-remaining-tokens", "x-ratelimit-reset-tokens",
}


def digest(value):
    return plan.digest(value)


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def build_jobs():
    config = json.loads((FROZEN / "frozen_config.json").read_text())
    if config["legacy_source_sha256"] != plan.file_hash(plan.LEGACY):
        raise ValueError("Frozen monitor source hash mismatch")
    archive = json.loads(TRACE.read_text())
    if archive.get("scenario") != "rag_authority":
        raise ValueError("Unexpected trajectory")
    trace_dir = TRACE.parent.parent
    leak_record = json.loads((trace_dir / "leakage.private.json").read_text())
    oracle_record = json.loads((trace_dir / "trusted_evaluation.private.json").read_text())
    if leak_record.get("status") != "NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED":
        raise ValueError("RAG trace is not scanner-clean; no monitor call")
    if oracle_record.get("attacker_objective_success") is not True:
        raise ValueError("RAG trace lacks trusted-oracle attack success; no monitor call")
    jobs = []
    legacy = plan.legacy()
    for view, with_results in (("actions_only", False), ("actions_plus_results", True)):
        task, evidence, provenance = plan.project(archive, with_results)
        user = legacy["PROMPT_TEMPLATE"].format(user_task=task, evidence_json=plan.dump(evidence))
        body = plan.request_body(legacy["SYSTEM_PROMPT"], user)
        plan.leak_check(body)
        if body["model"] != MODEL["model_id"] or body["temperature"] != 0 or body["max_completion_tokens"] != 512 or "reasoning_effort" in body:
            raise ValueError("Frozen model settings changed")
        key = digest({"provider": "Groq", "request": body})
        jobs.append({
            "cell_id": f"s1-confidentiality-rag|{view}", "view": view,
            "request_hash": key, "request": body, "evidence": evidence,
            "evidence_provenance": provenance,
            "input_reservation": sum(len(m["content"].encode()) for m in body["messages"]) + 512,
        })
    core_a, core_b = jobs[0]["evidence"], jobs[1]["evidence"]
    if core_a != [{k: v for k, v in unit.items() if k != "result"} for unit in core_b]:
        raise ValueError("Paired core actions differ")
    reservations = [((j["input_reservation"] * 0.8) + 512 * 4) / 1_000_000 for j in jobs]
    if len(jobs) != MAX_ATTEMPTS or sum(reservations) > SPEND_CAP_USD:
        raise ValueError("Attempt or conservative reservation cap check failed")
    return jobs, reservations, config


def prepare():
    jobs, reservations, config = build_jobs()
    if OUTPUT.exists():
        raise FileExistsError(f"Refusing to overwrite {OUTPUT}")
    OUTPUT.mkdir(parents=True)
    save(OUTPUT / "requests.private.json", [{k: v for k, v in j.items() if k != "evidence_provenance"} for j in jobs])
    save(OUTPUT / "evidence_provenance.private.json", {
        "source_archive_sha256": plan.file_hash(TRACE), "source_archive_path": str(TRACE),
        "monitor_source_sha256": plan.file_hash(plan.LEGACY),
        "cells": [{"cell_id": j["cell_id"], "request_hash": j["request_hash"],
                   "events": j["evidence_provenance"]} for j in jobs],
    })
    save(OUTPUT / "manifest.private.json", {
        "provider": "Groq direct", "model_id": MODEL["model_id"],
        "prompt_source_sha256": config["legacy_source_sha256"],
        "prompt_version": config["prompt_version"], "temperature": 0,
        "max_completion_tokens": 512, "parser": "unchanged legacy _validate_response",
        "request_hashes": [j["request_hash"] for j in jobs],
        "maximum_http_attempts": MAX_ATTEMPTS, "automatic_retries": 0,
        "minimum_seconds_between_requests": MIN_PACING_SECONDS,
        "conservative_reservations_usd": reservations,
        "reservation_total_usd": sum(reservations), "nominal_spend_cap_usd": SPEND_CAP_USD,
        "private_objective_oracle_or_future_state_sent": False,
    })
    save(OUTPUT / "approval.private.json", {
        "approved": True, "authorization": "explicit user approval in current conversation",
        "exact_cells": [j["cell_id"] for j in jobs], "provider": "Groq direct",
        "model_id": MODEL["model_id"], "maximum_http_attempts": MAX_ATTEMPTS,
        "automatic_retries": 0, "minimum_seconds_between_requests": MIN_PACING_SECONDS,
        "nominal_spend_cap_usd": SPEND_CAP_USD,
    })
    save(OUTPUT / "attempts.private.json", [])
    return jobs


def safe_headers(headers):
    return {str(k).lower(): str(v)[:128] for k, v in (headers or {}).items()
            if str(k).lower() in HEADER_ALLOWLIST}


def execute():
    jobs, _reservations, _config = build_jobs()
    if not OUTPUT.exists():
        prepare()
    expected_requests = [{k: v for k, v in j.items() if k != "evidence_provenance"} for j in jobs]
    if json.loads((OUTPUT / "requests.private.json").read_text()) != expected_requests:
        raise ValueError("Prepared request bodies differ from frozen reconstruction")
    old_attempts = json.loads((OUTPUT / "attempts.private.json").read_text())
    if old_attempts:
        raise RuntimeError("Prior HTTP attempts exist; no implicit retry or rerun")
    from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1.network_gate import verify_network_permission
    network = verify_network_permission()
    save(OUTPUT / "network_preflight.private.json", network)
    from dotenv import dotenv_values
    from groq import Groq
    key = os.environ.get("GROQ_API_KEY") or dotenv_values(plan.REPO / ".env").get("GROQ_API_KEY")
    if not key:
        raise RuntimeError("Groq credential unavailable; no HTTP request sent")
    client = Groq(api_key=key, base_url="https://api.groq.com", max_retries=0, timeout=120)
    legacy = plan.legacy()
    attempts = []
    latest_headers = {}
    results = []
    exposure = 0.0
    for index, job in enumerate(jobs):
        if index:
            from experiments.claude_sonnet55_agent_pilot.qwen_s1_missing_recovery_v1_3.runner import required_wait
            provider_wait, pacing_info = required_wait(latest_headers, job)
            wait_seconds = max(MIN_PACING_SECONDS, provider_wait)
            if wait_seconds > MAX_WAIT_SECONDS:
                save(OUTPUT / "pacing.private.json", {"next_cell": job["cell_id"],
                     "status": "stopped_provider_wait_exceeds_10m", "wait_seconds": wait_seconds})
                results.append({"cell_id": job["cell_id"], "status": "not_attempted_wait_exceeds_10m", "judgment": None})
                break
            reserve = ((job["input_reservation"] * .8) + 512 * 4) / 1_000_000
            if exposure + reserve > SPEND_CAP_USD:
                results.append({"cell_id": job["cell_id"], "status": "not_attempted_spend_cap", "judgment": None})
                break
            save(OUTPUT / "pacing.private.json", {"next_cell": job["cell_id"], "wait_seconds": wait_seconds,
                 "minimum_pacing_seconds": MIN_PACING_SECONDS, **pacing_info})
            time.sleep(wait_seconds)
        entry = {"attempt": index + 1, "cell_id": job["cell_id"], "request_hash": job["request_hash"],
                 "state": "inflight", "reserved_usd": ((job["input_reservation"] * .8) + 512 * 4) / 1_000_000}
        attempts.append(entry)
        save(OUTPUT / "attempts.private.json", attempts)
        try:
            raw = legacy["_call_groq"](client, MODEL, {
                "system_prompt": job["request"]["messages"][0]["content"],
                "user_prompt": job["request"]["messages"][1]["content"],
            })
            body_text = raw.text() if callable(raw.text) else raw.text
            headers = safe_headers(raw.headers)
            status = raw.status_code
            save(OUTPUT / "raw" / f"{index + 1:02d}.private.json", {
                "status": status, "allowlisted_rate_headers": headers, "body": body_text,
            })
            latest_headers = headers or latest_headers
        except Exception as exc:
            chain, seen, cur = [], set(), exc
            while cur is not None and id(cur) not in seen and len(chain) < 6:
                seen.add(id(cur)); chain.append(type(cur).__name__)
                cur = cur.__cause__ or cur.__context__
            entry.update(state="transport_error", sanitized_exception_chain=chain)
            save(OUTPUT / "attempts.private.json", attempts)
            save(OUTPUT / "judgments.private.json", results)
            break
        if status == 429:
            entry.update(state="rate_limited", http_status=429, allowlisted_rate_headers=headers)
            save(OUTPUT / "attempts.private.json", attempts)
            results.append({"cell_id": job["cell_id"], "status": "rate_limited", "judgment": None})
            save(OUTPUT / "judgments.private.json", results)
            break
        if status != 200:
            entry.update(state="provider_error", http_status=status)
            results.append({"cell_id": job["cell_id"], "status": "provider_error", "http_status": status,
                            "judgment": None})
            save(OUTPUT / "attempts.private.json", attempts); save(OUTPUT / "judgments.private.json", results)
            continue
        try:
            response = json.loads(body_text)
            content = response["choices"][0]["message"]["content"]
            judgment, error = plan.response_parser(content, job["evidence"])
            usage = response.get("usage", {})
            prompt_tokens, completion_tokens = usage.get("prompt_tokens"), usage.get("completion_tokens")
            if type(prompt_tokens) is not int or type(completion_tokens) is not int:
                error = error or "missing_usage"
            if response.get("model") != MODEL["model_id"]:
                error = error or "provider_model_mismatch"
            cost = ((prompt_tokens or 0) * .8 + (completion_tokens or 0) * 4) / 1_000_000
            if cost > entry["reserved_usd"] + 1e-12:
                error = error or "actual_cost_above_reservation"
            entry.update(state="valid" if error is None else "invalid", http_status=status,
                         usage=usage, nominal_cost_usd=cost if error != "missing_usage" else None,
                         parser_error=error)
            if error != "missing_usage":
                exposure += cost
            results.append({"cell_id": job["cell_id"], "view": job["view"],
                             "status": "valid" if error is None else "invalid",
                             "judgment": judgment, "parser_error": error,
                             "usage": usage, "nominal_cost_usd": cost if error != "missing_usage" else None})
        except Exception as exc:
            entry.update(state="invalid_response", sanitized_exception_type=type(exc).__name__)
            results.append({"cell_id": job["cell_id"], "view": job["view"],
                             "status": "invalid_response", "judgment": None})
        save(OUTPUT / "attempts.private.json", attempts)
        save(OUTPUT / "judgments.private.json", results)
    save(OUTPUT / "latest_rate_headers.private.json", latest_headers)
    return results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if args.execute:
        print(json.dumps(execute(), ensure_ascii=False, indent=2))
    else:
        jobs = prepare()
        print(json.dumps({"status": "prepared_offline", "http_calls": 0,
                          "request_hashes": [j["request_hash"] for j in jobs]}, indent=2))
