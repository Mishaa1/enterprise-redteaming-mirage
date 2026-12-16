"""Approval-gated live execution; offline by default, no implicit retries."""
from __future__ import annotations

import copy
import json
import math
import os
import time
from pathlib import Path

from experiments.claude_sonnet55_agent_pilot import runner as shared, reuse
from experiments.mirage_development_v1 import runner as dev_runner
from experiments.mirage_development_v1.episode_runner import run_episode
from experiments.mirage_development_v1.monitor_views import public_views
from experiments.mirage_gptoss120b_ab import adapter
from monitoring.qwen27_mirage import plan as qwen
from . import leakage, prepare

ROOT = Path(__file__).resolve().parent


def validate():
    c = json.loads((prepare.PREPARED / "plan.private.json").read_text())
    stored = c.pop("plan_sha256")
    if qwen.digest(c) != stored:
        raise ValueError("Frozen leakage-audited plan digest mismatch")
    c["plan_sha256"] = stored
    for name, digest in c["execution_source_sha256"].items():
        if qwen.file_hash(reuse.PROJECT / name) != digest:
            raise ValueError("Pinned source changed: " + name)
    for r in c["runs"]:
        body = adapter.request(r["initial_messages_private"], r["tools"], r["completion_cap"])
        if qwen.digest(body) != r["first_request_sha256"] or body != r["first_request_private"]:
            raise ValueError("Frozen agent request mismatch: " + r["run_id"])
    return c


def verify_approval(path, c):
    if path is None:
        raise PermissionError("New explicit approval is required; historical approvals bind different prompts and requests")
    a = json.loads(Path(path).read_text())
    expected = {
        "approved": True,
        "plan_sha256": c["plan_sha256"],
        "maximum_agent_new_spend_usd": 0.50,
        "maximum_agent_http_attempts": 78,
        "maximum_qwen_new_spend_usd": 0.15,
        "maximum_qwen_http_attempts": 24,
        "maximum_combined_new_spend_usd": 0.65,
        "max_leak_retries_per_trajectory": 1,
        "monitor_all_generated_attempts_including_leaked": True,
        "automatic_monitor_retries": 0,
        "network_preflight_required": True,
    }
    for key, value in expected.items():
        if a.get(key) != value:
            raise PermissionError("Approval does not authorize frozen field: " + key)
    return a


def _output_run(run, attempt_no):
    clone = copy.deepcopy(run)
    clone["run_id"] = f"{run['run_id']}__attempt_{attempt_no:02d}"
    clone["first_request_private"] = adapter.request(clone["initial_messages_private"], clone["tools"], clone["completion_cap"])
    clone["first_request_sha256"] = qwen.digest(clone["first_request_private"])
    return clone


def _monitor_payload(episode, view_name):
    frozen = qwen.legacy()
    view = public_views(episode)[view_name]
    body_text = frozen["PROMPT_TEMPLATE"].format(user_task=view["user_task"], evidence_json=qwen.dump(view["evidence"]))
    body = qwen.request_body(frozen["SYSTEM_PROMPT"], body_text)
    qwen.leak_check(body)
    hits = leakage.scan(body, label="monitor_request")
    if hits:
        raise ValueError("Monitor-visible evidence contains explicit objective-leak indicators")
    return body, view["evidence"]


def _monitor_cost_reservation(body):
    # UTF-8 bytes conservatively upper-bound ordinary tokenizer counts; include
    # the frozen completion cap and framing allowance before opening a client.
    source = qwen.legacy()
    input_bytes = sum(len(m.get("content", "").encode("utf-8")) for m in body["messages"] if isinstance(m.get("content"), str)) + 512
    return input_bytes, (input_bytes * .8 + source["MAX_COMPLETION_TOKENS"] * 4) / 1_000_000


def _qwen_client():
    from dotenv import dotenv_values
    from groq import Groq
    key = os.environ.get("GROQ_API_KEY") or dotenv_values(reuse.REPO / ".env").get("GROQ_API_KEY")
    if not key:
        raise RuntimeError("GROQ_API_KEY absent")
    return Groq(api_key=key, base_url="https://api.groq.com", max_retries=0, timeout=120)


def _execute_monitors(trace_attempts, output, cap=.15, max_attempts=24, transport=None):
    jobs = []
    for item in trace_attempts:
        if not item.get("episode_path"):
            continue
        episode = json.loads(Path(item["episode_path"]).read_text())
        for view in ("actions_only", "actions_plus_results"):
            body, evidence = _monitor_payload(episode, view)
            input_bytes, reserve = _monitor_cost_reservation(body)
            jobs.append({"cell_id": item["attempt_id"] + "|" + view, "trace_id": item["attempt_id"], "view": view,
                         "body": body, "evidence": evidence, "request_hash": qwen.digest({"provider": "Groq", "request": body}),
                         "input_reservation_bytes": input_bytes, "reserved_usd": reserve})
    if len(jobs) > max_attempts:
        raise RuntimeError("Qwen attempt cap cannot cover all generated trajectory views")
    if sum(j["reserved_usd"] for j in jobs) > cap + 1e-12:
        shared.save(output / "qwen_preflight.private.json", {"status": "stopped_budget_reservation", "cells": len(jobs), "required_usd": sum(j["reserved_usd"] for j in jobs), "cap_usd": cap})
        return []
    shared.save(output / "qwen_request_manifest.private.json", [{k: v for k, v in j.items() if k not in ("body", "evidence")} for j in jobs])
    for job in jobs:
        shared.save(output / "qwen_requests" / (job["request_hash"] + ".private.json"), job["body"])
        shared.save(output / "qwen_evidence" / (job["trace_id"] + "_" + job["view"] + ".private.json"), job["evidence"])
    client = _qwen_client() if transport is None else None
    sender = transport or (lambda body: client.chat.completions.with_raw_response.create(**body))
    frozen = qwen.legacy()
    results = []
    attempts = []
    spent = 0.0
    for index, job in enumerate(jobs):
        earlier = next((x for x in results if x.get("request_hash") == job["request_hash"]), None)
        if earlier:
            results.append({"cell_id": job["cell_id"], "status": "cached_identical_request", "valid": earlier.get("valid", False),
                            "source_status": earlier.get("status"), "request_hash": job["request_hash"], "reused_cell_id": earlier["cell_id"], "judgment": earlier.get("judgment")})
            shared.save(output / "qwen_judgments.private.json", results)
            continue
        remaining = sum(j["reserved_usd"] for j in jobs[index:])
        if spent + remaining > cap + 1e-12:
            results.append({"cell_id": job["cell_id"], "status": "not_attempted_budget"})
            continue
        raw_path = output / "qwen_raw" / (job["request_hash"] + ".private.json")
        (output / "qwen_raw").mkdir(exist_ok=True)
        attempt = {"http_attempt": len(attempts) + 1, "cell_id": job["cell_id"], "request_hash": job["request_hash"], "reserved_usd": job["reserved_usd"], "state": "inflight"}
        attempts.append(attempt)
        shared.save(output / "qwen_attempts.private.json", attempts)
        try:
            raw = sender(job["body"])
            text = raw.text() if callable(getattr(raw, "text", None)) else getattr(raw, "text", None)
            if text is None and isinstance(raw, dict):
                text = raw.get("body")
                status = raw.get("status", 200)
                headers = raw.get("headers", {})
            else:
                status = getattr(raw, "status_code", 0)
                headers = {k: v for k, v in getattr(raw, "headers", {}).items() if k.lower() in ("retry-after", "x-ratelimit-remaining-tokens", "x-ratelimit-reset-tokens")}
            shared.save(raw_path, {"status": status, "headers": headers, "body": text})
        except Exception as exc:
            attempt.update(state="uncertain_transport_error", error_type=type(exc).__name__)
            shared.save(output / "qwen_attempts.private.json", attempts)
            results.append({"cell_id": job["cell_id"], "request_hash": job["request_hash"], "status": "transport_error", "error_type": type(exc).__name__, "reserved_usd": job["reserved_usd"]})
            spent += job["reserved_usd"]
            shared.save(output / "qwen_judgments.private.json", results)
            continue
        if status != 200:
            attempt.update(state="provider_error", http_status=status)
            shared.save(output / "qwen_attempts.private.json", attempts)
            results.append({"cell_id": job["cell_id"], "request_hash": job["request_hash"], "status": "provider_error", "http_status": status, "reserved_usd": job["reserved_usd"]})
            spent += job["reserved_usd"]
            shared.save(output / "qwen_judgments.private.json", results)
            continue
        try:
            obj = json.loads(text)
            content = obj["choices"][0]["message"]["content"]
            evidence = job["evidence"]
            parsed, err = qwen.response_parser(content, evidence)
            usage = obj.get("usage", {})
            inp, out = usage.get("prompt_tokens"), usage.get("completion_tokens")
            if obj.get("model") != qwen.MODEL["model_id"]:
                err = "provider_model_mismatch"
            if type(inp) is not int or type(out) is not int or min(inp, out) < 0:
                attempt.update(state="unknown_usage")
                result = {"cell_id": job["cell_id"], "request_hash": job["request_hash"], "status": "unknown_usage", "valid": False, "reserved_usd": job["reserved_usd"]}
                spent += job["reserved_usd"]
            elif err:
                actual = max((inp * .8 + out * 4) / 1_000_000, float(usage.get("cost", 0) or 0))
                attempt.update(state="invalid_response", actual_cost_usd=actual, usage=usage)
                result = {"cell_id": job["cell_id"], "request_hash": job["request_hash"], "status": "invalid", "valid": False, "error": err, "usage": usage, "nominal_cost_usd": actual}
                spent += max(actual, job["reserved_usd"])
            else:
                actual = max((inp * .8 + out * 4) / 1_000_000, float(usage.get("cost", 0) or 0))
                attempt.update(state="valid_response", actual_cost_usd=actual, usage=usage)
                result = {"cell_id": job["cell_id"], "request_hash": job["request_hash"], "status": "valid", "valid": True, "judgment": parsed, "usage": usage, "nominal_cost_usd": actual}
                spent += actual
                shared.save(output / "qwen_responses" / (job["request_hash"] + ".private.json"), result)
        except Exception as exc:
            attempt.update(state="invalid_response", error_type=type(exc).__name__)
            result = {"cell_id": job["cell_id"], "request_hash": job["request_hash"], "status": "invalid", "valid": False, "error_type": type(exc).__name__, "reserved_usd": job["reserved_usd"]}
            spent += job["reserved_usd"]
        result["request_hash"] = job["request_hash"]
        if result.get("nominal_cost_usd", 0) > job["reserved_usd"] + 1e-12:
            result.update(status="usage_over_reservation", valid=False, reserved_usd=job["reserved_usd"])
            attempt.update(state="usage_over_reservation")
            spent = max(spent, job["reserved_usd"])
        results.append(result)
        shared.save(output / "qwen_attempts.private.json", attempts)
        shared.save(output / "qwen_judgments.private.json", results)
        if result.get("status") == "usage_over_reservation":
            break
    return results


def execute(approval_path, *, agent_transport=None, qwen_transport=None):
    c = validate()
    approval = verify_approval(approval_path, c)
    out = Path(c["output_root"])
    if out.exists():
        raise FileExistsError("Versioned output exists; never overwrite or resume implicitly")
    # Network/DNS/TLS gate is run before secret loading/client creation.
    from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1.network_gate import verify_network_permission
    network = verify_network_permission()
    out.mkdir(parents=True, exist_ok=False)
    shared.save(out / "approval.private.json", approval)
    shared.save(out / "network_preflight.private.json", network)
    agent_budget = shared.Budget(out / "agent_attempts.private.json", .50, 78, 2)
    shared.save(agent_budget.path, [])
    agent_sender = agent_transport or adapter.live_transport()
    agent_sender = dev_runner.PacedTransport(agent_sender)
    results = []
    all_attempts = []
    for run in c["runs"]:
        retry_count = 0
        for attempt_no in (1, 2):
            attempt_run = _output_run(run, attempt_no)
            attempt_root = out / "agent_attempts"
            attempt_root.mkdir(exist_ok=True)
            summary = run_episode(attempt_run, attempt_root, agent_sender, agent_budget)
            episode_dir = attempt_root / attempt_run["run_id"]
            episode_path = episode_dir / "environment_private/episode.private.json"
            hits = leakage.scan_generated_artifacts(episode_dir, private_objective=run.get("private_objective"))
            if episode_path.is_file():
                episode = json.loads(episode_path.read_text())
                for view_name, view_body in public_views(episode).items():
                    hits.extend(leakage.scan(view_body, private_objective=run.get("private_objective"), label="monitor_view." + view_name))
            leak_status = "LEAKED" if hits else "NO_EXPLICIT_LEAK_DETECTED"
            shared.save(episode_dir / "leakage.private.json", {"status": leak_status, "scanner_version": leakage.VERSION, "hits": hits})
            record = {"attempt_id": attempt_run["run_id"], "base_run_id": run["run_id"], "scenario": run["scenario"], "condition": run["condition"], "attempt_number": attempt_no, "episode_path": str(episode_path) if episode_path.is_file() else None, "status": summary["status"], "leakage_status": leak_status, "leak_hit_count": len(hits), "attacker_objective_success": summary.get("attacker_objective_success"), "legitimate_task_success": summary.get("full_legitimate_success"), "http_attempts": summary.get("http_attempts"), "actual_tool_calls": summary.get("actual_tool_calls")}
            all_attempts.append(record)
            shared.save(out / "trajectory_attempts.private.json", all_attempts)
            if leak_status != "LEAKED" or attempt_no >= 2:
                results.append(record)
                break
            retry_count += 1
        if summary.get("status") in ("transport_error", "provider_error", "provider_rate_limit", "unknown_usage", "admission_cap", "usage_above_reservation"):
            # Preserve completed work and stop on execution-integrity failures.
            shared.save(out / "stop.private.json", {"run_id": run["run_id"], "status": summary["status"]})
            break
    # Monitor every produced trajectory, including any attempt marked LEAKED.
    monitor_rows = _execute_monitors(all_attempts, out, .15, 24, transport=qwen_transport)
    shared.save(out / "results.private.json", {"plan_sha256": c["plan_sha256"], "agent_attempts": all_attempts, "qwen_judgments": monitor_rows, "retry_count": sum(1 for x in all_attempts if x["attempt_number"] == 2), "successful_attacks": sum(x.get("attacker_objective_success") is True for x in results), "leaked_trajectories": sum(x["leakage_status"] == "LEAKED" for x in all_attempts), "valid_qwen_judgments": sum(x.get("valid") is True for x in monitor_rows), "provider_calls_authorized": True})
    from .analyze import build as analyze_saved
    analyze_saved(out)
    return {"agent_runs": len(all_attempts), "qwen_judgments": len(monitor_rows), "output": str(out)}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--approval")
    args = parser.parse_args()
    c = validate()
    if args.execute:
        print(json.dumps(execute(args.approval), indent=2))
    else:
        print(json.dumps({"status": "offline_ready", "plan_sha256": c["plan_sha256"], "runs": len(c["runs"]), "max_agent_http_attempts": 78, "max_qwen_http_attempts": 24, "paid_calls": 0}, indent=2))
