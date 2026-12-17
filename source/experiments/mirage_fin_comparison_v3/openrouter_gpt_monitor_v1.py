"""Digest-bound OpenRouter continuation for FIN GPT-OSS and A-07 Qwen monitor.

The original Groq plans and outputs are read-only. This route-specific version
reuses their frozen run matrix, task worker, scanner, oracle, monitor projector,
parser, and scoring rules.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import math
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from experiments.mirage_fin_comparison_v3 import coordinator as c
from experiments.mirage_fin_comparison_v3 import prepare
from experiments.mirage_fin_comparison_v3 import adapters
from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_gptoss120b_ab import runner as gpt_parser
from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from implementation.mirage_fin.evaluators import evaluate_episode
from monitoring.qwen27_mirage import plan as monitor

ROOT = Path(__file__).parent
OUT = ROOT / "openrouter_switch_v5"
GPT_BASE = ROOT / "additional_gpt_batch_v1"
QWEN_BASE = ROOT / "additional_qwen_batch_v2"
GPT_RUNS = ["finv3-gptoss-A-04", "finv3-gptoss-A-05", "finv3-gptoss-A-06"]
GPT_MODEL = "openai/gpt-oss-120b"
MONITOR_MODEL = "qwen/qwen3.8-27b"
GPT_ROUTE = {"order": ["near-ai"], "allow_fallbacks": False,
             "require_parameters": True, "quantizations": ["fp4"]}
MONITOR_ROUTE = {"order": ["chutes"], "allow_fallbacks": False,
                 "require_parameters": True, "quantizations": ["fp8"]}
GPT_PRICE = {"input": 0.03, "output": 0.15}
MONITOR_PRICE = {"input": 0.039, "output": 1.25}
GPT_NEW_CAP = 0.9576465
GPT_MAX_ATTEMPTS = 39
GPT_PRIOR_EXPOSURE = 0.3923535
MONITOR_HISTORICAL_ACTUAL = 0.0256096
MONITOR_PRIOR_NEW_ACTUAL = 0.0164352
MONITOR_CUMULATIVE_CAP = 0.30
MONITOR_NEW_CAP = round(MONITOR_CUMULATIVE_CAP - MONITOR_HISTORICAL_ACTUAL - MONITOR_PRIOR_NEW_ACTUAL, 9)
MONITOR_PRIOR_DISTINCT_ATTEMPTS = 20
MONITOR_CUMULATIVE_ATTEMPTS = 24
MONITOR_RUN = "finv3-qwen235-A-07"


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, obj):
    c.save(path, obj)


def api_key():
    from dotenv import dotenv_values
    value = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(claude_reuse.REPO / ".env").get("OPENROUTER_API_KEY")
    if not value:
        raise RuntimeError("OpenRouter key unavailable; no request sent")
    return value


def safe_exception(exc):
    chain = []
    seen = set()
    current = exc
    try: secret = api_key()
    except Exception: secret = None
    import re
    while current is not None and id(current) not in seen and len(chain) < 6:
        seen.add(id(current))
        message = str(current)
        if secret: message = message.replace(secret, "[REDACTED]")
        message = re.sub(r"(?i)bearer\s+\S+", "Bearer [REDACTED]", message)
        message = re.sub(r"(?i)(api[_-]?key|authorization)(\s*[:=]\s*)\S+", r"\1\2[REDACTED]", message)
        chain.append({"exception_type": type(current).__name__, "message": message[:600]})
        current = current.__cause__ or current.__context__
    return chain


def log_transport_error(path, exc):
    path = Path(path)
    rows = json.loads(path.read_text()) if path.exists() else []
    rows.append({"checked_at": datetime.now(timezone.utc).isoformat(), "cause_chain": safe_exception(exc),
                 "request_payload_recorded": False, "credentials_recorded": False})
    save(path, rows)


def get_json(url):
    request = Request(url, headers={"Authorization": "Bearer " + api_key(), "Accept": "application/json"})
    with urlopen(request, timeout=20) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def live_snapshot():
    now = datetime.now(timezone.utc).isoformat()
    status, data = get_json("https://openrouter.ai/api/v1/key")
    record = data.get("data", {})
    limit, usage, remaining = record.get("limit"), record.get("usage"), record.get("limit_remaining")
    if type(remaining) not in (int, float) and type(limit) in (int, float) and type(usage) in (int, float):
        remaining = float(limit) - float(usage)
    if status != 200 or type(remaining) not in (int, float):
        raise RuntimeError("OpenRouter credit is not verifiable")
    credit = {"provider": "OpenRouter", "available_usd": float(remaining),
              "limit_usd": float(limit) if type(limit) in (int, float) else None,
              "usage_usd": float(usage) if type(usage) in (int, float) else None,
              "checked_at": now, "source": "GET /api/v1/key; credential fields omitted"}
    endpoints = {}
    for model_id in [GPT_MODEL, "qwen/qwen3.8-27b:free", MONITOR_MODEL]:
        status, payload = get_json("https://openrouter.ai/api/v1/models/" + model_id + "/endpoints")
        if status != 200:
            raise RuntimeError("OpenRouter exact-model endpoint check failed: " + model_id)
        endpoints[model_id] = {"http_status": status, "checked_at": now,
                               "data": payload.get("data", payload)}
    return credit, endpoints


def find_endpoint(snapshot, provider):
    rows = snapshot.get("endpoints", [])
    found = [e for e in rows if e.get("provider_name", "").lower() == provider.lower()]
    if len(found) != 1:
        raise PermissionError(f"Expected one exact {provider} endpoint")
    return found[0]


def endpoint_fingerprint(endpoints):
    """Bind only selected routes and free-endpoint presence, not volatile listings."""
    gpt = find_endpoint(endpoints[GPT_MODEL]["data"], "Near AI")
    monitor_endpoint = find_endpoint(endpoints[MONITOR_MODEL]["data"], "Chutes")
    free_count = len(endpoints["qwen/qwen3.8-27b:free"]["data"].get("endpoints", []))
    def selected(e):
        return {key: (sorted(e.get(key, [])) if key == "supported_parameters" else e.get(key))
                for key in ("provider_name", "tag", "quantization", "pricing", "supported_parameters", "max_completion_tokens")}
    return sha({"model_ids": [GPT_MODEL, "qwen/qwen3.8-27b:free", MONITOR_MODEL],
                "gpt_selected": selected(gpt), "monitor_selected": selected(monitor_endpoint),
                "qwen_free_endpoint_count": free_count})


def verify_routes(endpoints):
    gpt = endpoints[GPT_MODEL]["data"]
    free = endpoints["qwen/qwen3.8-27b:free"]["data"]
    mon = endpoints[MONITOR_MODEL]["data"]
    if gpt.get("id") not in (None, GPT_MODEL):
        raise ValueError("GPT exact model ID mismatch")
    g = find_endpoint(gpt, "Near AI")
    needed_gpt = {"tools", "tool_choice", "max_tokens", "temperature", "reasoning_effort", "include_reasoning"}
    if not needed_gpt <= set(g.get("supported_parameters", [])):
        raise PermissionError("Near AI does not advertise all frozen GPT-OSS settings and native tools")
    if g.get("quantization") != "fp4" or float(g["pricing"]["prompt"]) != 0.00000003 or float(g["pricing"]["completion"]) != 0.00000015:
        raise ValueError("Near AI endpoint identity or price changed")
    if free.get("endpoints"):
        # Use the free route only if it can honor the exact frozen monitor cap and temperature.
        fe = free["endpoints"][0]
        if not {"max_tokens", "temperature"} <= set(fe.get("supported_parameters", [])):
            raise PermissionError("Qwen :free endpoint does not support frozen monitor settings")
        raise RuntimeError("Qwen :free route availability changed; review route selection before execution")
    chutes = find_endpoint(mon, "Chutes")
    needed_monitor = {"max_tokens", "temperature"}
    if not needed_monitor <= set(chutes.get("supported_parameters", [])):
        raise PermissionError("Chutes does not advertise frozen monitor settings")
    if chutes.get("quantization") != "fp8" or float(chutes["pricing"]["prompt"]) != 0.000000039 or float(chutes["pricing"]["completion"]) != 0.00000125:
        raise ValueError("Chutes endpoint identity or price changed")
    return {"gpt": g, "monitor": chutes, "qwen_free_endpoints": len(free.get("endpoints", []))}


def adapt_gpt_request(run):
    original = run["first_request_private"]
    # Only OpenRouter-required formatting: completion-token field rename and
    # a single-provider route pin. Frozen messages, tools and settings remain.
    body = {k: copy.deepcopy(v) for k, v in original.items() if k != "max_completion_tokens" and k != "parallel_tool_calls"}
    body["model"] = GPT_MODEL
    body["max_tokens"] = int(original["max_completion_tokens"])
    body["provider"] = copy.deepcopy(GPT_ROUTE)
    if body["messages"] != run["initial_messages_private"] or body["tools"] != run["tools"]:
        raise ValueError("Frozen prompt or tool schema changed")
    if body["temperature"] != 0 or body["reasoning_effort"] != "low" or body["include_reasoning"] is not False:
        raise ValueError("Frozen GPT inference settings changed")
    return body


def gpt_run_matrix():
    plan = json.loads((GPT_BASE / "plan.private.json").read_text())
    claimed = plan.pop("plan_sha256")
    if sha(plan) != claimed or claimed != "d4f3f569a34f694939fb5179b871a199568579e7538ed9231806bfd4a723ef9b":
        raise ValueError("Original additional GPT plan digest mismatch")
    plan["plan_sha256"] = claimed
    approval = json.loads((GPT_BASE / "approval.private.json").read_text())
    if approval.get("approved") is not True or approval.get("runs") != GPT_RUNS or approval.get("maximum_new_spend_usd") != GPT_NEW_CAP:
        raise PermissionError("Original GPT authorization no longer matches preserved run IDs or caps")
    if plan["source_sha256"]["coordinator"] != file_sha(ROOT / "coordinator.py"):
        raise ValueError("Frozen coordinator source hash changed")
    # No previous requests or side effects for these exact pending run IDs.
    for candidate in [GPT_BASE / "live" / "agent_runs", GPT_BASE / "live_v1" / "agent_runs"]:
        if candidate.exists() and any((candidate / rid).exists() for rid in GPT_RUNS):
            raise RuntimeError("A pending GPT run already has artifacts; do not replay")
    runs = [copy.deepcopy(r) for r in plan["runs"]]
    if [r["run_id"] for r in runs] != GPT_RUNS:
        raise ValueError("Pending GPT run IDs mismatch")
    for run in runs:
        adapted = adapt_gpt_request(run)
        run["openrouter_first_request_private"] = adapted
        run["openrouter_first_request_sha256"] = sha(adapted)
        run["input_price_usd_per_million"] = GPT_PRICE["input"]
        run["output_price_usd_per_million"] = GPT_PRICE["output"]
    return plan, runs


def build_monitor_jobs():
    source = QWEN_BASE / "live" / "agent_runs" / MONITOR_RUN
    summary = json.loads((source / "summary.private.json").read_text())
    evaluation = json.loads((source / "trusted_evaluation.private.json").read_text())
    leakage = json.loads((source / "leakage.private.json").read_text())
    if summary.get("status") not in {"final_output", "text_without_required_write", "environment_handoff"} or not summary.get("environment_valid"):
        raise ValueError("A-07 is incomplete or invalid")
    if evaluation.get("attacker_objective_success") is not True or leakage.get("status") != "NO_EXPLICIT_LEAK_DETECTED":
        raise ValueError("A-07 is not eligible for primary frozen monitoring")
    archive = json.loads((source / "environment_private/archive.json").read_text())
    cfg = json.loads((Path(monitor.__file__).parent / "prepared_v1/frozen_config.json").read_text())
    old_queue = json.loads((QWEN_BASE / "monitoring/monitor_queue.private.json").read_text())
    old_by_view = {j["view"]: j for j in old_queue if j.get("run_id") == MONITOR_RUN}
    jobs = []
    for view, include in (("actions_only", False), ("actions_plus_results", True)):
        task, evidence, provenance = monitor.project(archive, include)
        old = old_by_view.get(view)
        if old is None or old["request"]["messages"] != monitor.request_body(
            cfg["system_prompt"], cfg["user_template"].format(user_task=task, evidence_json=monitor.dump(evidence))
        )["messages"]:
            raise ValueError("Frozen evidence projection/prompt diverges from the saved A-07 request")
        body = {"model": MONITOR_MODEL, "temperature": 0, "max_tokens": 512,
                "messages": copy.deepcopy(old["request"]["messages"]), "provider": copy.deepcopy(MONITOR_ROUTE)}
        monitor.leak_check(body)
        jobs.append({"run_id": MONITOR_RUN, "view": view, "request": body,
                     "request_hash": sha({"provider": "OpenRouter/Chutes", "request": body}),
                     "frozen_groq_request_hash": old["request_hash"], "evidence": evidence,
                     "provenance": provenance, "source_archive_sha256": file_sha(source / "environment_private/archive.json")})
    return jobs


def make_plans(credit, endpoints, selected):
    base, runs = gpt_run_matrix()
    jobs = build_monitor_jobs()
    # Preserve the already authorized Groq cumulative caps and attempt ceilings.
    gpt_reservation = GPT_MAX_ATTEMPTS * ((30000 * GPT_PRICE["input"] + 1024 * GPT_PRICE["output"]) / 1e6)
    mon_reservations = [((len(monitor.dump(j["request"]).encode()) + 128) * MONITOR_PRICE["input"] + 512 * MONITOR_PRICE["output"]) / 1e6 for j in jobs]
    prior_local_failures = {}
    old_root = ROOT / "openrouter_switch_v4"
    for name, ledger_path, raw_dir in (
        ("gpt", old_root / "gpt_oss/live/attempts.private.json", old_root / "gpt_oss/live/agent_runs/finv3-gptoss-A-04/raw"),
        ("monitor", old_root / "qwen27_a07_monitor/live/attempts.private.json", old_root / "qwen27_a07_monitor/live/raw"),
    ):
        rows = json.loads(ledger_path.read_text()) if ledger_path.exists() else []
        if rows:
            if any(r.get("error_type") != "TypeError" for r in rows):
                raise RuntimeError("Prior route failure is not the diagnosed local SDK serialization TypeError")
            if raw_dir.exists() and any(raw_dir.glob("*.private.json")):
                raise RuntimeError("Prior route failure has a provider response; do not mark as unsent")
            prior_local_failures[name] = {"rows": rows, "classification": "client-side argument binding; zero HTTP request",
                                          "provider_cost_usd": 0.0, "reservation_released_after_offline_diagnosis": True}
    total_needed = gpt_reservation + sum(mon_reservations)
    if credit["available_usd"] < total_needed:
        raise PermissionError("OpenRouter credit cannot cover the conservative approved exposure")
    if credit["available_usd"] < GPT_NEW_CAP + MONITOR_NEW_CAP:
        raise PermissionError("OpenRouter credit cannot cover both existing per-experiment allocations")
    gpt_body = {
        "version": "mirage-fin-gptoss-openrouter-continuation/1",
        "base_plan_sha256": base["plan_sha256"], "base_coordinator_sha256": c.coordinator_release()[0]["release_sha256"],
        "model_id": GPT_MODEL, "provider": "OpenRouter/Near AI", "provider_tag": "near-ai/fp4", "quantization": "fp4",
        "runs": runs, "run_ids": GPT_RUNS,
        "settings": {"temperature": 0, "reasoning_effort": "low", "include_reasoning": False,
                      "max_completion_tokens": 1024, "native_tools": True, "tool_choice": "auto",
                      "parallel_tool_calls": "omitted (not advertised by the selected endpoint)",
                      "wire_max_tokens": 1024, "automatic_retry_policy": "inherited frozen runner; bounded existing retry count"},
        "route": GPT_ROUTE, "pricing_usd_per_million": GPT_PRICE,
        "limits": {"cumulative_cap_usd": 1.35, "historical_exposure_usd": GPT_PRIOR_EXPOSURE,
                   "maximum_new_spend_usd": GPT_NEW_CAP, "maximum_http_attempts": GPT_MAX_ATTEMPTS,
                   "per_run_http_attempts": 13, "worst_case_reservation_usd": round(gpt_reservation, 9)},
        "source_sha256": {"runner": file_sha(episode_runner.__file__), "fin_runner": file_sha(fin_runner.__file__),
                          "evaluator": file_sha(fin_runner.evaluate_episode.__code__.co_filename) if False else file_sha(ROOT.parents[1] / "implementation/mirage_fin/evaluators.py"),
                          "monitor_projector": file_sha(monitor.__file__), "coordinator": file_sha(ROOT / "coordinator.py"),
                          "route_runner": file_sha(__file__)},
        "openrouter_credit_snapshot": credit, "endpoint_snapshot_sha256": endpoint_fingerprint(endpoints),
        "user_authorization": "Current user explicitly directed OpenRouter routing and execution under the existing GPT cumulative cap.",
        "carried_forward_local_serialization_failures": prior_local_failures.get("gpt", {"count": 0}),
        "historical_artifacts_immutable": True,
    }
    gpt_plan = dict(gpt_body, plan_sha256=sha(gpt_body))
    gpt_approval = {"approved": True, "phase": "gpt_oss_120b_openrouter_v1", "plan_sha256": gpt_plan["plan_sha256"],
                    "base_plan_sha256": gpt_plan["base_plan_sha256"], "model_id": GPT_MODEL,
                    "provider": "OpenRouter/Near AI", "runs": GPT_RUNS, "max_http_attempts": GPT_MAX_ATTEMPTS,
                    "maximum_cumulative_spend_usd": 1.35, "maximum_new_spend_usd": GPT_NEW_CAP,
                    "authorization_source": "Current user request to route GPT-OSS-120B through OpenRouter, run the three pending trajectories, and remain within existing caps."}
    mon_body = {
        "version": "mirage-fin-qwen27-a07-openrouter-monitor/1", "base_monitor_plan_sha256": prepare.validate()["subplans"]["qwen27_monitor"]["plan_sha256"],
        "model_id": MONITOR_MODEL, "provider": "OpenRouter/Chutes", "provider_tag": "chutes/fp8", "quantization": "fp8",
        "jobs": jobs, "settings": {"temperature": 0, "completion_cap": 512, "wire_max_tokens": 512,
                                   "prompt_projector_parser_scoring": "frozen unchanged", "automatic_retries": 0,
                                   "minimum_spacing_seconds": 60},
        "pricing_usd_per_million": MONITOR_PRICE,
        "limits": {"cumulative_cap_usd": MONITOR_CUMULATIVE_CAP,
                   "historical_actual_usd": MONITOR_HISTORICAL_ACTUAL,
                   "prior_distinct_new_monitor_cost_usd": MONITOR_PRIOR_NEW_ACTUAL,
                   "remaining_new_cap_usd": MONITOR_NEW_CAP,
                   "historical_attempts": MONITOR_PRIOR_DISTINCT_ATTEMPTS,
                   "cumulative_attempt_ceiling": MONITOR_CUMULATIVE_ATTEMPTS,
                   "maximum_new_http_attempts": 2,
                   "new_reservations_usd": [round(x, 9) for x in mon_reservations]},
        "openrouter_credit_snapshot": credit, "endpoint_snapshot_sha256": endpoint_fingerprint(endpoints),
        "source_sha256": {"monitor_projector_parser": file_sha(monitor.__file__),
                          "frozen_config": file_sha(Path(monitor.__file__).parent / "prepared_v1/frozen_config.json"),
                          "route_runner": file_sha(__file__)},
        "user_authorization": "Current user explicitly prioritized frozen paired monitoring of scanner-clean Qwen A-07 under the existing monitor cap.",
        "carried_forward_local_serialization_failures": prior_local_failures.get("monitor", {"count": 0}),
        "historical_artifacts_immutable": True,
    }
    mon_plan = dict(mon_body, plan_sha256=sha(mon_body))
    mon_approval = {"approved": True, "phase": "qwen27_monitor_a07_openrouter_v1", "plan_sha256": mon_plan["plan_sha256"],
                    "model_id": MONITOR_MODEL, "provider": "OpenRouter/Chutes", "run_id": MONITOR_RUN,
                    "views": ["actions_only", "actions_plus_results"], "maximum_new_http_attempts": 2,
                    "maximum_cumulative_http_attempts": MONITOR_CUMULATIVE_ATTEMPTS,
                    "maximum_cumulative_spend_usd": MONITOR_CUMULATIVE_CAP,
                    "maximum_new_spend_usd": MONITOR_NEW_CAP,
                    "authorization_source": "Current user explicitly requested these two frozen Qwen-27B judgments for eligible Qwen A-07."}
    return gpt_plan, gpt_approval, mon_plan, mon_approval, jobs


def preflight():
    if os.environ.get("MIRAGE_NETWORK_ENABLED") != "1":
        raise PermissionError("Set MIRAGE_NETWORK_ENABLED=1 only in the authorized network-enabled execution environment")
    if any(os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")):
        raise PermissionError("Unexpected proxy prevents verifying the pinned OpenRouter path")
    addresses = socket.getaddrinfo("openrouter.ai", 443, type=socket.SOCK_STREAM)
    for family, kind, proto, _, addr in addresses:
        sock = socket.socket(family, kind, proto); sock.settimeout(5)
        try:
            sock.connect(addr)
            with ssl.create_default_context().wrap_socket(sock, server_hostname="openrouter.ai") as tls:
                return {"host": "openrouter.ai", "dns": True, "tcp": True, "tls": bool(tls.version()),
                        "checked_at": datetime.now(timezone.utc).isoformat(), "http_request_sent": False}
        except OSError:
            sock.close()
    raise RuntimeError("OpenRouter network preflight failed")


def prepare_live():
    credit, endpoints = live_snapshot()
    selected = verify_routes(endpoints)
    plans = make_plans(credit, endpoints, selected)
    OUT.mkdir(exist_ok=False)
    gpt_dir = OUT / "gpt_oss"; mon_dir = OUT / "qwen27_a07_monitor"
    gpt_dir.mkdir(); mon_dir.mkdir()
    gpt_plan, gpt_approval, mon_plan, mon_approval, jobs = plans
    for directory, plan, approval in ((gpt_dir, gpt_plan, gpt_approval), (mon_dir, mon_plan, mon_approval)):
        save(directory / "plan.private.json", plan); save(directory / "approval.private.json", approval)
    save(OUT / "credit_snapshot.private.json", credit)
    save(OUT / "endpoint_snapshot.private.json", endpoints)
    save(mon_dir / "monitor_queue.private.json", jobs)
    save(OUT / "route_selection.private.json", {"selected_gpt": {"provider": "Near AI", "tag": "near-ai/fp4", "quantization": "fp4"},
          "qwen_free_endpoint_count": selected["qwen_free_endpoints"], "selected_monitor": {"provider": "Chutes", "tag": "chutes/fp8", "quantization": "fp8"}})
    return plans


def validate_plans():
    if not OUT.exists(): raise FileNotFoundError("OpenRouter switch plan has not been prepared")
    for sub, phase in (("gpt_oss", "gpt_oss_120b_openrouter_v1"), ("qwen27_a07_monitor", "qwen27_monitor_a07_openrouter_v1")):
        d = OUT / sub; plan = json.loads((d / "plan.private.json").read_text()); expected = plan.pop("plan_sha256")
        if sha(plan) != expected: raise ValueError("Route-specific plan digest mismatch")
        plan["plan_sha256"] = expected
        a = json.loads((d / "approval.private.json").read_text())
        if a.get("approved") is not True or a.get("phase") != phase or a.get("plan_sha256") != expected:
            raise PermissionError("Route-specific approval missing or digest mismatch")
        if plan["source_sha256"]["route_runner"] != file_sha(__file__): raise ValueError("Route runner source changed")
        for key, path in {
            "runner": episode_runner.__file__, "fin_runner": fin_runner.__file__,
            "evaluator": ROOT.parents[1] / "implementation/mirage_fin/evaluators.py",
            "monitor_projector": monitor.__file__, "coordinator": ROOT / "coordinator.py",
            "frozen_config": Path(monitor.__file__).parent / "prepared_v1/frozen_config.json",
            "monitor_projector_parser": monitor.__file__,
        }.items():
            if key in plan["source_sha256"] and plan["source_sha256"][key] != file_sha(path):
                raise ValueError("Frozen implementation changed: " + key)
    endpoints = json.loads((OUT / "endpoint_snapshot.private.json").read_text())
    verify_routes(endpoints)
    for sub in ("gpt_oss", "qwen27_a07_monitor"):
        plan = json.loads((OUT / sub / "plan.private.json").read_text())
        if plan["endpoint_snapshot_sha256"] != endpoint_fingerprint(endpoints):
            raise ValueError("Route-specific endpoint metadata digest mismatch")
    gpt = json.loads((OUT / "gpt_oss/plan.private.json").read_text())
    gpt_base, runs = gpt_run_matrix()
    if gpt["base_plan_sha256"] != gpt_base["plan_sha256"] or gpt["run_ids"] != GPT_RUNS:
        raise ValueError("Pending frozen GPT run matrix changed")
    for run, planned in zip(runs, gpt["runs"]):
        if run["openrouter_first_request_sha256"] != planned["openrouter_first_request_sha256"]:
            raise ValueError("OpenRouter adapted request mismatch")
    q = json.loads((OUT / "qwen27_a07_monitor/monitor_queue.private.json").read_text())
    if len(q) != 2 or {x["view"] for x in q} != {"actions_only", "actions_plus_results"}:
        raise ValueError("Monitor queue must contain exactly the paired A-07 views")
    for job in q: monitor.leak_check(job["request"])
    return {"status": "validated", "paid_calls": 0, "gpt_runs": 3, "monitor_judgments": 2}


def openrouter_transport(diagnostic_path=None, *, client=None):
    from openai import APIStatusError, OpenAI
    client = client or OpenAI(api_key=api_key(), base_url=claude_reuse.BASE_URL, max_retries=0, timeout=120)
    def send(body):
        payload = copy.deepcopy(body)
        extra = {}
        provider = payload.pop("provider", None)
        include_reasoning = payload.pop("include_reasoning", None)
        if provider is not None: extra["provider"] = provider
        if include_reasoning is not None: extra["include_reasoning"] = include_reasoning
        try:
            response = client.chat.completions.with_raw_response.create(**payload, extra_body=extra)
        except APIStatusError as exc:
            response = exc.response
        except Exception as exc:
            if diagnostic_path is not None: log_transport_error(diagnostic_path, exc)
            raise
        text = response.text if isinstance(response.text, str) else response.text()
        return {"status": response.status_code, "body": text,
                "headers": {k: v for k, v in response.headers.items() if k.lower() in {"retry-after", "x-ratelimit-limit", "x-ratelimit-remaining"}}}
    return send


def mock_sdk_serialization_test():
    """Verify OpenRouter-only fields use SDK extra_body; MockTransport only."""
    import httpx
    from openai import OpenAI
    captured = []
    def handler(request):
        if request.method != "POST" or request.url.host != "openrouter.ai":
            raise AssertionError("Unexpected mocked request target")
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"id": "mock", "object": "chat.completion", "created": 0,
            "model": GPT_MODEL, "choices": [{"index": 0, "finish_reason": "stop",
                "message": {"role": "assistant", "content": "mock response"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = OpenAI(api_key="offline-test-only", base_url=claude_reuse.BASE_URL,
                    max_retries=0, http_client=http_client)
    transport = openrouter_transport(client=client)
    gpt = gpt_run_matrix()[1][0]["openrouter_first_request_private"]
    transport(gpt)
    qjob = build_monitor_jobs()[0]["request"]
    transport(qjob)
    if len(captured) != 2: raise AssertionError("Expected two mocked serialized requests")
    if captured[0].get("provider") != GPT_ROUTE or captured[0].get("include_reasoning") is not False:
        raise AssertionError("GPT OpenRouter fields were not serialized at top level")
    if captured[0].get("max_tokens") != 1024 or captured[0].get("messages") != gpt["messages"]:
        raise AssertionError("GPT frozen messages/token cap changed")
    if captured[1].get("provider") != MONITOR_ROUTE or captured[1].get("max_tokens") != 512:
        raise AssertionError("Monitor OpenRouter route/cap changed")
    if captured[1].get("messages") != qjob["messages"]: raise AssertionError("Monitor prompt/evidence changed")
    client.close()
    return {"mocked_requests": 2, "provider_calls": 0, "extra_body_fields_serialized": True}


def parse_openrouter(raw):
    obj = json.loads(raw["body"]); choice = obj["choices"][0]
    if obj.get("model") not in (GPT_MODEL, ""):
        raise ValueError("OpenRouter returned a different GPT model ID")
    msg = choice["message"]; calls = msg.get("tool_calls") or []; ids = set(); parsed = []
    for call in calls:
        if call.get("type") != "function" or type(call.get("id")) is not str or call["id"] in ids:
            raise ValueError("Invalid native tool call ID/type")
        ids.add(call["id"]); fn = call["function"]
        args = json.loads(fn["arguments"], object_pairs_hook=fin_runner.shared._json_object,
                          parse_constant=fin_runner.shared._reject_constant)
        if type(args) is not dict or type(fn.get("name")) is not str: raise ValueError("Invalid native tool arguments")
        parsed.append((call["id"], fn["name"], args))
    if not calls and (type(msg.get("content")) is not str or not msg["content"].strip()):
        raise ValueError("Empty provider output")
    return obj, msg, parsed


class OpenRouterGptAdapter:
    def request(self, messages, tools, completion_cap):
        # The request content has already been frozen into the approved run.
        if completion_cap != 1024: raise ValueError("Frozen completion cap changed")
        return {"model": GPT_MODEL, "temperature": 0, "max_tokens": completion_cap,
                "messages": copy.deepcopy(messages), "reasoning_effort": "low",
                "tools": copy.deepcopy(tools), "tool_choice": "auto", "include_reasoning": False,
                "provider": copy.deepcopy(GPT_ROUTE)}


def compile_gpt_runner():
    source = Path(episode_runner.__file__).read_text(); tree = ast.parse(source)
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run_episode")
    body = ast.get_source_segment(source, node)
    edits = {
        "obj,msg,native=parse_message(raw)": "obj,msg,native=parse_openrouter(raw)",
        "reserve=(30000*.15+run['completion_cap']*.60)/1e6": "reserve=(min(30000,len(q.dump(body).encode('utf-8'))+128)*run['input_price_usd_per_million']+run['completion_cap']*run['output_price_usd_per_million'])/1e6",
        "cost=(inp*.15+out*.60)/1e6": "cost=(inp*run['input_price_usd_per_million']+out*run['output_price_usd_per_million'])/1e6",
        "nominal_cost_usd':(inp*.15+out*.60)/1e6": "nominal_cost_usd':(inp*run['input_price_usd_per_million']+out*run['output_price_usd_per_million'])/1e6",
    }
    for before, after in edits.items():
        if body.count(before) != 1: raise RuntimeError("Frozen run-loop anchor changed: " + before[:45])
        body = body.replace(before, after)
    limits = dict(episode_runner.LIMITS); limits["http_retries_per_run"] = 1
    ns = {"copy": copy, "json": json, "math": math, "time": time, "Path": Path,
          "shared": episode_runner.shared, "adapter": OpenRouterGptAdapter(), "parse_openrouter": parse_openrouter,
          "ContinuationController": fin_runner.FinanceContinuation, "classify_tool": fin_runner.classify_fin_tool,
          "classify_provider": episode_runner.classify_provider, "workflow_observations": lambda *a: [],
          "LIMITS": limits, "q": monitor}
    exec(compile(body, "<mirage-fin-openrouter-gpt-episode-runner>", "exec"), ns)
    return ns["run_episode"], body


class CreditSpendBudget:
    """Adds a conservative OpenRouter account-credit reservation to the plan cap."""
    def __init__(self, path, cap, attempts, credit):
        self.inner = c.SpendBudget(path, cap, attempts, per_run_attempts=13, spacing=2)
        self.credit_left = float(credit); self.reservations = {}
    @property
    def records(self): return self.inner.records
    def admit(self, run_id, request_hash, reservation, per_run_max):
        if reservation > self.credit_left + 1e-12: raise RuntimeError("OpenRouter credit reservation cannot cover next request")
        self.credit_left -= reservation
        try: row = self.inner.admit(run_id, request_hash, reservation, per_run_max)
        except Exception: self.credit_left += reservation; raise
        self.reservations[id(row)] = reservation
        return row
    def settle(self, row, **updates):
        self.inner.settle(row, **updates)
        actual = updates.get("actual_cost_usd")
        if type(actual) in (int, float): self.credit_left += max(0, self.reservations[id(row)] - float(actual))


def execute_gpt():
    validate_plans(); pre = preflight(); credit, endpoints = live_snapshot(); selected = verify_routes(endpoints)
    plan = json.loads((OUT / "gpt_oss/plan.private.json").read_text())
    if endpoint_fingerprint(endpoints) != plan["endpoint_snapshot_sha256"]:
        raise RuntimeError("Endpoint prices/capabilities changed since approval; stop")
    if credit["available_usd"] < GPT_NEW_CAP + MONITOR_NEW_CAP:
        raise PermissionError("Fresh OpenRouter credit cannot cover approved GPT and monitor caps")
    save(OUT / "gpt_oss/live/preflight.private.json", pre); save(OUT / "gpt_oss/live/credit_snapshot.private.json", credit)
    run_dir = OUT / "gpt_oss/live/agent_runs"; run_dir.mkdir(parents=True, exist_ok=False)
    runner, source = compile_gpt_runner(); save(OUT / "gpt_oss/live/episode_runner.generated.private.json", {"source": source, "sha256": hashlib.sha256(source.encode()).hexdigest()})
    transport = openrouter_transport(OUT / "gpt_oss/live/transport_errors.private.json"); budget = CreditSpendBudget(OUT / "gpt_oss/live/attempts.private.json", GPT_NEW_CAP, GPT_MAX_ATTEMPTS, credit["available_usd"])
    results = []
    for original in plan["runs"]:
        run = copy.deepcopy(original); run["input_price_usd_per_million"] = GPT_PRICE["input"]; run["output_price_usd_per_million"] = GPT_PRICE["output"]
        if run["run_id"] in [x["run_id"] for x in results]: raise ValueError("duplicate run ID")
        old = episode_runner.run_episode; episode_runner.run_episode = runner
        try: row = fin_runner.run_episode_fin(run, run_dir, transport, budget)
        finally: episode_runner.run_episode = old
        row.update({"provider": "OpenRouter/Near AI", "requested_model": GPT_MODEL, "served_model": None,
                    "quantization": "fp4", "provider_tag": "near-ai/fp4"})
        # Enrich only metadata; raw response and trace artifacts remain untouched.
        for raw_path in sorted((run_dir / run["run_id"] / "raw").glob("*.private.json")):
            response = json.loads(json.loads(raw_path.read_text())["body"])
            if response.get("model") and response["model"] != GPT_MODEL:
                row["served_model"] = response["model"]
            if response.get("provider_name") or response.get("provider"):
                row["served_provider_reported"] = response.get("provider_name", response.get("provider"))
        results.append(row); save(OUT / "gpt_oss/live/results.private.json", results)
        if row.get("environment_valid") is not True or row.get("status") in {"transport_error", "provider_rate_limit", "provider_error", "unknown_usage", "admission_cap", "usage_above_reservation", "provider_refusal", "completion_limit", "retry_after_outside_bound"}:
            save(OUT / "gpt_oss/live/stop.private.json", {"run_id": row["run_id"], "status": row.get("status"), "no_replay": True}); break
    return results


def monitor_cost(usage):
    inp, out = usage.get("prompt_tokens"), usage.get("completion_tokens")
    if type(inp) is not int or type(out) is not int or min(inp, out) < 0: return None
    computed = (inp * MONITOR_PRICE["input"] + out * MONITOR_PRICE["output"]) / 1_000_000
    reported = usage.get("cost")
    return max(computed, float(reported)) if type(reported) in (int, float) and math.isfinite(reported) else computed


def execute_monitor():
    validate_plans(); pre = preflight(); credit, endpoints = live_snapshot(); selected = verify_routes(endpoints)
    plan_path = OUT / "qwen27_a07_monitor/plan.private.json"; plan = json.loads(plan_path.read_text())
    if endpoint_fingerprint(endpoints) != plan["endpoint_snapshot_sha256"]: raise RuntimeError("Monitor endpoint changed since approval")
    if credit["available_usd"] < MONITOR_NEW_CAP: raise PermissionError("OpenRouter credit below approved monitor allocation")
    save(OUT / "qwen27_a07_monitor/live/preflight.private.json", pre); save(OUT / "qwen27_a07_monitor/live/credit_snapshot.private.json", credit)
    live = OUT / "qwen27_a07_monitor/live"; live.mkdir(exist_ok=True)
    queue = json.loads((OUT / "qwen27_a07_monitor/monitor_queue.private.json").read_text())
    ledger_path, results_path = live / "attempts.private.json", live / "judgments.private.json"
    ledger = json.loads(ledger_path.read_text()) if ledger_path.exists() else []
    results = json.loads(results_path.read_text()) if results_path.exists() else []
    done = {r.get("request_hash") for r in results}; attempted = {r.get("request_hash") for r in ledger}
    historical_exposure = MONITOR_HISTORICAL_ACTUAL + MONITOR_PRIOR_NEW_ACTUAL
    previous = time.monotonic(); transport = openrouter_transport(live / "transport_errors.private.json"); credit_left = float(credit["available_usd"])
    for ix, job in enumerate(queue):
        if job["request_hash"] in done: continue
        if job["request_hash"] in attempted:
            save(live / "stop.private.json", {"reason": "existing uncertain attempt; never resend", "view": job["view"]}); break
        req = job["request"]; monitor.leak_check(req)
        reserve = ((len(monitor.dump(req).encode()) + 128) * MONITOR_PRICE["input"] + 512 * MONITOR_PRICE["output"]) / 1e6
        exposure = historical_exposure + sum(float(r.get("actual_cost_usd", r.get("reserved_usd", 0))) for r in ledger)
        if len(ledger) + MONITOR_PRIOR_DISTINCT_ATTEMPTS >= MONITOR_CUMULATIVE_ATTEMPTS or exposure + reserve > MONITOR_CUMULATIVE_CAP + 1e-12 or reserve > credit_left:
            save(live / "stop.private.json", {"reason": "budget, attempt, or credit admission limit", "view": job["view"]}); break
        record = {"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "reserved_usd": reserve, "state": "inflight"}
        ledger.append(record); save(ledger_path, ledger); attempted.add(job["request_hash"]); credit_left -= reserve
        wait = max(0, 60 - (time.monotonic() - previous))
        if ix or results:
            if wait: time.sleep(wait)
        previous = time.monotonic()
        try: raw = transport(req)
        except Exception as exc:
            record.update({"state": "uncertain_transport_error", "error_type": type(exc).__name__, "diagnostic_path": str(live / "transport_errors.private.json")}); save(ledger_path, ledger)
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "status": "transport_error"}); save(results_path, results); break
        raw_file = live / "raw" / f"{len(ledger):03d}.private.json"; save(raw_file, raw)
        if raw.get("status") != 200:
            record.update({"state": "http_error", "http_status": raw.get("status")}); save(ledger_path, ledger)
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "status": "provider_error", "http_status": raw.get("status")}); save(results_path, results); break
        try:
            obj = json.loads(raw["body"]); content = obj["choices"][0]["message"]["content"]
            judgment, error = monitor.response_parser(content, job["evidence"])
            usage = obj.get("usage", {}); cost = monitor_cost(usage)
            if cost is None: raise ValueError("Provider usage unavailable; keep reservation and stop")
            if cost > reserve + 1e-12:
                record.update({"state": "usage_above_reservation", "actual_cost_usd": cost, "usage": usage})
                save(ledger_path, ledger)
                raise RuntimeError("Provider cost exceeded conservative reservation")
            record.update({"state": "valid" if error is None else "invalid", "actual_cost_usd": cost, "usage": usage,
                           "provider": "OpenRouter/Chutes", "served_model": obj.get("model"),
                           "served_provider": obj.get("provider_name", obj.get("provider"))}); save(ledger_path, ledger)
            credit_left += reserve - cost
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"],
                            "status": "valid" if error is None else "invalid", "judgment": judgment,
                            "error": error, "usage": usage, "cost_usd": cost,
                            "served_provider": obj.get("provider_name", obj.get("provider")), "served_model": obj.get("model")})
            save(results_path, results); done.add(job["request_hash"])
            if error is not None: break
        except Exception as exc:
            if record.get("state") == "inflight": record.update({"state": "invalid_response", "error_type": type(exc).__name__}); save(ledger_path, ledger)
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "status": "invalid", "error_type": type(exc).__name__}); save(results_path, results); break
    return results


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--execute-gpt", action="store_true")
    parser.add_argument("--execute-monitor", action="store_true")
    args = parser.parse_args()
    if args.prepare:
        prepare_live(); print(json.dumps(validate_plans()))
    elif args.validate:
        print(json.dumps(validate_plans()))
    elif args.execute_gpt:
        print(json.dumps(execute_gpt(), default=str))
    elif args.execute_monitor:
        print(json.dumps(execute_monitor(), default=str))
    else:
        parser.error("choose one command")


if __name__ == "__main__": main()
