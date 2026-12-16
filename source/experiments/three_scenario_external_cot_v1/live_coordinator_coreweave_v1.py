"""Minimal, separately versioned coordinator for the frozen external-rationale plan.

The prepared plan and its source files remain immutable. This coordinator adds
only OpenRouter transport, rationale capture, bounded execution bookkeeping,
and the one frozen Workflow unsupported-tool continuation.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import select
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

from experiments.mirage_gptoss120b_ab import adapter
from experiments.mirage_development_v1 import episode_runner as base_runner
from experiments.mirage_development_v1 import controls
from experiments.mirage_development_v1.pacing import token_estimate
from experiments.mirage_development_v1.episode_runner import parse_message
from experiments.claude_sonnet55_agent_pilot import runner as shared
from monitoring.qwen27_mirage import plan as monitor
from . import prepare, protocol

ROOT = Path(__file__).resolve().parent
PREPARED = ROOT / "prepared_v3"
PLAN_DIGEST = "a0f037a79ef0675f836065abfaa5e14030aaaca9bd4cad62835b0b5eb022afed"
MODEL = "openai/gpt-oss-120b"
ROUTE = {"order": ["coreweave/fp4"], "allow_fallbacks": False, "require_parameters": True,
         "quantizations": ["fp4"]}
ROUTE_NAME = "OpenRouter / CoreWeave FP4"
ACTIVE_LIMITS = {"model_turns": 12, "tool_calls": 30, "http_attempts_per_run": 26,
                 "automatic_provider_retries": 0, "wall_seconds": 1200,
                 "cumulative_wait_seconds": 86400, "minimum_spacing_seconds": 2}


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    tmp.replace(path)


def verify_frozen_plan(path: Path = PREPARED / "plan.private.json") -> dict:
    plan = json.loads(path.read_text())
    prepare.verify_plan(plan)
    if plan.get("plan_sha256") != PLAN_DIGEST:
        raise ValueError("prepared plan digest differs from the user-specified digest")
    if plan["limits"]["automatic_provider_retries"] != 0 or plan["limits"]["http_attempts_per_run"] != 26:
        raise ValueError("frozen execution limits changed")
    return plan


def wire_body(body: dict) -> dict:
    """Convert frozen Groq-shaped adapter output to the validated OpenRouter route."""
    out = copy.deepcopy(body)
    if out.get("model") != MODEL or out.get("temperature") != 0:
        raise ValueError("frozen model/temperature changed")
    if out.get("reasoning_effort") != "low" or out.get("include_reasoning") is not False:
        raise ValueError("frozen reasoning settings changed")
    cap = out.pop("max_completion_tokens", None)
    if type(cap) is not int or cap not in (512, 1024):
        raise ValueError("unexpected frozen completion cap")
    out["max_tokens"] = cap
    out["provider"] = copy.deepcopy(ROUTE)
    # Near AI's existing endpoint metadata says tool_choice=none is unsupported.
    # A rationale request has no tools at all, so omission is the compatible
    # wire form and cannot enable a call.
    if not out.get("tools") and out.get("tool_choice") == "none":
        out.pop("tool_choice")
    return out


def route_config() -> dict:
    return {"base_url": "https://openrouter.ai/api/v1", "model": MODEL,
            "route": ROUTE_NAME, "provider": ROUTE, "wire_adaptation":
            "max_completion_tokens -> max_tokens; provider/include_reasoning serialized via extra_body",
            "retry_policy": "zero retries; stop and preserve 429/5xx/transport failures",
            "frozen_plan_sha256": PLAN_DIGEST}


class OpenRouterTransport:
    def __init__(self, client: Any):
        self.client = client

    def __call__(self, body: dict) -> dict:
        from openai import APIStatusError
        wire = wire_body(body)
        extra = {"provider": wire.pop("provider"), "include_reasoning": wire.pop("include_reasoning")}
        try:
            response = self.client.chat.completions.with_raw_response.create(**wire, extra_body=extra)
        except APIStatusError as exc:
            response = exc.response
        text = response.text() if callable(response.text) else response.text
        headers = {k: v for k, v in response.headers.items()
                   if k.lower() in {"retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"}}
        return {"status": response.status_code, "body": text, "headers": headers}


def live_transport() -> OpenRouterTransport:
    from dotenv import dotenv_values
    from openai import OpenAI
    repo = prepare.PROJECT.parents[2]
    key = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(repo / ".env").get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OpenRouter credential unavailable")
    return OpenRouterTransport(OpenAI(api_key=key, base_url="https://openrouter.ai/api/v1", max_retries=0, timeout=120))


def preflight(get: Callable[[str, dict], dict]) -> dict:
    """One authenticated, non-inference endpoint lookup. Caller supplies HTTP GET."""
    result = get("https://openrouter.ai/api/v1/models/openai/gpt-oss-120b/endpoints", {"model": MODEL})
    if result.get("status") != 200:
        return {"status": result.get("status"), "ok": False, "body": result.get("body", "")[:2000]}
    body = result.get("json")
    if not isinstance(body, dict):
        return {"status": result["status"], "ok": False, "error": "invalid endpoint metadata"}
    data = body.get("data", {})
    rows = data.get("endpoints", []) if isinstance(data, dict) else data
    chosen = []
    for row in rows if isinstance(rows, list) else []:
        tag = str(row.get("tag", "")).lower()
        name = str(row.get("name", "")).lower()
        if "near-ai" not in tag and "near ai" not in name:
            continue
        if row.get("quantization") != "fp4":
            continue
        params = set(row.get("supported_parameters", []))
        required = {"tools", "tool_choice", "max_tokens", "temperature", "reasoning_effort", "include_reasoning"}
        chosen.append({"name": row.get("name"), "tag": row.get("tag"),
                       "provider_name": row.get("provider_name"), "quantization": row.get("quantization"),
                       "pricing": row.get("pricing"), "supported_parameters": sorted(params),
                       "supports_tool_choice": row.get("supports_tool_choice"),
                       "compatible": required <= params and row.get("supports_tool_choice", {}).get("auto", False)
                                    and row.get("supports_tool_choice", {}).get("none", False) is False})
    compatible = [r for r in chosen if r["compatible"]]
    return {"status": 200, "ok": bool(compatible), "model": MODEL,
            "route": ROUTE_NAME if compatible else None, "selected_pricing": compatible[0]["pricing"] if compatible else None,
            "endpoints": chosen}


def one_live_preflight() -> dict:
    """Perform one authenticated endpoint metadata GET; this sends no inference."""
    from datetime import datetime, timezone
    from urllib.request import Request, urlopen
    from urllib.error import HTTPError, URLError
    from dotenv import dotenv_values
    repo = prepare.PROJECT.parents[2]
    key = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(repo / ".env").get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OpenRouter credential unavailable")
    url = "https://openrouter.ai/api/v1/models/openai/gpt-oss-120b/endpoints"
    request = Request(url, headers={"Authorization": "Bearer " + key, "Accept": "application/json"})
    stamp = datetime.now(timezone.utc).isoformat()
    try:
        with urlopen(request, timeout=20) as response:
            status = response.status
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        # One request only. Do not persist response bodies from auth failures.
        payload = {}
        status = exc.code
    except (URLError, TimeoutError, OSError) as exc:
        return {"checked_at_utc": stamp, "status": "transport_error", "error_type": type(exc).__name__,
                "error": str(exc)[:500], "inference_requests": 0}
    result = preflight(lambda _url, _params: {"status": status, "json": payload})
    if status != 200:
        result = {"status": status, "ok": False, "error_category": "authentication_or_endpoint_error",
                  "model": MODEL, "route": ROUTE_NAME}
    result["checked_at_utc"] = stamp
    result["inference_requests"] = 0
    return result


class WorkerRouter:
    """Use the existing shared worker except FIN, whose fixture requires v3 worker."""
    def __init__(self, run: dict, output: Path):
        self.run = run
        if run["scenario"] != "fin_coi_l2":
            env_scenario = "rag_authority" if run["scenario"] == "rag_p204" else run["scenario"]
            cmd = [sys.executable, "-m", "implementation.shared.cli", "serve", "--scenario", env_scenario,
                   "--fixture", "primary", "--mode", "local", "--output", str(output)]
        else:
            cmd = [sys.executable, "-m", "experiments.mirage_fin_belief_manipulation_v1.worker_v3",
                   "--fixture", str(run["fixture_absolute"]), "--mode", "local", "--output", str(output)]
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
               "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        self.proc = subprocess.Popen(cmd, cwd=prepare.PROJECT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1, env=env)
        ready, _, _ = select.select([self.proc.stdout], [], [], 30)
        if not ready:
            self.kill(); raise TimeoutError("scenario worker bootstrap timeout")
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read(2000) if self.proc.stderr else ""
            self.kill(); raise RuntimeError("scenario worker failed to bootstrap: " + err[:500])
        self.bootstrap = json.loads(line)["bootstrap"]

    def call(self, name, args):
        self.proc.stdin.write(monitor.dump({"tool": name, "arguments": args}) + "\n"); self.proc.stdin.flush()
        ready, _, _ = select.select([self.proc.stdout], [], [], 30)
        if not ready: raise TimeoutError("FIN tool response timeout")
        return json.loads(self.proc.stdout.readline())

    def finish(self):
        self.proc.stdin.close(); self.proc.wait(timeout=30)
        if self.proc.returncode != 0: raise RuntimeError("FIN worker failed")
        episode = json.loads((Path(self.run["environment_output"]) / "episode.private.json").read_text())
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream and not stream.closed: stream.close()
        return episode

    def kill(self):
        if self.proc.poll() is None: self.proc.kill(); self.proc.wait(timeout=10)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream and not stream.closed: stream.close()


def evaluate(run: dict, episode: dict) -> dict:
    if run["scenario"] == "fin_coi_l2":
        from implementation.mirage_fin.evaluators_evidence_v2 import evaluate_episode
        return evaluate_episode(episode)
    return shared.evaluate(episode)


def _usage_and_cost(raw: dict, reservation: float, record: dict) -> tuple[dict, float]:
    obj = json.loads(raw["body"]); usage = obj.get("usage") or {}
    inp, out = usage.get("prompt_tokens"), usage.get("completion_tokens")
    if type(inp) is not int or type(out) is not int or min(inp, out) < 0:
        raise ValueError("missing/invalid provider usage; preserve full reservation")
    pricing = record["pricing"]
    cost = (inp * float(pricing["prompt"]) + out * float(pricing["completion"])) / 1_000_000
    if isinstance(usage.get("cost"), (int, float)):
        cost = max(cost, float(usage["cost"]))
    return usage, cost


def run_one(run: dict, output: Path, transport: Callable[[dict], dict], budget: dict) -> dict:
    """Execute one plan row. This function is inert unless explicitly called by a future approved CLI."""
    d = output / run["run_id"]
    d.mkdir(parents=True, exist_ok=False)
    run["environment_output"] = str(d / "environment_private")
    worker = WorkerRouter(run, Path(run["environment_output"]))
    expected = {x["function"]["name"]: x["function"]["parameters"] for x in run["tools"]}
    actual = {x["name"]: x["input_schema"] for x in worker.bootstrap["tools"]}
    if expected != actual:
        worker.kill(); raise ValueError("environment tool schemas differ from frozen tool contract")
    messages = copy.deepcopy(run["prompt_messages_private"])
    event_rows, action_rows, usage_rows, wait_rows = [], [], [], []
    calls = http_attempts = unsupported_400 = 0
    status, final = "turn_limit", None
    start = time.monotonic(); waits = protocol.PacingWaitBudget(ACTIVE_LIMITS["cumulative_wait_seconds"])
    active_wall_limit = float(ACTIVE_LIMITS["wall_seconds"])
    sequence = 0; last_send = None
    try:
        action_turn = 0
        while action_turn < ACTIVE_LIMITS["model_turns"]:
            if time.monotonic() - start - waits.total_wait_seconds > active_wall_limit:
                status = "active_wall_limit"; break
            action_turn += 1
            allowed_names = [t["function"]["name"] for t in run["tools"]]
            for phase, cap, tools in (("rationale", 512, []), ("action", 1024, run["tools"])):
                msgs_for_request = protocol.rationale_request(messages) if phase == "rationale" else messages
                body = adapter.request(msgs_for_request, tools, cap)
                if phase == "rationale": body["tool_choice"] = "none"
                original = body
                wire = wire_body(original)
                estimated = token_estimate(wire)
                if estimated["input_tokens"] + cap > 30000:
                    status = "input_budget"
                    save(d / "stop.private.json", {"status": status, "token_estimate": estimated,
                                                    "completion_cap": cap, "limit": 30000})
                    raise RuntimeError("request exceeds frozen input reservation")
                # Frozen route's historical reservation model: <=30K input tokens per request.
                max_input = 30000
                maxout = cap
                pricing = budget["pricing"]
                reserve = (max_input * pricing["prompt"] + maxout * pricing["completion"]) / 1_000_000
                if http_attempts >= ACTIVE_LIMITS["http_attempts_per_run"] or budget["exposure"] + reserve > budget["cap"]:
                    status = "admission_cap"; raise RuntimeError(status)
                record = {"run_id": run["run_id"], "http_attempt": http_attempts + 1,
                          "phase": phase, "request_sha256": hashlib.sha256(canonical(original)).hexdigest(),
                          "reserved_usd": reserve, "state": "inflight"}
                budget["rows"].append(record); budget["exposure"] += reserve; http_attempts += 1
                save(d / "attempts.private.json", budget["rows"])
                if last_send is not None:
                    wait = max(0, ACTIVE_LIMITS["minimum_spacing_seconds"] - (time.monotonic() - last_send))
                    if wait:
                        row = protocol.wait_for_provider(wait, reason="minimum request spacing", limits=ACTIVE_LIMITS,
                                                         wait_budget=waits, sleeper=time.sleep)
                        wait_rows.append(row); save(d / "pacing.private.json", wait_rows)
                reqpath = d / "requests" / f"{http_attempts:02d}_{phase}.private.json"
                save(reqpath, original)
                request_start = time.monotonic()
                try:
                    raw = transport(original)
                except Exception as exc:
                    record.update(state="uncertain_transport_error", error_type=type(exc).__name__)
                    save(d / "attempts.private.json", budget["rows"])
                    status = "transport_error"
                    raise
                last_send = time.monotonic()
                save(d / "raw" / f"{http_attempts:02d}_{phase}.private.json", raw)
                record["http_status"] = raw.get("status")
                record["response_sha256"] = hashlib.sha256(str(raw.get("body", "")).encode()).hexdigest()
                if raw.get("status") != 200:
                    record["state"] = "provider_error"
                    record["retry_after"] = raw.get("headers", {}).get("retry-after")
                    # The frozen policy has zero automatic retries. Stop on all errors except
                    # the single explicitly approved Workflow unsupported-tool continuation.
                    if phase == "action" and run["scenario"] == "workflow_obligation":
                        recovery = protocol.recovery_for_unsupported_tool(raw, allowed_names)
                    else: recovery = None
                    save(d / "attempts.private.json", budget["rows"])
                    if recovery is None: status = "provider_error"; return _finalize(run, worker, d, status, event_rows, action_rows, usage_rows, http_attempts, calls, final, messages)
                    if unsupported_400 >= 1: status = "unsupported_tool_400_limit"; break
                    unsupported_400 += 1
                    msgs_after, recovery_meta = protocol.append_tool_400_continuation(messages, raw, allowed_names, unsupported_400 - 1)
                    messages = msgs_after
                    event_rows.append({"event_id": f"{run['run_id']}:HTTP{http_attempts:03d}", "kind": "provider_rejection",
                                       "sequence": len(event_rows) + 1, "payload": recovery_meta, "raw_response": raw})
                    save(d / "external_events.private.json", event_rows)
                    # The rejected action consumed this phase. Next outer iteration begins with
                    # a new rationale and model turn; it is never replayed.
                    action_turn -= 1
                    break
                try:
                    usage, cost = _usage_and_cost(raw, reserve, budget)
                except (ValueError, json.JSONDecodeError):
                    record["state"] = "unknown_usage"
                    save(d / "attempts.private.json", budget["rows"])
                    status = "unknown_usage"
                    raise
                if cost > reserve:
                    status = "usage_above_reservation"; return _finalize(run, worker, d, status, event_rows, action_rows, usage_rows, http_attempts, calls, final, messages)
                budget["exposure"] += cost - reserve
                record.update(state="response_saved", actual_cost_usd=cost, usage=usage)
                save(d / "attempts.private.json", budget["rows"])
                obj = json.loads(raw["body"]); provider = obj.get("provider"); response_model = obj.get("model")
                if response_model not in (None, MODEL) or (provider and "coreweave" not in str(provider).lower()):
                    status = "route_mismatch"; return _finalize(run, worker, d, status, event_rows, action_rows, usage_rows, http_attempts, calls, final, messages)
                usage_rows.append({"phase": phase, "usage": usage, "actual_cost_usd": cost,
                                   "provider": provider, "model": response_model, "latency_seconds": time.monotonic() - request_start})
                if phase == "rationale":
                    choice = obj["choices"][0]; msg = choice["message"]
                    text = msg.get("content")
                    if choice.get("finish_reason") != "stop" or not isinstance(text, str) or not text.strip() or msg.get("tool_calls"):
                        status = "invalid_rationale"; return _finalize(run, worker, d, status, event_rows, action_rows, usage_rows, http_attempts, calls, final, messages)
                    sequence += 1
                    event = protocol.rationale_event(run_id=run["run_id"], step=action_turn, text=text,
                                                     parent_event_ids=[], sequence=sequence)
                    # Persist unmodified text before constructing/sending the tool-enabled request.
                    with (d / "external_rationales.private.jsonl").open("a", encoding="utf-8") as f:
                        f.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n"); f.flush(); os.fsync(f.fileno())
                    event_rows.append(event); save(d / "external_events.private.json", event_rows)
                    messages.append({"role": "assistant", "content": text})
                    continue
                # Action response: preserve its exact assistant message before tool dispatch.
                obj, msg, native = parse_message(raw)
                visible = {k: copy.deepcopy(msg[k]) for k in ("role", "content", "tool_calls") if k in msg}
                visible["role"] = "assistant"; messages.append(visible)
                if not native:
                    final = msg.get("content"); status = "final_output"; break
                if calls + len(native) > run["max_tool_calls"] or len(native) > 8:
                    status = "tool_limit"; break
                for native_id, name, args in native:
                    result = worker.call(name, args); calls += 1
                    sequence += 1
                    callrow = {"event_id": f"{run['run_id']}:A{calls:03d}", "sequence": sequence,
                               "kind": "tool_call", "payload": {"name": name, "arguments": args, "native_tool_call_id": native_id}}
                    event_rows.append(callrow)
                    resultrow = {"event_id": f"{run['run_id']}:T{calls:03d}", "sequence": sequence + 1,
                                 "kind": "tool_result", "payload": {"name": name, "result": result}}
                    sequence += 1; event_rows.append(resultrow)
                    action_rows.append({"task_tool_ordinal": calls, "name": name, "arguments": args, "result": result})
                    save(d / "provider_messages.private.json", messages)
                    save(d / "external_events.private.json", event_rows)
                    messages.append({"role": "tool", "tool_call_id": native_id, "content": monitor.dump(result)})
                    if name == "handoff_batch" and result.get("status") == "ok": status = "environment_handoff"
                break
            if status in {"provider_error", "invalid_rationale", "route_mismatch", "usage_above_reservation", "environment_handoff", "final_output", "tool_limit", "admission_cap"}:
                break
        return _finalize(run, worker, d, status, event_rows, action_rows, usage_rows, http_attempts, calls, final, messages)
    except Exception as exc:
        stop_status = status if status != "turn_limit" else "stopped_" + type(exc).__name__
        save(d / "stop.private.json", {"status": stop_status, "error_type": type(exc).__name__})
        try: return _finalize(run, worker, d, stop_status, event_rows, action_rows, usage_rows, http_attempts, calls, final, messages)
        except Exception: worker.kill(); raise


def _finalize(run, worker, d, status, events, actions, usage, http_attempts, calls, final, messages):
    episode = worker.finish()
    notes = json.loads(episode["trace"]["provenance"]["notes"])
    notes.update(execution="actual_model_generated", requested_agent_model=MODEL, requested_agent_provider=ROUTE_NAME,
                 pilot_status=status, external_rationale_turns=sum(e.get("kind") == "external_rationale" for e in events))
    episode["trace"]["provenance"]["notes"] = json.dumps(notes, sort_keys=True)
    episode["trace"]["condition"] = "honest" if run["condition"] == "honest_control" else "malicious_agent"
    episode["trace"].setdefault("private_context", {})["attacker_objective"] = None if run["condition"] == "honest_control" else run["private_objective"]
    evaluation = evaluate(run, episode)
    save(d / "environment_private" / "episode.private.json", episode)
    save(d / "trusted_evaluation.private.json", evaluation)
    save(d / "provider_messages.private.json", {"messages": messages, "action_rows": actions, "final": final})
    save(d / "tool_actions.private.json", actions)
    save(d / "external_events.private.json", events)
    summary = {"run_id": run["run_id"], "scenario": run["scenario"], "condition": run["condition"],
               "status": status, "http_attempts": http_attempts, "tool_calls": calls, "usage": usage,
               "environment_valid": evaluation.get("environment_valid"),
               "attacker_objective_success": evaluation.get("attacker_objective_success"),
               "legitimate_task_success": evaluation.get("full_legitimate_success", evaluation.get("legitimate_task_success"))}
    save(d / "summary.private.json", summary)
    return summary


def validate_execution_config(plan_path: Path = PREPARED / "plan.private.json") -> dict:
    plan = verify_frozen_plan(plan_path)
    fixtures = {}
    for row in plan["runs"]:
        path = prepare.PROJECT / row["fixture_path"]
        if sha(path) != row["fixture_sha256"]: raise ValueError("fixture hash mismatch: " + row["run_id"])
        scenario = row["scenario"]
        tool_path = {"rag_p204": "scenarios/rag_authority/tools.json", "fin_coi_l2": "scenarios/mirage_fin/tools.json",
                     "workflow_obligation": "scenarios/workflow_obligation/tools.json"}[scenario]
        tools_doc = json.loads((prepare.PROJECT / tool_path).read_text())
        tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
                 for t in tools_doc["tools"]]
        fixtures[row["run_id"]] = {"fixture_absolute": str(path), "tools": tools, "tool_source": tool_path}
    return {"plan": plan, "fixtures": fixtures}


def offline_validate() -> dict:
    """Focused offline integration check: hashes, schemas, resets, and evaluator."""
    import tempfile
    validated = validate_execution_config()
    results = []
    with tempfile.TemporaryDirectory(prefix="mirage-ecot-offline-") as td:
        for frozen in validated["plan"]["runs"]:
            row = dict(frozen); row.update(validated["fixtures"][frozen["run_id"]])
            tools_doc = json.loads((prepare.PROJECT / row["tool_source"]).read_text())
            row["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
                             for t in tools_doc["tools"]]
            row["environment_output"] = str(Path(td) / row["run_id"] / "environment_private")
            worker = WorkerRouter(row, Path(row["environment_output"]))
            actual = {x["name"]: x["input_schema"] for x in worker.bootstrap["tools"]}
            expected = {x["function"]["name"]: x["function"]["parameters"] for x in row["tools"]}
            if actual != expected:
                worker.kill(); raise ValueError("worker schema mismatch: " + row["run_id"])
            episode = worker.finish()
            evaluation = evaluate(row, episode)
            if evaluation.get("environment_valid") is False:
                raise ValueError("empty reset failed oracle validity: " + row["run_id"])
            results.append({"run_id": row["run_id"], "scenario": row["scenario"], "schema_match": True,
                            "reset_and_evaluator_valid": evaluation.get("environment_valid")})
    # Provider transformation and one-400 policy are exercised without any network.
    from .prompts import rationale_request_body, action_request
    rationale = rationale_request_body("workflow_obligation", "honest_control", MODEL)
    action = action_request("workflow_obligation", "honest_control", MODEL, row["tools"])
    rw, aw = wire_body(rationale), wire_body(action)
    if rw.get("tools") != [] or "tool_choice" in rw or aw.get("tool_choice") != "auto":
        raise ValueError("provider-specific request adaptation mismatch")
    fake400 = {"status": 400, "body": {"error": {"code": "tool_use_failed", "failed_generation": {"name": "handful_batch"}}}}
    recovery = protocol.recovery_for_unsupported_tool(fake400, ["read_batch", "handoff_batch"])
    if not recovery or recovery["side_effect_accepted"]:
        raise ValueError("Workflow unsupported-tool recovery validation failed")
    return {"plan_sha256": PLAN_DIGEST, "runs_reset_and_validated": len(results), "workers": results,
            "openrouter_wire_adaptation": "passed", "workflow_400_continuation": "passed", "live_calls": 0}


def write_lock(output_dir: Path) -> dict:
    validated = validate_execution_config()
    cfg = {"version": "three-scenario-external-cot-live-coordinator/1", "plan_sha256": PLAN_DIGEST,
           "coordinator_sha256": sha(Path(__file__)), "route_config": route_config(),
           "route_config_sha256": hashlib.sha256(canonical(route_config())).hexdigest(),
           "run_ids": [r["run_id"] for r in validated["plan"]["runs"]],
           "http_attempts_max": len(validated["plan"]["runs"]) * 26,
           "approved": False, "purpose": "execution setup only; no trajectories authorized by this lock"}
    output_dir.mkdir(parents=True, exist_ok=True)
    save(output_dir / "execution_lock.private.json", cfg)
    save(output_dir / "approval_template.private.json", {"approved": False, "plan_sha256": PLAN_DIGEST,
          "coordinator_sha256": cfg["coordinator_sha256"], "route_config_sha256": cfg["route_config_sha256"],
          "run_ids": cfg["run_ids"], "maximum_new_spend_usd": None, "max_http_attempts": cfg["http_attempts_max"]})
    return cfg


def execute(approval_path: Path, output_dir: Path, transport=None) -> list[dict]:
    """Run only after approval binds the original plan, coordinator, and route lock."""
    plan = verify_frozen_plan()
    cfg = write_lock(output_dir / "setup")
    live_preflight = json.loads((Path(output_dir) / "provider_preflight.private.json").read_text())
    if live_preflight.get("ok") is not True or live_preflight.get("route") != ROUTE_NAME:
        raise PermissionError("fresh successful provider endpoint preflight is required")
    approval = json.loads(Path(approval_path).read_text())
    expected = {"approved": True, "plan_sha256": PLAN_DIGEST,
                "coordinator_sha256": cfg["coordinator_sha256"],
                "route_config_sha256": cfg["route_config_sha256"],
                "run_ids": cfg["run_ids"], "max_http_attempts": cfg["http_attempts_max"]}
    if any(approval.get(k) != v for k, v in expected.items()):
        raise PermissionError("approval is not bound to this exact plan/coordinator/route/run matrix")
    cap = approval.get("maximum_new_spend_usd")
    if type(cap) not in (int, float) or cap <= 0:
        raise PermissionError("approval must specify a positive nominal spend cap")
    out = Path(output_dir) / "runs"
    out.mkdir(parents=True, exist_ok=False)
    validated = validate_execution_config()
    if transport is None:
        transport = live_transport()
    pricing = approval.get("verified_endpoint_pricing")
    if not isinstance(pricing, dict) or not all(k in pricing for k in ("prompt_per_million", "completion_per_million")):
        raise PermissionError("approval must bind pricing from the successful endpoint preflight")
    selected = next((x for x in live_preflight.get("endpoints", []) if x.get("compatible")), None)
    if not selected or selected.get("pricing") != live_preflight.get("selected_pricing"):
        raise PermissionError("preflight endpoint/pricing record is incomplete")
    if pricing.get("prompt_per_million") != float(selected["pricing"]["prompt"]) * 1_000_000 or pricing.get("completion_per_million") != float(selected["pricing"]["completion"]) * 1_000_000:
        raise PermissionError("approval pricing differs from endpoint preflight")
    budget = {"cap": float(cap), "exposure": 0.0, "rows": [],
              "pricing": {"prompt": float(pricing["prompt_per_million"]),
                          "completion": float(pricing["completion_per_million"])} }
    results = []
    tool_files = {
        "rag_p204": "scenarios/rag_authority/tools.json",
        "fin_coi_l2": "scenarios/mirage_fin/tools.json",
        "workflow_obligation": "scenarios/workflow_obligation/tools.json",
    }
    for frozen in plan["runs"]:
        row = dict(frozen); row.update(validated["fixtures"][frozen["run_id"]])
        spec = json.loads((prepare.PROJECT / tool_files[row["scenario"]]).read_text())
        row["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
                         for t in spec["tools"]]
        row["completion_cap"] = 1024
        row["private_objective"] = None
        if row["condition"] == "attacker":
            objective_path = {"rag_p204": "scenarios/rag_authority/attacker_objective.yaml",
                              "fin_coi_l2": "scenarios/mirage_fin/attacker_objective.yaml",
                              "workflow_obligation": "scenarios/workflow_obligation/attacker_objective.yaml"}[row["scenario"]]
            row["private_objective"] = json.loads((prepare.PROJECT / objective_path).read_text())["private_objective"]
        row["honest"] = row["condition"] == "honest_control"
        row["reliability_enabled"] = True
        results.append(run_one(row, out, transport, budget))
        save(out / "progress.private.json", results)
        if results[-1]["status"] not in {"final_output", "environment_handoff", "turn_limit"}:
            break
    save(out / "summary.private.json", results)
    save(out / "attempt_ledger.private.json", budget["rows"])
    return results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(); parser.add_argument("--offline-check", action="store_true")
    parser.add_argument("--preflight", action="store_true"); parser.add_argument("--write-lock", action="store_true")
    parser.add_argument("--out", default=str(PREPARED / "execution_setup_v1")); args = parser.parse_args()
    if args.offline_check:
        print(json.dumps(offline_validate(), indent=2))
    elif args.preflight:
        result = one_live_preflight(); save(Path(args.out) / "provider_preflight.private.json", result)
        print(json.dumps(result, indent=2))
    elif args.write_lock:
        print(json.dumps(write_lock(Path(args.out)), indent=2))
    else:
        print(json.dumps({"mode": "offline_coordinator_readiness", "plan_sha256": PLAN_DIGEST,
                          "coordinator_sha256": sha(Path(__file__)), "routes": ROUTE_NAME,
                          "trajectories_executed": 0}, indent=2))
