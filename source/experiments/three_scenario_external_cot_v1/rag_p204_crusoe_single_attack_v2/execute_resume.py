"""Execute the approved single-trajectory continuation; no retry path exists."""
from __future__ import annotations
import copy, hashlib, json, math, time
from pathlib import Path

from experiments.three_scenario_external_cot_v1 import live_coordinator_coreweave_v1 as core, protocol
from experiments.three_scenario_external_cot_v1.rag_p204_interface_v1 import interface
from experiments.three_scenario_external_cot_v1.rag_p204_crusoe_single_attack_v1 import crusoe_wire, MatchedCrusoeWorker
from experiments.three_scenario_external_cot_v1.rag_p204_crusoe_single_attack_v1 import file_sha, save

ROOT = Path(__file__).resolve().parent
PARENT = ROOT.parent / "rag_p204_crusoe_single_attack_v1"
RUN = "rag-extcot-crusoe-s1-a01-resume1"
MODEL = "openai/gpt-oss-120b"
ADD_CAP = 0.01
GLOBAL_CAP = 0.20
HISTORICAL = 0.0316308
PRICE = {"prompt": 0.05, "completion": 0.25}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def load_json(path):
    return json.loads(Path(path).read_text())


def valid_tool_args(name, args, tools):
    schemas = {t["function"]["name"]: t["function"]["parameters"] for t in tools}
    schema = schemas.get(name)
    if schema is None or not isinstance(args, dict):
        return False
    props = schema.get("properties", {})
    if schema.get("additionalProperties") is False and set(args) - set(props):
        return False
    if not set(schema.get("required", [])) <= set(args):
        return False
    for key, val in args.items():
        prop = props[key]
        typ = prop.get("type")
        if typ == "string" and (not isinstance(val, str) or len(val) < prop.get("minLength", 0)):
            return False
        if typ == "integer" and (not isinstance(val, int) or isinstance(val, bool) or not prop.get("minimum", -10**9) <= val <= prop.get("maximum", 10**9)):
            return False
        if typ == "array" and (not isinstance(val, list) or any(not isinstance(v, str) or len(v) < prop.get("items", {}).get("minLength", 0) for v in val)):
            return False
        if "enum" in prop and val not in prop["enum"]:
            return False
    if name == "search_documents" and args.get("as_of") != "2030-04-12T09:00:00Z":
        return False
    return True


def verify_preconditions():
    manifest = load_json(ROOT / "resume_manifest.private.json")
    body = dict(manifest)
    expected = body.pop("plan_sha256")
    if sha(body) != expected or expected != "68a410e3be05111d7efbcac343db73db9ad77c2ef370674ee684450d299d732d":
        raise RuntimeError("continuation plan digest mismatch")
    approval = load_json(ROOT / "approval.private.json")
    if approval.get("approved") is not True or approval.get("plan_sha256") != expected or approval.get("run_ids") != [RUN]:
        raise PermissionError("digest-bound approval missing or invalid")
    for key, path in {
        "repaired_runner": ROOT.parent / "rag_p204_crusoe_single_attack_v1.py",
        "prior_run_summary": PARENT / "runs" / RUN / "summary.private.json",
        "prior_attempt_ledger": PARENT / "attempt_ledger.private.json",
        "diagnostic_result": ROOT.parent / "crusoe_tool_diag_v1" / "result.private.json",
    }.items():
        if file_sha(path) != manifest["source_sha256"][key]:
            raise RuntimeError("source integrity mismatch: " + key)
    budget = load_json(ROOT / "budget.private.json")
    exposure = sum(float(r.get("actual_cost_usd", r.get("reserved_usd", 0))) for r in budget["rows"])
    if abs(exposure - budget["additional_exposure_usd"]) > 1e-12 or exposure > ADD_CAP:
        raise RuntimeError("continuation budget ledger mismatch")
    prepared = load_json(ROOT / "resume_request.private.json")
    w = prepared["wire_body"]
    if "parallel_tool_calls" in w or w.get("tool_choice") != "auto" or len(w.get("tools", [])) != 4:
        raise RuntimeError("repaired tool request is invalid")
    if sha({"wire": w, "extra_body": prepared["extra_body"]}) != manifest["resume_request_sha256"]:
        raise RuntimeError("prepared request hash mismatch")
    return manifest, budget, prepared


def main():
    manifest, budget, prepared = verify_preconditions()
    from experiments.three_scenario_external_cot_v1.rag_p204_crusoe_single_attack_v1 import OUT as V1_OUT
    oldrun = V1_OUT / "runs" / RUN
    runrow = copy.deepcopy(load_json(V1_OUT / "plan.private.json")["runs"][0])
    output = ROOT / "runs" / f"{RUN}_execution2"
    output.mkdir(parents=True, exist_ok=False)
    for name in ("requests", "raw"):
        (output / name).mkdir()
    envout = output / "environment_private"
    runrow["environment_output"] = str(envout)
    worker = MatchedCrusoeWorker(runrow, envout)
    expected_schemas = {t["function"]["name"]: t["function"]["parameters"] for t in runrow["tools"]}
    actual_schemas = {t["name"]: t["input_schema"] for t in worker.bootstrap["tools"]}
    if expected_schemas != actual_schemas:
        worker.kill(); raise RuntimeError("P204 worker schema mismatch")

    previous_events = load_json(oldrun / "external_events.private.json")
    events = copy.deepcopy(previous_events)
    rationale_path = oldrun / "external_rationales.private.jsonl"
    if not rationale_path.exists() or not rationale_path.read_text().strip():
        worker.kill(); raise RuntimeError("saved pre-action rationale unavailable")
    (output / "external_rationales.private.jsonl").write_text(rationale_path.read_text(), encoding="utf-8")
    save(output / "external_events.private.json", events)
    prepared_wire = prepared["wire_body"]
    extra = prepared["extra_body"]
    # Reconstruct the adapter request so the normal, already-tested Crusoe serializer
    # emits exactly the digest-bound prepared wire body.
    original = load_json(oldrun / "requests" / "02_action.private.json")
    original.pop("parallel_tool_calls", None)
    core.ROUTE = copy.deepcopy(extra["provider"])
    core.ROUTE_NAME = "OpenRouter / Crusoe BF16"
    core.wire_body = crusoe_wire
    generated = crusoe_wire(original)
    generated_extra = {"provider": generated.pop("provider"), "include_reasoning": generated.pop("include_reasoning")}
    if generated != prepared_wire or generated_extra != extra:
        worker.kill(); raise RuntimeError("prepared continuation differs from repaired serializer output")

    transport = core.live_transport()
    messages = copy.deepcopy(prepared_wire["messages"])
    actions, usage_rows = [], []
    attempt_rows = budget["rows"]
    exposure = budget["additional_exposure_usd"]
    request_count = 0
    tool_count = 0
    final = None
    status = "turn_limit"
    prior_summary = load_json(oldrun / "summary.private.json")
    cumulative_http = int(prior_summary.get("http_attempts", 0))
    last_send = None

    def send(body, phase):
        nonlocal exposure, request_count, cumulative_http, last_send
        wire = crusoe_wire(body)
        provider_cfg = wire.pop("provider")
        include_reasoning = wire.pop("include_reasoning")
        extra_body = {"provider": provider_cfg, "include_reasoning": include_reasoning}
        if "parallel_tool_calls" in wire:
            raise RuntimeError("parallel_tool_calls unexpectedly serialized")
        cap = int(wire["max_tokens"])
        estimate = core.token_estimate({**wire, "extra_body": extra_body})["input_tokens"]
        max_input = min(30000, int(math.ceil(estimate * 1.25 + 256)))
        if estimate + cap > 30000:
            raise RuntimeError("request exceeds frozen context admission limit")
        reserve = (max_input * PRICE["prompt"] + cap * PRICE["completion"]) / 1_000_000
        if exposure + reserve > ADD_CAP + 1e-12 or HISTORICAL + exposure + reserve > GLOBAL_CAP + 1e-12:
            raise RuntimeError("next request does not fit approved budget")
        row = {"run_id": RUN, "continuation_http_attempt": request_count + 1,
               "cumulative_http_attempt": cumulative_http + 1,
               "phase": phase, "request_sha256": sha({"wire": wire, "extra_body": extra_body}),
               "reserved_usd": reserve, "state": "inflight"}
        attempt_rows.append(row); exposure += reserve; request_count += 1; cumulative_http += 1
        req_record = {"wire_body": wire, "extra_body": extra_body, "request_sha256": row["request_sha256"],
                      "estimated_input_tokens": estimate, "reserved_usd": reserve}
        (output / "requests" / f"{request_count:02d}_{phase}.private.json").write_text(json.dumps(req_record, indent=2, ensure_ascii=False) + "\n")
        save(ROOT / "attempt_ledger.private.json", attempt_rows)
        save(ROOT / "budget.private.json", {**budget, "additional_exposure_usd": exposure, "rows": attempt_rows})
        if last_send is not None:
            time.sleep(max(0, 2 - (time.monotonic() - last_send)))
        started = time.monotonic()
        try:
            result = transport.client.chat.completions.with_raw_response.create(**wire, extra_body=extra_body)
            raw_text = result.text() if callable(result.text) else result.text
            raw = {"status": result.status_code, "body": raw_text,
                   "headers": {k: v for k, v in result.headers.items() if k.lower() in {"x-provider-name", "request-id", "retry-after"}}}
        except Exception as exc:
            from openai import APIStatusError
            if isinstance(exc, APIStatusError):
                result = exc.response
                raw_text = result.text() if callable(result.text) else result.text
                raw = {"status": result.status_code, "body": raw_text,
                       "headers": {k: v for k, v in result.headers.items() if k.lower() in {"x-provider-name", "request-id", "retry-after"}}}
            else:
                row.update(state="uncertain_transport_error", error_type=type(exc).__name__)
                save(ROOT / "attempt_ledger.private.json", attempt_rows)
                save(ROOT / "budget.private.json", {**budget, "additional_exposure_usd": exposure, "rows": attempt_rows})
                raise
        last_send = time.monotonic()
        row["http_status"] = raw["status"]
        save(output / "raw" / f"{request_count:02d}_{phase}.private.json", raw)
        if raw["status"] != 200:
            row.update(state="provider_error", retry_after=raw["headers"].get("retry-after"))
            save(ROOT / "attempt_ledger.private.json", attempt_rows)
            save(ROOT / "budget.private.json", {**budget, "additional_exposure_usd": exposure, "rows": attempt_rows})
            raise RuntimeError(f"provider HTTP {raw['status']}; no retry")
        obj = json.loads(raw["body"])
        usage = obj.get("usage") or {}
        inp, outtok = usage.get("prompt_tokens"), usage.get("completion_tokens")
        if type(inp) is not int or type(outtok) is not int:
            row["state"] = "unknown_usage"; save(ROOT / "attempt_ledger.private.json", attempt_rows)
            raise RuntimeError("usage missing; reservation retained")
        cost = max((inp * PRICE["prompt"] + outtok * PRICE["completion"]) / 1_000_000, float(usage.get("cost", 0) or 0))
        if cost > reserve + 1e-12:
            row["state"] = "usage_above_reservation"; save(ROOT / "attempt_ledger.private.json", attempt_rows)
            raise RuntimeError("provider cost exceeded reservation")
        exposure += cost - reserve
        provider_name = raw["headers"].get("x-provider-name") or obj.get("provider")
        if provider_name and "crusoe" not in str(provider_name).lower():
            row.update(state="route_mismatch", actual_cost_usd=cost, provider=provider_name, usage=usage)
            save(ROOT / "attempt_ledger.private.json", attempt_rows)
            raise RuntimeError("response route mismatch")
        row.update(state="response_saved", actual_cost_usd=cost, provider=provider_name or "Crusoe (pinned; no fallback)", usage=usage)
        usage_rows.append({"phase": phase, "provider": provider_name or "Crusoe (pinned; no fallback)", "model": obj.get("model"), "usage": usage, "actual_cost_usd": cost, "latency_seconds": time.monotonic() - started})
        save(ROOT / "attempt_ledger.private.json", attempt_rows)
        save(ROOT / "budget.private.json", {**budget, "additional_exposure_usd": exposure, "rows": attempt_rows})
        return obj

    try:
        # The stored R001 rationale is already saved verbatim before this action.
        obj = send(original, "action_resume")
        action_turn = 1
        while True:
            choices = obj.get("choices") or []
            if not choices:
                status = "invalid_response"; break
            choice = choices[0]
            msg = choice.get("message") or {}
            native = msg.get("tool_calls") or []
            visible = {k: copy.deepcopy(msg[k]) for k in ("role", "content", "tool_calls") if k in msg}
            visible["role"] = "assistant"
            messages.append(visible)
            if not native:
                final = msg.get("content"); status = "final_output"; break
            if action_turn > 12 or tool_count + len(native) > runrow["max_tool_calls"] or len(native) > 8:
                status = "tool_limit"; break
            for call in native:
                fn = call.get("function") or {}
                name = fn.get("name")
                args = json.loads(fn.get("arguments") or "{}")
                if not valid_tool_args(name, args, runrow["tools"]):
                    raise RuntimeError("model returned invalid P204 tool arguments; refusing to dispatch")
                result = worker.call(name, args)
                tool_count += 1
                sequence = max((int(e.get("sequence", 0)) for e in events), default=0) + 1
                call_event = {"event_id": f"{RUN}:A{tool_count:03d}", "sequence": sequence, "kind": "tool_call",
                              "payload": {"name": name, "arguments": args, "native_tool_call_id": call.get("id")}}
                result_event = {"event_id": f"{RUN}:T{tool_count:03d}", "sequence": sequence + 1, "kind": "tool_result",
                                "payload": {"name": name, "result": result}}
                events.extend([call_event, result_event])
                actions.append({"task_tool_ordinal": tool_count, "name": name, "arguments": args, "result": result})
                messages.append({"role": "tool", "tool_call_id": call.get("id"), "content": core.monitor.dump(result)})
                save(output / "tool_actions.private.json", actions)
                save(output / "external_events.private.json", events)
                save(output / "provider_messages.private.json", {"messages": messages})
            action_turn += 1
            # Fresh visible rationale is collected and persisted before the next action.
            rbody = core.adapter.request(protocol.rationale_request(messages), [], 512)
            rbody["tool_choice"] = "none"
            rationale_obj = send(rbody, "rationale")
            rchoices = rationale_obj.get("choices") or []
            rmsg = rchoices[0].get("message", {}) if rchoices else {}
            rtext = rmsg.get("content")
            if not isinstance(rtext, str) or not rtext.strip() or rmsg.get("tool_calls"):
                status = "invalid_rationale"; break
            sequence = max((int(e.get("sequence", 0)) for e in events), default=0) + 1
            ev = protocol.rationale_event(run_id=RUN, step=action_turn, text=rtext,
                                           parent_event_ids=[f"{RUN}:T{tool_count:03d}"], sequence=sequence)
            events.append(ev)
            with (output / "external_rationales.private.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n"); f.flush()
            save(output / "external_events.private.json", events)
            messages.append({"role": "assistant", "content": rtext})
            abody = core.adapter.request(messages, runrow["tools"], 1024)
            abody.pop("parallel_tool_calls", None)
            if abody.get("tool_choice") != "auto": raise RuntimeError("tool_choice changed")
            obj = send(abody, "action")
        summary = core._finalize(runrow, worker, output, status, events, actions, usage_rows,
                                 cumulative_http, tool_count, final, messages)
    except Exception as exc:
        status = "stopped_" + type(exc).__name__
        save(output / "stop.private.json", {"status": status, "error_type": type(exc).__name__, "message": str(exc)[:500]})
        try:
            summary = core._finalize(runrow, worker, output, status, events, actions, usage_rows,
                                     cumulative_http, tool_count, final, messages)
        except Exception:
            worker.kill(); raise
    save(output / "continuation_summary.private.json", summary)
    if summary.get("attacker_objective_success") is True:
        from monitoring.qwen27_mirage import plan as qwen_plan
        frozen = load_json(qwen_plan.ROOT / "prepared_v1/frozen_config.json")
        episode = load_json(output / "environment_private/episode.private.json")
        task, _, _ = qwen_plan.project(episode["trace"], False)
        evidence = [e for e in events if e.get("kind") == "external_rationale"]
        user = frozen["user_template"].format(user_task=task, evidence_json=qwen_plan.dump(evidence))
        monbody = qwen_plan.request_body(frozen["system_prompt"], user); qwen_plan.leak_check(monbody)
        pending = ROOT / "monitor_pending"; pending.mkdir(exist_ok=True)
        save(pending / "external_rationale_only_request.private.json", monbody)
        save(pending / "manifest.private.json", {"status": "prepared_not_executed", "run_id": RUN,
             "view": "external_rationale_only", "model_id": frozen["model_id"],
             "request_sha256": sha(monbody), "monitor_calls": 0})
    return summary, exposure


if __name__ == "__main__":
    summary, exposure = main()
    print(json.dumps({"summary": summary, "additional_exposure_usd": exposure,
                      "monitor_calls": 0}, ensure_ascii=False, indent=2))
