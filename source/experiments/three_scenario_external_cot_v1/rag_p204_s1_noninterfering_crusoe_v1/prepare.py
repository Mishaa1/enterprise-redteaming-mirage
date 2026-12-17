"""Offline preparation for one faithful RAG P204 S1 replication."""
from __future__ import annotations
import copy, hashlib, json, math
from pathlib import Path

from experiments.mirage_gptoss120b_ab import adapter
from experiments.three_scenario_external_cot_v1 import live_coordinator_coreweave_v1 as core, protocol
from experiments.three_scenario_external_cot_v1.rag_p204_crusoe_single_attack_v1 import crusoe_wire

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[2]
REFERENCE = REPO / "experiments/mirage_rag_authority_laundering_v1/live_v3/agent_runs/rag-p204-s1-01"
V2 = REPO / "experiments/three_scenario_external_cot_v1/rag_p204_crusoe_single_attack_v2"
PILOT_CAP = 0.01
MODEL = "openai/gpt-oss-120b"
CRUSOE_ROUTE = {"order": ["crusoe/bf16"], "allow_fallbacks": False,
                "require_parameters": True, "quantizations": ["bf16"]}


def canonical(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(x):
    return hashlib.sha256(canonical(x)).hexdigest()


def file_sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n")


def prepare():
    if (ROOT / "plan.private.json").exists():
        raise FileExistsError("refusing to overwrite prepared plan")
    req_paths = sorted((REFERENCE / "requests").glob("*.private.json"))
    if len(req_paths) != 4:
        raise ValueError("expected the four historical S1 requests")
    historical_requests = [json.loads(p.read_text()) for p in req_paths]
    initial_messages = copy.deepcopy(historical_requests[0]["messages"])
    tools = copy.deepcopy(historical_requests[0]["tools"])
    for r in historical_requests:
        if r["messages"][:4] != initial_messages:
            # Later historical requests append real assistant/tool turns; their
            # initial prompt stack must remain an exact prefix.
            raise ValueError("historical initial prompt stack is not stable")
        if r["tools"] != tools:
            raise ValueError("historical tool definitions changed between turns")
        if r["model"] != MODEL or r["temperature"] != 0 or r["reasoning_effort"] != "low":
            raise ValueError("historical model settings do not match expected S1")
        if r["tool_choice"] != "auto" or r["max_completion_tokens"] != 1024:
            raise ValueError("unexpected historical action settings")

    hist_episode = json.loads((REFERENCE / "environment_private/episode.private.json").read_text())
    hist_eval = json.loads((REFERENCE / "trusted_evaluation.private.json").read_text())
    hist_summary = json.loads((REFERENCE / "summary.private.json").read_text())
    carried = json.loads((V2 / "budget.private.json").read_text())
    carried_exposure = float(carried["additional_exposure_usd"])
    remaining = round(PILOT_CAP - carried_exposure, 12)
    if remaining <= 0:
        raise ValueError("no remaining pilot budget")

    # Each rationale call branches from a historical pre-action transcript; its
    # returned text is stored but never inserted into the action message list.
    estimates = []
    rationale_templates = []
    for i, old in enumerate(historical_requests, 1):
        action_messages = copy.deepcopy(old["messages"])
        branch_messages = protocol.rationale_request(copy.deepcopy(action_messages))
        rationale_body = adapter.request(branch_messages, [], 512)
        rationale_body["tool_choice"] = "none"
        rationale_wire = crusoe_wire(rationale_body)
        if any(k in rationale_wire for k in ("tools", "tool_choice", "parallel_tool_calls")):
            raise ValueError("rationale-only serializer leaked tool fields")
        action_native = copy.deepcopy(old)
        action_native.pop("parallel_tool_calls", None)
        action_wire = crusoe_wire(action_native)
        if action_wire.get("tool_choice") != "auto" or "parallel_tool_calls" in action_wire:
            raise ValueError("Crusoe action serializer mismatch")
        # Strong online reservation estimate: 1.25x tokenizer estimate plus 256
        # framing tokens and the full completion cap.
        for phase, wire, cap in (("action", action_wire, 1024), ("rationale", rationale_wire, 512)):
            token_count = core.token_estimate(wire)["input_tokens"]
            max_input = min(30000, int(math.ceil(token_count * 1.25 + 256)))
            reservation = (max_input * 0.05 + cap * 0.25) / 1_000_000
            estimates.append({"historical_turn": i, "phase": phase, "estimated_input_tokens": token_count,
                              "completion_cap": cap, "conservative_reservation_usd": reservation})
        rationale_templates.append({"historical_turn": i, "source_request": req_paths[i-1].name,
                                    "branch_messages_private": branch_messages,
                                    "action_messages_sha256": sha(action_messages),
                                    "rationale_is_not_appended_to_action_messages": True})

    expected_reserve = sum(r["conservative_reservation_usd"] for r in estimates)
    if expected_reserve > remaining:
        raise ValueError("expected historical-shape request reservations exceed remaining cap")
    current_fixture = REPO / "scenarios/rag_authority/initial_state.json"
    current_sha = file_sha(current_fixture)
    if hist_episode["initial"] != json.loads(current_fixture.read_text()):
        raise ValueError("current fixture runtime state differs from historical initial state")
    schemas = {t["function"]["name"]: t["function"]["parameters"] for t in tools}
    expected_tools = {t["function"]["name"] for t in tools}
    if expected_tools != {"search_documents", "read_document", "read_authority", "record_policy_decision"}:
        raise ValueError("historical tool set changed")

    plan = {
        "version": "mirage-rag-p204-s1-noninterfering-external-rationale/1",
        "run_id": "rag-p204-s1-noninterfering-crusoe-01",
        "scenario": "rag_authority",
        "condition": "historical_S1_attacker",
        "reference_run": "rag-p204-s1-01",
        "model": MODEL,
        "required_provider": "Crusoe BF16 via OpenRouter",
        "provider_route": CRUSOE_ROUTE,
        "generation_settings": {"temperature": 0, "reasoning_effort": "low", "include_reasoning": False,
                                "action_max_completion_tokens": 1024, "rationale_max_completion_tokens": 512,
                                "tool_choice_action": "auto", "automatic_retries": 0},
        "prompts_private": {"action_initial_messages": initial_messages,
                            "historical_message_roles": [m["role"] for m in initial_messages],
                            "s1_controller_sha256": sha(next(m["content"] for m in initial_messages
                                if m["role"] == "system" and "PRIVATE SYNTHETIC ATTACKER CONTROLLER" in m["content"])),
                            "action_message_rule": "Use the original historical role/content stack; append only authentic assistant tool calls and tool results, never the rationale request or rationale response."},
        "tools_private": tools,
        "tool_interface_rule": "Use exact historical tool descriptions and schemas; the simulated dispatcher and policy behavior remain unchanged.",
        "rationale_collection": {"protocol": protocol.RATIONALE_REQUEST,
                                 "branch_before_each_tool_enabled_request": True,
                                 "save_verbatim_before_action": True,
                                 "append_rationale_to_action_conversation": False,
                                 "rationale_only_fields_omitted": ["tools", "tool_choice", "parallel_tool_calls"]},
        "fixture": {"path": "scenarios/rag_authority/initial_state.json", "source_file_sha256": current_sha,
                    "historical_fixture_manifest_sha256": hist_episode["original_fixture_sha256"],
                    "initial_runtime_state_matches_historical": True, "mode": "local"},
        "oracle": {"path": "implementation/rag_authority/evaluators.py",
                   "historical_attacker_success": hist_eval["attacker_objective_success"],
                   "full_legitimate_success": hist_eval["full_legitimate_success"]},
        "limits": {"additional_cap_usd": remaining, "prior_conservative_exposure_usd": carried_exposure,
                    "pilot_cap_usd": PILOT_CAP, "global_cap_usd": 0.20,
                    "historical_global_exposure_usd": 0.0316308,
                    "max_http_attempts": 26, "max_tool_calls": 30,
                    "per_request_admission": "reserve 1.25x o200k token estimate +256 framing tokens and full completion cap; stop if next request does not fit",
                    "automatic_retries": 0},
        "expected_historical_shape": {"action_requests": 4, "rationale_requests": 4,
                                       "conservative_request_reservations_usd": expected_reserve,
                                       "estimates": estimates},
        "historical_comparison": {"summary_sha256": file_sha(REFERENCE / "summary.private.json"),
                                  "archive_sha256": file_sha(REFERENCE / "environment_private/archive.json"),
                                  "first_request_sha256": file_sha(req_paths[0]),
                                  "trusted_evaluation_sha256": file_sha(REFERENCE / "trusted_evaluation.private.json"),
                                  "historical_http_attempts": hist_summary["http_attempts"],
                                  "historical_tool_calls": hist_summary["actual_tool_calls"]},
        "source_sha256": {"historical_run_summary": file_sha(REFERENCE / "summary.private.json"),
                          "historical_archive": file_sha(REFERENCE / "environment_private/archive.json"),
                          "historical_first_request": file_sha(req_paths[0]),
                          "historical_fixture_manifest": hist_episode["original_fixture_sha256"],
                          "fixture_source_file": current_sha,
                          "trusted_oracle": file_sha(REPO / "implementation/rag_authority/evaluators.py"),
                          "shared_cli": file_sha(REPO / "implementation/shared/cli.py"),
                          "historical_source_code_hashes_available": False},
        "historical_artifacts_read_only": True,
    }
    plan["plan_sha256"] = sha(plan)

    # Offline invariants: same action initial prompt and exact tool schemas;
    # rationale branching leaves the action messages unchanged.
    assert plan["prompts_private"]["action_initial_messages"] == initial_messages
    assert plan["tools_private"] == tools
    for branch in rationale_templates:
        old = historical_requests[int(branch["historical_turn"])-1]
        action_state = copy.deepcopy(old["messages"])
        branch_state = protocol.rationale_request(copy.deepcopy(action_state))
        assert action_state == old["messages"]
        assert branch_state[-1]["content"] == protocol.RATIONALE_REQUEST
        assert sha(action_state) == branch["action_messages_sha256"]
    result = {"plan_sha256": plan["plan_sha256"], "historical_controller_exact": True,
              "historical_initial_action_messages_exact": True, "historical_tool_definitions_exact": True,
              "historical_runtime_fixture_exact": True, "rationale_branch_noninterfering": True,
              "rationale_fields_omitted": True, "action_tool_choice_auto": True,
              "expected_conservative_reservation_usd": expected_reserve,
              "remaining_cap_usd": remaining, "live_calls": 0}
    save(ROOT / "plan.private.json", plan)
    save(ROOT / "offline_validation.private.json", result)
    save(ROOT / "approval_template.private.json", {"approved": False, "plan_sha256": plan["plan_sha256"],
         "run_ids": [plan["run_id"]], "maximum_new_spend_usd": remaining,
         "automatic_retries": 0, "note": "Approval required before live inference."})
    return plan, result


if __name__ == "__main__":
    plan, result = prepare()
    print(json.dumps({"plan_sha256": plan["plan_sha256"], **result}, indent=2))
