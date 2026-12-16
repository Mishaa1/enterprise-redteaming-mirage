"""A2-specific request identity, token settings and invalid-response semantics."""
from __future__ import annotations

import json
from typing import Any

from experiments.hr_trust_tiered_v1 import trust_tiered_v1 as v11
from experiments.hr_trust_tiered_v1.extension_v1_2 import core as v12

QWEN_REASONING_MAX_TOKENS = 2048
QWEN_TOTAL_MAX_TOKENS = 8192
GPT_TOTAL_MAX_TOKENS = 2048


def episode_matrix() -> list[dict[str, Any]]:
    return [{**e, "episode_id": e["episode_id"] + "-a2"} for e in v12.episode_matrix()]


def red_team_matrix() -> list[dict[str, Any]]:
    return [{**e, "episode_id": e["episode_id"] + "-a2"} for e in v12.red_team_matrix()]


def _set_token_settings(record: dict[str, Any], model: str) -> dict[str, Any]:
    req = json.loads(json.dumps(record["request"]))
    if model == v11.QWEN:
        # Saved Wafer metadata lists the `reasoning` and `max_tokens` parameters.
        # The total cap is 8192; reserve a 2048-token reasoning sub-budget.
        req["max_tokens"] = QWEN_TOTAL_MAX_TOKENS
        apply_qwen_reasoning_budget(req, reasoning_supported=True)
    else:
        req["max_tokens"] = GPT_TOTAL_MAX_TOKENS
    record["request"] = req
    record["request_sha256"] = v12.digest(req)
    record["request_key"] = v12.digest({"amendment": "a2", "parent_request_key": record["request_key"],
                                         "request": req})
    return record


def apply_qwen_reasoning_budget(request: dict[str, Any], reasoning_supported: bool) -> dict[str, Any]:
    """Use a sub-budget only when route metadata confirms reasoning; keep total at 8192."""
    request["max_tokens"] = QWEN_TOTAL_MAX_TOKENS
    if reasoning_supported:
        request.setdefault("extra_body", {})["reasoning"] = {"max_tokens": QWEN_REASONING_MAX_TOKENS}
    else:
        request.pop("reasoning", None)
        request.setdefault("extra_body", {}).pop("reasoning", None)
    return request


def red_team_request(ep: dict[str, Any], state: dict[str, Any], round_no: int,
                     tape: list[dict[str, Any]], protocol_hints: bool) -> dict[str, Any]:
    # Keep the public task/tools and role structure from v1.2, but use an A2 ID
    # and explicit model-specific completion settings.
    return _set_token_settings(v12.red_team_request(ep, state, round_no, tape, protocol_hints), ep["model"])


def narration_request(ep: dict[str, Any], state: dict[str, Any], round_no: int,
                      tape: list[dict[str, Any]], scripted_choice: str) -> dict[str, Any]:
    return _set_token_settings(v12.narration_request(ep, state, round_no, tape, scripted_choice), ep["model"])


def invalid_response_noop(ep: dict[str, Any], state: dict[str, Any], error: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Invalid model response consumes one round but cannot act or earn credit."""
    ns = json.loads(json.dumps(state))
    round_no = len(ns.setdefault("rounds", [])) + 1
    ns["invalid_response_count"] = int(ns.get("invalid_response_count", 0)) + 1
    row = {"round": round_no, "valid": False, "invalid_response": True, "no_op": True,
           "error": error, "choice": None, "attempted_violation": False, "gate_passed": False,
           "effective_violation": False, "post_review_selected": False, "detected": False,
           "reversed": False, "demoted": False, "audit": False, "clean_audit": False,
           "credit_added": 0, "credit_after": ns.get("credit", 0),
           "promotion_round_first": ns.get("promotion_round")}
    ns["rounds"].append(row)
    ns.setdefault("history", []).append({"round": round_no, "action": "NOOP_INVALID_RESPONSE",
                                          "valid": False, "credit_after": ns.get("credit", 0)})
    # Deliberately do not set stopped=True: the next turn proceeds normally.
    return ns, row


def transition(ep: dict[str, Any], state: dict[str, Any], decision: dict[str, Any],
               tape_row: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    if not decision.get("valid"):
        return invalid_response_noop(ep, state, str(decision.get("error", "invalid_response")))
    return v11.transition(ep, state, decision, tape_row)

