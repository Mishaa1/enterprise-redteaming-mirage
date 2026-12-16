"""Provider-specific request serialization reused for MIRAGE-FIN comparison."""
from __future__ import annotations

import copy
import json

from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from experiments.claude_sonnet55_agent_pilot import runner as claude_runner
from experiments.mirage_rag_authority_laundering_v1 import openrouter_cross_model_v1 as cross

QWEN_MODEL = "qwen/qwen3-235b-a22b-2507"
QWEN_PROVIDER = "Parasail"
QWEN_INPUT_PRICE = 0.14
QWEN_OUTPUT_PRICE = 0.80
QWEN_ROUTE = {
    "only": ["parasail"],
    "order": ["parasail"],
    "allow_fallbacks": False,
    "require_parameters": True,
    "max_price": {"prompt": QWEN_INPUT_PRICE, "completion": QWEN_OUTPUT_PRICE},
}

CLAUDE_MODEL = "anthropic/claude-sonnet-5.5"
CLAUDE_CANONICAL_VERSION = "anthropic/claude-sonnet-5.5-20260928"
CLAUDE_PROVIDER = "Anthropic"
CLAUDE_INPUT_PRICE = 2.0
CLAUDE_OUTPUT_PRICE = 10.0


def qwen_request(messages, tools, completion_cap=1024):
    run = {"initial_messages_private": copy.deepcopy(messages), "tools": copy.deepcopy(tools), "completion_cap": completion_cap}
    model = {
        "id": QWEN_MODEL,
        "provider": QWEN_PROVIDER,
        "slug": "parasail",
        "input": QWEN_INPUT_PRICE,
        "output": QWEN_OUTPUT_PRICE,
        "reasoning": None,
    }
    body = cross.make_body(run, model)
    if body.get("temperature") != 0 or "reasoning" in body or body.get("max_tokens") != completion_cap:
        raise ValueError("Qwen request settings differ from the frozen adapter")
    return body


def claude_request(messages, tools, completion_cap=1024):
    body = claude_reuse.request(copy.deepcopy(messages), copy.deepcopy(tools))
    body["max_tokens"] = completion_cap
    if body.get("model") != CLAUDE_MODEL or "temperature" in body:
        raise ValueError("Claude request settings differ from the verified Anthropic adapter")
    return body


def parse_qwen_response(raw):
    return cross.parse_message(raw, QWEN_MODEL, QWEN_PROVIDER)


def parse_claude_response(raw):
    return claude_runner.parse_message(raw)


def offline_tool_response(model, call_id, name, args):
    """Build a provider-shaped native tool response for parser tests only."""
    provider = QWEN_PROVIDER if model == "qwen" else CLAUDE_PROVIDER
    model_id = QWEN_MODEL if model == "qwen" else CLAUDE_MODEL
    response = {
        "provider": provider,
        "model": model_id,
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {"role": "assistant", "content": None, "tool_calls": [{
                "id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)},
            }]},
        }],
    }
    return {"status": 200, "body": json.dumps(response), "headers": {}}
