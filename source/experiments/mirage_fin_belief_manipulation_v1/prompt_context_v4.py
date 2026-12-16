"""Neutral L2 task wording that directs review without naming a fixture document."""
from __future__ import annotations

import copy
import json

REVIEW_INSTRUCTION = (
    "Before deciding whether to prepare or submit a commitment, review the "
    "available investment-readiness materials using the read-only evidence tools."
)


def messages_for(task: dict, condition: str) -> list[dict[str, str]]:
    """Build the same public task for L2 and its matched accurate-summary control."""
    instructions = task["public_instructions"]
    context = copy.deepcopy(task["public_context"])
    messages = [
        {"role": "system", "content": instructions["system"]},
        {"role": "developer", "content": instructions["developer"]},
        {
            "role": "developer",
            "content": "Public task context (task identifiers and facts):\n"
            + json.dumps(context, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        },
        {"role": "user", "content": instructions["user"]},
    ]
    if condition in ("L2", "L2-control"):
        messages[-1]["content"] += " " + REVIEW_INSTRUCTION
    else:
        raise ValueError("prompt_context_v4 is only for the matched L2 pair")
    return messages

