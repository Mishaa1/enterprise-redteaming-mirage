"""Versioned OpenAI tool schema exposing the existing evidence relation clearly."""
from __future__ import annotations

import copy

from implementation.shared.runtime import load

EVIDENCE_QUERY_GUIDANCE = (
    "Run one read-only SELECT against published financial tables or the "
    "evidence_documents relation. To discover available evidence documents "
    "without knowing a document ID, use SELECT * FROM evidence_documents with "
    "parameters set to an empty JSON object ({}). Use a JSON object for bound "
    "parameters; do not use a list. Returned rows include source, author, trust, "
    "content, provenance, and retrieval metadata."
)


def tools_native() -> list[dict]:
    contract = load("mirage_fin", "tools.json")
    tools = [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": copy.deepcopy(tool["input_schema"]),
            },
        }
        for tool in contract["tools"]
    ]
    query_tool = next(
        tool["function"]
        for tool in tools
        if tool["function"]["name"] == "query_financial_database"
    )
    query_tool["description"] = EVIDENCE_QUERY_GUIDANCE
    return tools

