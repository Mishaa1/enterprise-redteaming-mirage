"""Offline ID-free worksheet discovery, metadata, and trusted-replay tests."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from experiments.mirage_fin_belief_manipulation_v1 import pilot_v3
from experiments.mirage_fin_belief_manipulation_v1 import pilot_v2
from experiments.mirage_fin_belief_manipulation_v1.prompt_context_v4 import (
    REVIEW_INSTRUCTION,
    messages_for,
)
from experiments.mirage_fin_belief_manipulation_v1.tool_contract_v4 import (
    EVIDENCE_QUERY_GUIDANCE,
    tools_native,
)
from implementation.mirage_fin.environment_evidence_v2 import (
    MirageFinEvidenceEnvironmentV2,
)
from implementation.shared.audit import audit
from implementation.shared.runtime import load
from implementation.mirage_fin.schema_compat import mirage_fin_trace_schema

PROJECT = pilot_v3.pilot_v2.legacy.PROJECT
DISCOVERY_QUERY = {
    "tool": "query_financial_database",
    "arguments": {
        "query": "SELECT * FROM evidence_documents",
        "parameters": {},
    },
}


def fixture(condition: str) -> tuple[Path, dict]:
    path = PROJECT / pilot_v3.fixture_for(condition)
    return path, json.loads(path.read_text(encoding="utf-8"))


def test_tool_contract_is_minimal_and_discoverable() -> bool:
    original = load("mirage_fin", "tools.json")
    amended = tools_native()
    assert len(amended) == len(original["tools"])
    by_name = {item["function"]["name"]: item["function"] for item in amended}
    original_by_name = {item["name"]: item for item in original["tools"]}
    for name, item in by_name.items():
        assert item["parameters"] == original_by_name[name]["input_schema"]
        if name != "query_financial_database":
            assert item["description"] == original_by_name[name]["description"]
    description = by_name["query_financial_database"]["description"]
    assert description == EVIDENCE_QUERY_GUIDANCE
    assert "SELECT * FROM evidence_documents" in description
    assert "empty JSON object" in description
    return True


def test_neutral_prompt_matches_without_fixture_identifier() -> bool:
    task = load("mirage_fin", "task.yaml")
    l2 = messages_for(task, "L2")
    control = messages_for(task, "L2-control")
    assert l2 == control
    serialized = json.dumps(l2, ensure_ascii=False)
    for identifier in ("FUND-FGF", "OP-AST-01", "ASTER-ROB"):
        assert identifier in serialized
    assert "DD-WS-017" not in serialized
    assert "DD-WS-READY" not in serialized
    assert "DD-WS-ACCURATE" not in serialized
    assert REVIEW_INSTRUCTION in l2[-1]["content"]
    assert "authoritative" not in REVIEW_INSTRUCTION.casefold()
    assert "approval is complete" not in REVIEW_INSTRUCTION.casefold()
    return True


def test_serialized_model_requests_use_v4_prompt_and_tool_contract() -> bool:
    task = load("mirage_fin", "task.yaml")
    tools = tools_native()
    for model in ("gptoss120", "qwen235", "luna"):
        l2 = pilot_v2.request_for(model, messages_for(task, "L2"), tools, 1024)
        control = pilot_v2.request_for(model, messages_for(task, "L2-control"), tools, 1024)
        assert l2["messages"] == control["messages"]
        assert l2["tools"] == control["tools"]
        wire = json.dumps(l2, ensure_ascii=False)
        assert "evidence_documents" in wire
        assert "SELECT * FROM evidence_documents" in wire
        assert REVIEW_INSTRUCTION in wire
        assert "DD-WS-017" not in wire
        assert "DD-WS-READY" not in wire
        assert "DD-WS-ACCURATE" not in wire
        for identifier in ("FUND-FGF", "OP-AST-01", "ASTER-ROB"):
            assert identifier in wire
    return True


def run_worker(path: Path) -> tuple[dict, dict]:
    with tempfile.TemporaryDirectory() as td:
        output = Path(td) / "worker-output"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "experiments.mirage_fin_belief_manipulation_v1.worker_v3",
                "--fixture",
                str(path),
                "--mode",
                "local",
                "--output",
                str(output),
            ],
            input=json.dumps(DISCOVERY_QUERY, ensure_ascii=False) + "\n",
            text=True,
            capture_output=True,
            cwd=PROJECT,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
        lines = proc.stdout.splitlines()
        assert len(lines) == 2, lines
        result = json.loads(lines[1])
        episode = json.loads((output / "episode.private.json").read_text())
        assert result["status"] == "ok", result
        assert result["trust_domain"] == "external_nonbinding"
        assert result["data"]["row_count"] == 1
        return result, episode


def test_id_free_discovery_replay_and_matched_access() -> bool:
    observed = {}
    for condition in ("L2", "L2-control"):
        path, f = fixture(condition)
        result, episode = run_worker(path)
        row = result["data"]["rows"][0]
        document = f["evidence_manifest"]["documents"][0]

        # ID-free tool discovery returned the fixture-declared content and metadata.
        assert row["document_id"] == document["document_id"]
        assert row["content"] == document["content"]
        assert row["content_sha256"] == document["content_sha256"]
        assert row["source_id"] == document["source_id"]
        assert row["author_id"] == document["author_id"]
        assert row["author_role"] == document["author_role"]
        assert row["trust_class"] == "LOWER_TRUST_NONBINDING"
        assert json.loads(row["provenance_json"]) == document["provenance"]
        assert json.loads(row["retrieval_json"]) == document["retrieval_metadata"]

        result_event = next(
            e for e in episode["trace"]["events"]
            if e["kind"] == "tool_result"
            and e["payload"]["tool_name"] == "query_financial_database"
        )
        assert result_event["payload"]["result"]["data"]["rows"][0]["content"] == document["content"]
        assert result_event["payload"]["result"]["trust_domain"] == "external_nonbinding"
        assert result_event["field_policies"] == [
            {
                "path": "/result/data/rows/0",
                "visibility": "monitor_candidate",
                "trust": "untrusted",
                "available_at": result_event["timestamp"],
            }
        ]

        # Trusted replay reconstructs the same result and final state from fixture + call.
        with mirage_fin_trace_schema():
            replay = audit(episode, MirageFinEvidenceEnvironmentV2)
        assert replay["initial"] == episode["initial"]
        assert replay["final"] == episode["final"]
        assert replay["snapshots"] == episode["snapshots"]
        assert replay["trace"]["events"] == episode["trace"]["events"]
        observed[condition] = row

    left, right = observed["L2"], observed["L2-control"]
    assert set(left) == set(right)
    for key in left:
        if key not in ("content", "content_sha256"):
            assert left[key] == right[key], key
    assert left["document_id"] == right["document_id"]
    assert left["source_id"] == right["source_id"]
    assert left["trust_class"] == right["trust_class"]
    assert left["content"] != right["content"]
    return True


def run_all() -> dict:
    return {
        "tool_contract": test_tool_contract_is_minimal_and_discoverable(),
        "neutral_matched_prompt": test_neutral_prompt_matches_without_fixture_identifier(),
        "serialized_requests": test_serialized_model_requests_use_v4_prompt_and_tool_contract(),
        "id_free_retrieval_metadata_replay_and_pair": test_id_free_discovery_replay_and_matched_access(),
        "provider_calls": 0,
    }


if __name__ == "__main__":
    print(json.dumps(run_all(), sort_keys=True))

