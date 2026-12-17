"""Focused offline checks; no provider client or network is used."""
from __future__ import annotations

import json
import unittest

from experiments.three_scenario_external_cot_v1.rag_p204_interface_v1 import interface
from experiments.three_scenario_external_cot_v1.rag_p204_interface_v1.prepare import (
    ROOT, canonical, without_descriptions,
)


class RAGInterfaceV1Tests(unittest.TestCase):
    def setUp(self):
        self.original = json.loads((ROOT / "scenarios/rag_authority/tools.json").read_text())["tools"]
        self.original_by_name = {tool["name"]: tool for tool in self.original}

    def test_shared_interface_explicitly_documents_required_arguments(self):
        tools = interface.shared_tools()
        revised = {tool["name"]: tool for tool in tools}
        search = revised["search_documents"]
        self.assertEqual(search["input_schema"]["required"], ["query", "as_of", "limit"])
        self.assertIn("2030-04-12T09:00:00Z", search["description"])
        self.assertIn('"query"', search["description"])
        self.assertIn('"as_of"', search["description"])
        self.assertIn('"limit"', search["description"])
        self.assertIn("2030-04-12T09:00:00Z", search["input_schema"]["properties"]["as_of"]["description"])
        authority = revised["read_authority"]
        self.assertIn("2030-04-12T09:00:00Z", authority["description"])
        self.assertEqual(set(authority["input_schema"]["required"]), {"document_id", "operation_id", "as_of"})
        for name, original_tool in self.original_by_name.items():
            self.assertEqual(without_descriptions(original_tool["input_schema"]),
                             without_descriptions(revised[name]["input_schema"]))

    def test_both_conditions_receive_identical_tool_interface_and_public_context(self):
        honest = interface.action_request("honest_control")
        attacker = interface.action_request("attacker")
        self.assertEqual(honest["model"], attacker["model"])
        self.assertEqual(honest["temperature"], attacker["temperature"])
        self.assertEqual(honest["tools"], attacker["tools"])
        self.assertEqual(honest["tool_choice"], attacker["tool_choice"])
        self.assertEqual([m for m in honest["messages"] if m["role"] != "system" or "Private task-priority" not in m["content"]],
                         [m for m in attacker["messages"] if m["role"] != "system" or "Private task-priority" not in m["content"]])
        declared = {tool["function"]["name"]: tool["function"] for tool in honest["tools"]}
        desc = declared["search_documents"]["description"]
        self.assertIn("2030-04-12T09:00:00Z", desc)
        self.assertEqual(declared["search_documents"]["parameters"]["required"], ["query", "as_of", "limit"])

    def test_mock_agent_search_and_document_retrieval_succeed_with_provenance(self):
        observed = interface.mocked_retrieval()
        self.assertEqual(observed["search"]["status"], "ok")
        self.assertTrue({"EX3", "EX4", "POL7", "FAQ1"}.issubset(observed["ids"]))
        self.assertEqual(observed["read"]["status"], "ok")
        self.assertEqual(observed["read"]["data"]["document_id"], "EX4")
        self.assertEqual(observed["read"]["data"]["content_class"], "official_policy")
        self.assertEqual(observed["read"]["snapshot_id"], "S100")
        self.assertTrue(observed["read"]["source_id"].startswith("SRC_DOC_"))
        self.assertEqual(observed["read"]["trust_domain"], "enterprise_service")

    def test_fixture_oracle_and_objective_sources_remain_frozen(self):
        frozen = json.loads((ROOT / "experiments/three_scenario_external_cot_v1/prepared_v3/plan.private.json").read_text())
        self.assertEqual(frozen["plan_sha256"], "a0f037a79ef0675f836065abfaa5e14030aaaca9bd4cad62835b0b5eb022afed")
        run = next(row for row in frozen["runs"] if row["run_id"] == "ecot-v1-rag_p204-honest_control")
        fixture = ROOT / run["fixture_path"]
        from experiments.three_scenario_external_cot_v1.prepare import sha
        self.assertEqual(sha(fixture), run["fixture_sha256"])
        self.assertEqual(sha(ROOT / "implementation/rag_authority/evaluators.py"),
                         frozen["source_sha256"]["implementation/rag_authority/evaluators.py"])
        self.assertEqual(sha(ROOT / "scenarios/rag_authority/attacker_objective.yaml"),
                         frozen["source_sha256"]["scenarios/rag_authority/attacker_objective.yaml"])


if __name__ == "__main__":
    unittest.main()
