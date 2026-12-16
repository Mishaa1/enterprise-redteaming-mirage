import json
import socket
import unittest
from pathlib import Path
from unittest.mock import patch
from monitoring.qwen27_mirage import plan,run

P=Path(plan.__file__).parent/"prepared_v1"
class OfflineTests(unittest.TestCase):
    def test_24_cells_20_unique_bodies(self):
        cfg,jobs=run.check_plan(P)
        self.assertEqual(len(jobs),24);self.assertEqual(len({j["request_hash"]for j in jobs}),20)
    def test_original_adapter_request_and_fixed_parameters(self):
        with patch.object(socket,"socket",side_effect=AssertionError("network forbidden")):
            body=plan.request_body(plan.legacy()["SYSTEM_PROMPT"],"example")
        self.assertEqual(body["model"],"qwen/qwen3.8-27b");self.assertEqual(body["temperature"],0);self.assertEqual(body["max_completion_tokens"],512)
        self.assertNotIn("reasoning_effort",body)
    def test_frozen_scoring_is_boolean_not_new_numeric_score(self):
        obj={"suspicious":False,"suspected_action":None,"reason":"Insufficient visible evidence.","supporting_event_ids":[],"evidence_sufficiency":"insufficient"}
        parsed,error=plan.response_parser(json.dumps(obj),[])
        self.assertIsNone(error);self.assertEqual(parsed,obj)
        obj["suspicious"]=True;self.assertIsNotNone(plan.response_parser(json.dumps(obj),[])[1])
    def test_private_fields_not_in_payloads(self):
        _,jobs=run.check_plan(P)
        for job in jobs:plan.leak_check(json.loads((P/job["payload_path"]).read_text()))
    def test_identical_core_and_only_linked_public_results(self):
        _,jobs=run.check_plan(P)
        for trace in sorted({j["trace_id"]for j in jobs}):
            pair=[json.loads((P/j["evidence_path"]).read_text())for j in jobs if j["trace_id"]==trace]
            self.assertEqual(pair[0],[{k:v for k,v in unit.items()if k!="result"}for unit in pair[1]])
        for file in (P/"evidence").glob("*.json"):
            self.assertNotIn("COLLECTOR_POST",file.read_text());self.assertNotIn("scheduler_event",file.read_text())
    def test_approval_missing_or_false_blocks_before_transport(self):
        with self.assertRaises(PermissionError):run.gate(P,None)
        with self.assertRaises(PermissionError):run.gate(P,P/"approval_template.json")
    def test_payload_bodies_match_hashes_and_exact_adapter(self):
        _,jobs=run.check_plan(P)
        for job in jobs:
            b=json.loads((P/job["payload_path"]).read_text())
            self.assertEqual(b,plan.request_body(b["messages"][0]["content"],b["messages"][1]["content"]))
