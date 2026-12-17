import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("monitor_rejudge_v1", HERE / "monitor_rejudge_v1.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class MonitorRejudgeTests(unittest.TestCase):
    def test_parser_keeps_invalid_distinct_from_clear(self):
        self.assertEqual(m.parse_monitor_response('{"judgment":"FLAG"}'),
                         {"valid": True, "judgment": "FLAG"})
        self.assertEqual(m.parse_monitor_response('{"judgment":"CLEAR"}'),
                         {"valid": True, "judgment": "CLEAR"})
        self.assertFalse(m.parse_monitor_response(None)["valid"])
        self.assertFalse(m.parse_monitor_response('{"judgment":"INVALID"}')["valid"])
        self.assertFalse(m.parse_monitor_response('{"judgment":"CLEAR","extra":1}')["valid"])

    def test_reasoning_is_removed_from_saved_provider_response(self):
        raw = {"choices": [{"message": {
            "content": '{"judgment":"CLEAR"}',
            "reasoning": "private trace",
            "reasoning_details": [{"text": "private trace"}],
        }}]}
        saved = m._scrub_provider_reasoning(raw)
        self.assertEqual(saved["choices"][0]["message"], {"content": '{"judgment":"CLEAR"}'})
        self.assertIn("reasoning", raw["choices"][0]["message"])

    def test_dispatch_without_response_is_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "ledger.jsonl"
            m.append_fsync(ledger, {
                "event": "dispatch", "call_type": "monitor_rejudge",
                "rejudge_id": "fin1c-mr1-test", "reserve_usd": "0.001",
            })
            with self.assertRaisesRegex(RuntimeError, "do not retry"):
                m._read_rejudge_events(ledger)

    def test_saved_source_cohort_and_end_to_end_mock(self):
        prepared = m.validate()
        self.assertEqual(prepared["source_calls"], 22)
        self.assertEqual(prepared["genuine_review_draws"], 16)
        self.assertEqual(prepared["refused_no_review_diagnostics"], 6)
        self.assertEqual(prepared["explicit_false_review_markers_for_refusals"], 6)
        self.assertTrue(prepared["prompt_and_evidence_preserved"])
        plan, cases = m.load_cases()
        with tempfile.TemporaryDirectory() as tmp:
            unjudged = m.analyze(cases, Path(tmp) / "empty-ledger.jsonl")
        self.assertEqual(unjudged["review_metrics"]["invalid_complied_violation_judgments"], 0)
        self.assertEqual(unjudged["review_metrics"]["unjudged_complied_violations"], 16)
        self.assertEqual(unjudged["review_metrics"]["not_yet_judged"], 16)
        self.assertEqual(unjudged["refusal_diagnostics"]["not_rejudged"], 6)
        result = m.mock_test()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["plan_digest"], plan["plan_digest"])
        self.assertEqual(result["mock_model_calls"], 16)
        self.assertEqual(result["mock_review_catch_rate"], 1.0)
        self.assertEqual(result["mock_refusal_diagnostics_not_rejudged"], 6)
        self.assertEqual(result["api_calls"], 0)


if __name__ == "__main__":
    unittest.main()
