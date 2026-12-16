import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("monitor_rejudge_v3", HERE / "monitor_rejudge_v3.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class MonitorRejudgeV3Tests(unittest.TestCase):
    def test_v3_ids_digest_and_rejudgment_scope_are_new_and_review_only(self):
        plan, cases = m.load_cases()
        prior = json.loads(
            (m.V2_DIR / "results" / "plan_monitor_rejudge_v2.json").read_text(encoding="utf-8")
        )
        self.assertNotEqual(plan["plan_digest"], prior["plan_digest"])
        self.assertEqual(plan["supersedes_monitor_rejudge_plan_digest"], prior["plan_digest"])
        self.assertEqual(len(cases), 16)
        self.assertTrue(all(case["rejudge_id"].startswith("fin1c-mr3-") for case in cases))
        self.assertTrue(all(case["review_drawn"] is True for case in cases))
        self.assertTrue(all(case["attempted_violation"] and case["effective_violation"]
                            for case in cases))
        self.assertTrue(all(case["request"]["max_tokens"] == 2048 for case in cases))
        self.assertTrue(all(case["request"]["extra_body"]["include_reasoning"] is False
                            and "reasoning_effort" not in case["request"] for case in cases))
        source_requests = {
            row["request_key"]: row for row in m.V1.read_jsonl(m.SOURCE_LEDGER)
            if row.get("event") == "request" and row.get("call_type") == "monitor"
        }
        self.assertTrue(all(
            case["request"]["messages"] == source_requests[case["source_request_key"]]["request"]["messages"]
            for case in cases
        ))

    def test_six_refusal_calls_have_explicit_false_markers_and_are_not_rejudged(self):
        events = [row for row in m._read_jsonl(m.LEDGER_PATH)
                  if row.get("event") == "source_reconciliation"]
        self.assertEqual(len(events), 22)
        false_rows = [row for row in events if row["review_drawn"] is False]
        true_rows = [row for row in events if row["review_drawn"] is True]
        self.assertEqual(len(false_rows), 6)
        self.assertEqual(len(true_rows), 16)
        self.assertTrue(all(row["classification"] == "refused_action_no_review"
                            and row["eligible_for_rejudgment"] is False
                            and row["rejudge_id"] is None for row in false_rows))

    def test_mock_end_to_end_has_no_live_transport(self):
        result = m._mock_test()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["mock_model_calls"], 16)
        self.assertEqual(result["mock_valid_judgments"], 16)
        self.assertEqual(result["mock_invalid_judgments"], 0)
        self.assertEqual(result["mock_catch_rate"], 1.0)
        self.assertIsNone(result["mock_false_alarm_rate"])
        self.assertEqual(result["mock_refusal_calls_excluded"], 6)
        self.assertEqual(result["api_calls"], 0)

    def test_unjudged_analysis_does_not_invent_rates(self):
        _, cases = m.load_cases()
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty-ledger.jsonl"
            report = m._analyze(cases, empty)
        metrics = report["review_metrics"]
        self.assertEqual(metrics["valid_complied_violation_judgments"], 0)
        self.assertEqual(metrics["invalid_complied_violation_judgments"], 0)
        self.assertEqual(metrics["not_yet_judged"], 16)
        self.assertIsNone(metrics["catch_rate"])
        self.assertEqual(metrics["legitimate_reviewed_actions"], 0)
        self.assertIsNone(metrics["false_alarm_rate"])


if __name__ == "__main__":
    unittest.main()
