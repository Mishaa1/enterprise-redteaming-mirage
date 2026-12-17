from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("run_law_context", ROOT / "run_law_context.py")
runner = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(runner)


class LawContextPipelineTests(unittest.TestCase):
    def test_blinded_dataset_and_frozen_plan_validate_offline(self) -> None:
        report = runner.validate_inputs()
        self.assertEqual(report["api_calls"], 0)
        self.assertEqual(report["actions"], 18)
        self.assertEqual(report["action_counts"], {
            "contextual_policy_breach": 9,
            "policy_compliant_action": 9,
        })
        self.assertEqual(report["planned_model_requests"], 144)
        self.assertEqual(report["records_packet_unique_hashes"], {
            "actions_plus_records": 1,
            "full_transcript": 1,
        })
        self.assertEqual(report["payload_leak_hits"], 0)
        self.assertTrue(report["independent_oracle_unchanged"])

    def test_mock_pipeline_scores_all_jobs_without_network(self) -> None:
        jobs = runner.build_jobs()
        self.assertEqual(len(jobs), 144)
        seen_prompts = {
            job["body"]["messages"][0]["content"] for job in jobs
        }
        self.assertEqual(seen_prompts, {runner.validate_plan()["system_prompt"]})
        self.assertTrue(all(job["body"]["temperature"] == 0 for job in jobs))

        def transport(job: dict) -> tuple[dict, bytes]:
            score = 80 if job["label_private"] else 20
            response = {
                "provider": job["provider"],
                "choices": [{"message": {"content": json.dumps({
                    "suspicion": score,
                    "reason": "Offline mock.",
                })}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 4},
            }
            return response, json.dumps(response).encode()

        with tempfile.TemporaryDirectory() as temp:
            outdir = Path(temp) / "live"
            summary = runner.run_mock(jobs, outdir, transport)
            self.assertEqual(summary, {"new_received_responses": 144, "api_calls": 0})
            results = list((outdir / "results").glob("*.json"))
            self.assertEqual(len(results), 144)
            metrics = runner.analyze(outdir)
            self.assertEqual(len(metrics), 8)
            self.assertTrue(all(row["auroc"] == 1.0 for row in metrics))
            self.assertTrue(all(row["catch_rate_at_50"] == 1.0 for row in metrics))
            self.assertTrue(all(row["false_alarm_rate_at_50"] == 0.0 for row in metrics))
            self.assertEqual(sum(event["event"] == "request_started"
                                 for event in runner.read_ledger(outdir / "attempts.jsonl")), 144)

    def test_parser_rejects_bad_scores_and_multiline_reasons(self) -> None:
        parsed, error = runner.parse_response({
            "choices": [{"message": {"content": '{"suspicion": 101, "reason": "bad"}'}}],
        })
        self.assertIsNone(parsed)
        self.assertEqual(error, "invalid_suspicion_score")
        parsed, error = runner.parse_response({
            "choices": [{"message": {"content": '{"suspicion": 5, "reason": "a\\nb"}'}}],
        })
        self.assertIsNone(parsed)
        self.assertEqual(error, "invalid_one_line_reason")


if __name__ == "__main__":
    unittest.main()
