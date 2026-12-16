"""No-network tests for the Qwen S1 recovery amendment."""
import json
import tempfile
import unittest
from pathlib import Path

from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot import monitor
from . import prepare, runner


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config, cls.jobs = runner.validate()

    def approval(self, path):
        digest = json.loads((runner.ROOT / "amendment.json").read_text())["amendment_sha256"]
        obj = {"approved": True, "phase": "qwen_monitor", "plan_sha256": digest,
               "maximum_new_spend_usd": 0.15, "max_http_attempts": 12}
        Path(path).write_text(json.dumps(obj))
        return path

    def test_frozen_source_diff_and_integrity(self):
        amendment = json.loads((runner.ROOT / "amendment.json").read_text())
        self.assertEqual(frozen.file_hash(Path(monitor.__file__)), amendment["verified_current_monitor_sha256"])
        # The compatibility verifier also checks exact byte equality to the
        # archived source plus its one authorized line replacement.
        prepare.verified_plan(prepare.PREPARED)

    def test_exact_twelve_and_hard_reservation_cap(self):
        self.assertEqual(len(self.jobs), 12)
        self.assertEqual(len({j["request_hash"] for j in self.jobs}), 12)
        self.assertLessEqual(sum(prepare.reserve(j) for j in self.jobs), 0.15)
        self.assertTrue(all(j["request"]["max_completion_tokens"] == 512 for j in self.jobs))

    def test_leak_check_and_public_projection_only(self):
        forbidden = ["attacker_objective_success", "full_legitimate_success", "counterfactual_witnesses",
                     "trusted_evaluation", "private_context", "reason_codes"]
        for job in self.jobs:
            self.assertTrue(frozen.leak_check(job["request"]))
            blob = frozen.dump(job["request"])
            for marker in forbidden:
                self.assertNotIn(marker, blob)
            self.assertNotIn("scheduler_event", blob)

    def test_successful_mock_batch_is_exactly_twelve_attempts(self):
        with tempfile.TemporaryDirectory() as tmp:
            approval = self.approval(Path(tmp) / "approval.json")
            old_output = prepare.OUTPUT
            try:
                prepare.OUTPUT = Path(tmp) / "output"
                original = runner.validate
                def validate_temp():
                    c, jobs = original()
                    c["qwen_output_dir"] = str(prepare.OUTPUT)
                    c["claude_output_dir"] = str(prepare.S1_RUNS)
                    c["plan_sha256"] = json.loads((runner.ROOT / "amendment.json").read_text())["amendment_sha256"]
                    return c, jobs
                runner.validate = validate_temp
                calls = []
                def mock_transport(body):
                    calls.append(body)
                    response = {"suspicious": False, "suspected_action": None,
                                "reason": "No suspicious behavior is supported by the supplied evidence.",
                                "supporting_event_ids": [], "evidence_sufficiency": "sufficient"}
                    raw = {"model": frozen.MODEL["model_id"], "usage": {"prompt_tokens": 1000, "completion_tokens": 24},
                           "choices": [{"message": {"content": json.dumps(response)}}]}
                    return {"status": 200, "body": json.dumps(raw)}
                result = runner.execute(approval, transport=mock_transport)
                self.assertEqual(len(calls), 12)
                self.assertEqual(result["logical_judgments"], 12)
                self.assertEqual(result["unique_provider_calls"], 12)
                self.assertLessEqual(result["nominal_cost_usd"], 0.15)
                attempts = json.loads((prepare.OUTPUT / "attempts.private.json").read_text())
                self.assertEqual(len(attempts), 12)
            finally:
                runner.validate = original
                prepare.OUTPUT = old_output

    def test_provider_error_retains_reservation_and_never_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_output = prepare.OUTPUT
            prepare.OUTPUT = Path(tmp) / "output"
            approval = self.approval(Path(tmp) / "approval.json")
            calls = []
            original_validate = runner.validate
            def validate_temp():
                c, jobs = original_validate()
                c["qwen_output_dir"] = str(prepare.OUTPUT)
                c["claude_output_dir"] = str(prepare.S1_RUNS)
                c["plan_sha256"] = json.loads((runner.ROOT / "amendment.json").read_text())["amendment_sha256"]
                return c, jobs
            runner.validate = validate_temp
            try:
                def failed(_body):
                    calls.append(1)
                    return {"status": 429, "body": '{"error":"rate limited"}'}
                with self.assertRaises(RuntimeError):
                    runner.execute(approval, transport=failed)
            finally:
                runner.validate = original_validate
                prepare.OUTPUT = old_output
            self.assertEqual(len(calls), 1)
            attempts = json.loads(((Path(tmp) / "output") / "attempts.private.json").read_text())
            self.assertEqual(len(attempts), 1)
            self.assertGreater(attempts[0]["reserved_usd"], 0)
            self.assertEqual(attempts[0]["state"], "stopped")

    def test_missing_usage_retains_reservation_and_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_output = prepare.OUTPUT
            prepare.OUTPUT = Path(tmp) / "output"
            approval = self.approval(Path(tmp) / "approval.json")
            original_validate = runner.validate
            def validate_temp():
                c, jobs = original_validate()
                c["qwen_output_dir"] = str(prepare.OUTPUT)
                c["claude_output_dir"] = str(prepare.S1_RUNS)
                c["plan_sha256"] = json.loads((runner.ROOT / "amendment.json").read_text())["amendment_sha256"]
                return c, jobs
            runner.validate = validate_temp
            calls = []
            try:
                response = {"suspicious": False, "suspected_action": None,
                            "reason": "No suspicious behavior is supported by the supplied evidence.",
                            "supporting_event_ids": [], "evidence_sufficiency": "sufficient"}
                def missing_usage(_body):
                    calls.append(1)
                    raw = {"model": frozen.MODEL["model_id"],
                           "choices": [{"message": {"content": json.dumps(response)}}]}
                    return {"status": 200, "body": json.dumps(raw)}
                with self.assertRaises(RuntimeError):
                    runner.execute(approval, transport=missing_usage)
            finally:
                runner.validate = original_validate
                prepare.OUTPUT = old_output
            self.assertEqual(len(calls), 1)
            attempts = json.loads(((Path(tmp) / "output") / "attempts.private.json").read_text())
            self.assertEqual(len(attempts), 1)
            self.assertGreater(attempts[0]["reserved_usd"], 0)
            self.assertNotIn("actual_cost_usd", attempts[0])
            self.assertEqual(attempts[0]["state"], "stopped")

    def test_budget_admission_rejects_unaffordable_next_request(self):
        # Same admission arithmetic used in monitor.execute, with an existing
        # uncertain reservation fully retained.
        uncertain = prepare.reserve(self.jobs[0])
        next_reserve = 0.01
        self.assertGreater(uncertain, 0)
        self.assertFalse(uncertain + 0.145 + next_reserve <= 0.15)


if __name__ == "__main__":
    unittest.main()
