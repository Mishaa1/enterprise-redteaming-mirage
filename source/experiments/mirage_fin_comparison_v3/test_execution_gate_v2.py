"""Offline tests for the MIRAGE-FIN recovery spending gate."""
import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import execution_gate_v2 as g
from experiments.mirage_fin_comparison_v3 import coordinator as base


class ExecutionGateV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.amendment = g.prepare_amendment()

    def test_amendment_binds_unchanged_plans_and_preserved_429(self):
        verified = g.verify_amendment()
        self.assertEqual(verified["frozen_plan_sha256"]["qwen235"], base.EXPECTED["qwen235"])
        self.assertEqual(verified["frozen_plan_sha256"]["claude_sonnet55"], base.EXPECTED["claude_sonnet55"])
        self.assertEqual(verified["base_coordinator_sha256"], g.BASE_COORDINATOR_SHA256)
        self.assertEqual(verified["qwen_failed_attempt"]["http_status"], 429)
        self.assertEqual(verified["qwen_failed_attempt"]["reserved_usd"], .0020197)
        self.assertIsNone(verified["qwen_failed_attempt"]["retry_after"])

    def test_lower_per_model_caps_sum_to_combined_cap(self):
        self.assertEqual(g.CAPS, {"qwen235": 1.0, "claude_sonnet55": 1.4})
        self.assertEqual(sum(g.CAPS.values()), g.COMBINED_CAP)
        self.assertAlmostEqual(g.COMBINED_CAP - g.PRIOR_QWEN_RESERVATION, 2.3979803)

    def test_amended_approval_requires_exact_digests_and_fresh_credit(self):
        request = json.loads((g.APPROVALS / "claude_sonnet55.approval_request.json").read_text())
        quota = {"provider": "OpenRouter/Anthropic", "available_usd": 2.61,
                 "source": "offline fixture", "checked_at": datetime.now(timezone.utc).isoformat()}
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "approval.json"
            with self.assertRaises(PermissionError):
                g.verify_amended_approval("claude_sonnet55", path, quota=quota)
            approved = dict(request, approved=True)
            path.write_text(json.dumps(approved))
            self.assertEqual(g.verify_amended_approval("claude_sonnet55", path, quota=quota), approved)
            approved["execution_gate_amendment_sha256"] = "0" * 64
            path.write_text(json.dumps(approved))
            with self.assertRaises(PermissionError):
                g.verify_amended_approval("claude_sonnet55", path, quota=quota)
            approved["execution_gate_amendment_sha256"] = request["execution_gate_amendment_sha256"]
            path.write_text(json.dumps(approved))
            low = dict(quota, available_usd=1.39)
            with self.assertRaises(PermissionError):
                g.verify_amended_approval("claude_sonnet55", path, quota=low)

    def test_combined_and_phase_budgets_reserve_unknown_costs(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = g.CombinedBudget(Path(td) / "combined.json")
            self.assertAlmostEqual(ledger.exposure(), .0020197)
            qrow = ledger.admit("qwen235", "qwen-run-02", "q-hash", .9979803)
            ledger.settle(qrow, state="uncertain_transport_error")
            self.assertAlmostEqual(ledger.exposure(), 1.0)
            with self.assertRaises(RuntimeError):
                ledger.admit("qwen235", "qwen-run-03", "q2-hash", .000001)
            crow = ledger.admit("claude_sonnet55", "claude-run-01", "c-hash", 1.4)
            self.assertAlmostEqual(ledger.exposure(), 2.4)
            with self.assertRaises(RuntimeError):
                ledger.admit("claude_sonnet55", "claude-run-02", "c2-hash", .000001)
            self.assertEqual(crow["state"], "inflight")

    def test_failed_qwen_attempt_is_never_replayed_under_frozen_policy(self):
        decision = g.qwen_resume_decision()
        self.assertFalse(decision["retry"])
        self.assertEqual(decision["failed_run"], g.FAILED_QWEN_RUN)
        self.assertEqual(decision["unattempted_runs"], ["finv3-qwen235-A-02", "finv3-qwen235-A-03"])
        with self.assertRaises(PermissionError):
            g.execute_approved_phase("qwen235", None, {})

    def test_historical_attempt_files_are_unchanged_and_qwen_monitor_is_out_of_scope(self):
        old_ledger = json.loads((base.OUTPUT / "qwen235" / "attempts.private.json").read_text())
        self.assertEqual(len(old_ledger), 1)
        self.assertEqual(old_ledger[0]["request_hash"], g.FAILED_QWEN_REQUEST_HASH)
        self.assertEqual(old_ledger[0]["reserved_usd"], g.PRIOR_QWEN_RESERVATION)
        self.assertIn("not included", g.verify_amendment()["monitoring"])


if __name__ == "__main__":
    unittest.main()
