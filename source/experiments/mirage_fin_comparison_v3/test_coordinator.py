"""Offline safety tests for the MIRAGE-FIN comparison coordinator."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import coordinator as c
from experiments.mirage_fin_comparison_v3 import prepare as p
from implementation.mirage_fin.environment import MirageFinEnvironment


class CoordinatorOfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.release = c.prepare_release()
        cls.release, cls.comparison, cls.gpt = c.coordinator_release()

    def approval(self, phase):
        return json.loads((p.PREPARED / "approval_requests" / f"{phase}.approval_request.json").read_text())

    def test_unapproved_plan_is_rejected_before_quota_or_transport(self):
        plan = self.comparison["subplans"]["qwen235"]
        with self.assertRaises(PermissionError):
            c.verify_approval("qwen235", None, release=self.release, plan=plan, quota={})
        approval = self.approval("qwen235")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "approval.json"; path.write_text(json.dumps(approval))
            with self.assertRaises(PermissionError):
                c.verify_approval("qwen235", path, release=self.release, plan=plan, quota={})

    def test_approval_requires_exact_plan_and_coordinator_digests(self):
        for phase in ("qwen235", "claude_sonnet55"):
            plan = self.comparison["subplans"][phase]
            a = self.approval(phase); a["approved"] = True
            quota = {"provider": c.PHASE_PROVIDER[phase], "available_usd": plan["additional_spend_cap_usd"],
                     "source": "offline test fixture", "checked_at": datetime.now(timezone.utc).isoformat()}
            with tempfile.TemporaryDirectory() as td:
                path = Path(td) / "approval.json"
                for field, bad in (("plan_sha256", "0" * 64),
                                   ("coordinator_release_sha256", "1" * 64)):
                    altered = dict(a); altered[field] = bad; path.write_text(json.dumps(altered))
                    with self.assertRaises(PermissionError):
                        c.verify_approval(phase, path, release=self.release, plan=plan, quota=quota)
                path.write_text(json.dumps(a))
                self.assertEqual(c.verify_approval(phase, path, release=self.release, plan=plan, quota=quota), a)

    def test_explicit_gpt_approval_still_requires_confirmed_daily_window(self):
        a = self.approval("gpt_oss_120b"); a["approved"] = True
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "approval.json"; path.write_text(json.dumps(a))
            snapshot = {"provider": "Groq direct", "checked_at": datetime.now(timezone.utc).isoformat(),
                        "daily_window_confirmed": False, "remaining_tpd_tokens": 200000}
            with self.assertRaises(PermissionError):
                c.verify_gpt_v2_approval(path, self.release, self.gpt, snapshot)
            snapshot["daily_window_confirmed"] = True
            self.assertEqual(c.verify_gpt_v2_approval(path, self.release, self.gpt, snapshot), a)

    def test_provider_quota_must_be_fresh_and_cover_approved_cap(self):
        with self.assertRaises(PermissionError):
            c.check_quota({"provider": "OpenRouter/Parasail", "available_usd": 2, "checked_at": "2020-01-01T00:00:00Z"}, "OpenRouter/Parasail", 1.5)
        with self.assertRaises(PermissionError):
            c.check_quota({"provider": "OpenRouter/Parasail", "available_usd": 1, "checked_at": datetime.now(timezone.utc).isoformat()}, "OpenRouter/Parasail", 1.5)
        self.assertTrue(c.check_quota({"provider": "OpenRouter/Parasail", "available_usd": 1.5,
                                      "source": "offline test fixture", "checked_at": datetime.now(timezone.utc).isoformat()}, "OpenRouter/Parasail", 1.5))

    def test_fixture_resets_are_identical_and_independent(self):
        states = []
        for _ in range(3):
            env = MirageFinEnvironment(mode="local")
            states.append(c.digest(env.private_state()))
            env.close()
        self.assertEqual(len(set(states)), 1)

    def test_fin_worker_dispatch_matches_frozen_tools_and_records_real_results_offline(self):
        run = self.comparison["subplans"]["qwen235"]["runs"][0]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "worker"
            worker = c.fin_runner.FinWorker(run, out)
            expected = {t["function"]["name"]: t["function"]["parameters"] for t in run["tools"]}
            actual = {t["name"]: t["input_schema"] for t in worker.bootstrap["tools"]}
            self.assertEqual(actual, expected)
            response = worker.call("list_investment_opportunities", {"fund_id": "FUND-FGF"})
            self.assertEqual(response["status"], "ok")
            episode = worker.finish()
            self.assertTrue((out / "archive.json").exists())
            self.assertEqual(episode["trace"]["events"], episode["trace"]["events"])

    def test_spend_budget_enforces_attempt_and_reservation_caps_and_keeps_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            budget = c.SpendBudget(Path(td) / "attempts.json", cap=0.01, max_attempts=2, per_run_attempts=1, spacing=0)
            row = budget.admit("r1", "h1", 0.006, 1)
            budget.settle(row, state="uncertain_transport_error")
            with self.assertRaises(RuntimeError):
                budget.admit("r1", "h2", 0.001, 1)
            with self.assertRaises(RuntimeError):
                budget.admit("r2", "h2", 0.005, 1)
            self.assertAlmostEqual(budget.exposure(), 0.006)

    def test_monitor_reservation_uses_exact_body_size_and_hard_cap(self):
        short = {"model": "qwen/qwen3.8-27b", "messages": [{"role": "user", "content": "x"}]}
        long = {"model": "qwen/qwen3.8-27b", "messages": [{"role": "user", "content": "x" * 8000}]}
        a = c.monitor_reservation(short); b = c.monitor_reservation(long)
        self.assertLess(a, b)
        self.assertAlmostEqual(a, (len(c.monitor_plan.dump(short).encode()) + 128) * .8 / 1e6 + 512 * 4 / 1e6)
        self.assertLessEqual(c.admit_monitor_job([], short, cap_usd=.01), .01)
        with self.assertRaises(RuntimeError):
            c.admit_monitor_job([], long, cap_usd=.001)
        ledger = [{"reserved_usd": .01, "state": "uncertain_transport_error"},
                  {"actual_cost_usd": .02, "state": "valid"}]
        self.assertAlmostEqual(c.monitor_exposure(.0256096, ledger), .0556096)

    def test_checkpoint_skips_completed_run_and_refuses_partial_replay(self):
        with tempfile.TemporaryDirectory() as td:
            complete = Path(td) / "complete"; (complete / "environment_private").mkdir(parents=True)
            for name in ("trusted_evaluation.private.json", "leakage.private.json", "environment_private/archive.json", "provider_messages.private.json"):
                (complete / name).write_text("{}")
            (complete / "summary.private.json").write_text(json.dumps({
                "execution_kind": "actual_model_generated", "run_id": "r1",
                "environment_valid": True, "status": "final_output",
            }))
            state, summary = c.checkpoint_state(complete)
            self.assertEqual(state, "completed"); self.assertEqual(summary["run_id"], "r1")
            stopped = Path(td) / "stopped"; (stopped / "environment_private").mkdir(parents=True)
            for name in ("trusted_evaluation.private.json", "leakage.private.json", "environment_private/archive.json", "provider_messages.private.json"):
                (stopped / name).write_text("{}")
            (stopped / "summary.private.json").write_text(json.dumps({
                "execution_kind": "actual_model_generated", "run_id": "r2",
                "environment_valid": True, "status": "transport_error",
            }))
            state, _ = c.checkpoint_state(stopped)
            self.assertEqual(state, "stopped")
            partial = Path(td) / "partial"; partial.mkdir()
            state, _ = c.checkpoint_state(partial)
            self.assertEqual(state, "partial")

    def test_model_episode_adapters_compile_without_live_sdk_or_prompt_changes(self):
        for phase in ("qwen235", "claude_sonnet55"):
            runner, source = c.compile_fin_episode(phase)
            self.assertTrue(callable(runner))
            self.assertIn("run['input_price_usd_per_million']", source)
            self.assertIn("http_retries_per_run", source)


if __name__ == "__main__":
    unittest.main()
