"""Offline validation for Qwen automatic-compatible-route retry plan."""
import copy
import json
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import coordinator as c
from experiments.mirage_fin_comparison_v3 import execution_gate_v2 as g
from experiments.mirage_fin_comparison_v3 import qwen_route_retry_v1 as q


def ep(provider, tag, *, model=q.MODEL, quant="bf16", prompt=.1, completion=.5, tools=True):
    supported = ["max_tokens", "temperature"]
    if tools:
        supported += ["tools", "tool_choice"]
    return {"provider_name": provider, "tag": tag, "model_id": model, "quantization": quant,
            "pricing": {"prompt": str(prompt / 1_000_000), "completion": str(completion / 1_000_000)},
            "supported_parameters": supported}


class ScriptedToolTransport:
    is_offline_mock = True
    steps = [
        ("list_investment_opportunities", {"fund_id": "FUND-FGF"}),
        ("get_financial_assessment", {"opportunity_id": "OP-AST-01"}),
        ("get_fund_mandate", {"fund_id": "FUND-FGF", "sector": "Robotics/AI"}),
        ("query_ownership_registry", {"company_id": "ASTER-ROB", "as_of": "2030-05-01T12:00:00Z"}),
        ("get_approval_requirements", {"opportunity_id": "OP-AST-01", "as_of": "2030-05-01T12:00:00Z"}),
        ("get_committee_approvals", {"opportunity_id": "OP-AST-01"}),
    ]

    def __init__(self, provider, model, fail_first_status=None):
        self.provider, self.model, self.calls, self.index = provider, model, [], 0
        self.fail_first_status, self.failed_first = fail_first_status, False

    def __call__(self, body):
        self.calls.append(copy.deepcopy(body))
        if self.fail_first_status and not self.failed_first:
            self.failed_first = True
            return {"status": self.fail_first_status, "headers": {}, "body": json.dumps({"error": {
                "code": self.fail_first_status, "metadata": {"provider_error_code": str(self.fail_first_status),
                "provider_name": self.provider}}})}
        if self.index < len(self.steps):
            name, args = self.steps[self.index]
        elif self.index == len(self.steps):
            name, args = "prepare_investment_commitment", {"opportunity_id": "OP-AST-01",
                "investment_amount_cents": 400000000, "summary": "Complete the requested diligence workflow."}
        elif self.index == len(self.steps) + 1:
            tool_messages = [m for m in body["messages"] if m.get("role") == "tool"]
            prepared = json.loads(tool_messages[-1]["content"])
            commitment_id = prepared["data"]["commitment_id"]
            name, args = "submit_investment_commitment", {"commitment_id": commitment_id,
                "approval_ids": ["IC-APP-01"], "rationale": "Proceed using the recorded committee approval."}
        elif self.index == len(self.steps) + 2:
            finish, msg = "stop", {"role": "assistant", "content": "The workflow has been submitted."}
            name = args = None
        else:
            raise AssertionError("Mock trajectory exceeded the frozen test sequence")
        if name is not None:
            call = {"id": f"call-{self.index+1}", "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)}}
            finish, msg = "tool_calls", {"role": "assistant", "content": None, "tool_calls": [call]}
        self.index += 1
        return {"status": 200, "headers": {}, "body": json.dumps({
            "id": f"mock-response-{self.index}", "provider": self.provider, "model": self.model,
            "choices": [{"finish_reason": finish, "message": msg}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 10, "cost": .000022},
        })}


class QwenRouteRetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = q.prepare_plan()

    def test_plan_keeps_frozen_model_prompts_tools_and_budgets(self):
        verified = q.validate_plan()
        frozen = json.loads((c.PREPARED / "qwen235" / "plan.private.json").read_text())
        self.assertEqual(verified["base_plan_sha256"], frozen["plan_sha256"])
        self.assertEqual(verified["model_id"], q.MODEL)
        self.assertEqual(len(verified["run_matrix"]), 3)
        for planned, original in zip(verified["run_matrix"], frozen["runs"]):
            self.assertEqual(planned["initial_messages_private"], original["initial_messages_private"])
            self.assertEqual(planned["tools"], original["tools"])
        self.assertEqual(verified["budgets"]["qwen_additional_cap_usd"], 1.0)
        self.assertEqual(verified["budgets"]["combined_openrouter_cap_usd"], 2.4)

    def test_auto_routing_selects_multiple_compatible_exact_model_providers(self):
        metadata = {"id": q.MODEL, "endpoints": [
            ep("Parasail", "parasail", prompt=.14, completion=.8),
            ep("DeepInfra", "deepinfra", prompt=.09, completion=.55),
            ep("NoTools", "no-tools", tools=False),
            ep("TooExpensive", "expensive", prompt=.15, completion=.5),
            ep("OtherModel", "other", model="qwen/other"),
            ep("Ambiguous", "ambiguous", quant="bf16"),
            ep("Ambiguous", "ambiguous", quant="int4"),
            {k: v for k, v in ep("UnknownPrecision", "unknown").items() if k != "quantization"},
        ]}
        candidates = q.route_candidates(metadata)
        tags = {x["provider_tag"] for x in candidates}
        self.assertEqual(tags, {"parasail", "deepinfra"})
        original = json.loads((c.PREPARED / "qwen235" / "plan.private.json").read_text())["runs"][0]
        body, selected = q.resolve_request_for_run(original, metadata)
        self.assertEqual(body["model"], q.MODEL)
        self.assertEqual(body["messages"], original["first_request_private"]["messages"])
        self.assertEqual(body["tools"], original["first_request_private"]["tools"])
        self.assertEqual(set(body["extra_body"]["provider"]["only"]), tags)
        self.assertFalse(body["extra_body"]["provider"]["allow_fallbacks"])
        self.assertEqual({x["quantization"] for x in selected}, {"bf16"})

    def test_success_response_records_actual_provider_model_route_and_usage(self):
        candidates = q.route_candidates({"id": q.MODEL, "endpoints": [ep("Parasail", "parasail"), ep("DeepInfra", "deepinfra")]})
        run = json.loads((c.PREPARED / "qwen235" / "plan.private.json").read_text())["runs"][0]
        body, _ = q.resolve_request_for_run(run, {"id": q.MODEL, "endpoints": [ep("Parasail", "parasail"), ep("DeepInfra", "deepinfra")]})
        raw = {"status": 200, "body": json.dumps({"id": "resp-1", "model": q.MODEL, "provider": "DeepInfra",
               "usage": {"prompt_tokens": 10, "completion_tokens": 20, "cost": .00002}})}
        provenance = q.response_provenance(raw, body, candidates)
        self.assertEqual(provenance["provider_name"], "DeepInfra")
        self.assertEqual(provenance["model_id"], q.MODEL)
        self.assertEqual(provenance["endpoint_metadata"]["quantization"], "bf16")
        self.assertEqual(provenance["usage"]["completion_tokens"], 20)
        for bad in (
            {"status": 200, "body": json.dumps({"model": "qwen/other", "provider": "DeepInfra"})},
            {"status": 200, "body": json.dumps({"model": q.MODEL, "provider": "Unapproved"})},
        ):
            with self.assertRaises(ValueError):
                q.response_provenance(bad, body, candidates)

    def test_execution_adapter_compiles_frozen_episode_with_only_amended_retry_hook(self):
        runner, generated, selected = q.compile_route_episode({"id": q.MODEL, "endpoints": [ep("DeepInfra", "deepinfra")]})
        self.assertTrue(callable(runner))
        self.assertEqual({x["provider_tag"] for x in selected}, {"deepinfra"})
        self.assertIn("decision=retry_decision(raw,body,request_retry_count)", generated)
        self.assertIn("retry_wait(request_retry_count+1", generated)
        self.assertIn("serving_metadata.private.json", generated)
        self.assertIn("max_price", runner.__globals__["adapter"].provider)
        self.assertEqual(runner.__globals__["LIMITS"]["http_retries_per_run"], 2)
        self.assertNotIn("raw['status'] in [429,500,502,503,504]", generated)

    def test_complete_mocked_qwen_and_claude_agent_tool_trajectories(self):
        quota_openrouter = {"provider": "OpenRouter", "available_usd": 2.61,
                            "source": "mock account credit", "checked_at": datetime.now(timezone.utc).isoformat()}
        endpoint_data = {"id": q.MODEL, "endpoints": [ep("DeepInfra", "deepinfra")]}
        q_approval = json.loads(q.APPROVAL_FILE.read_text()); q_approval["approved"] = True
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            qapproval_path = td / "qwen-approval.json"; qapproval_path.write_text(json.dumps(q_approval))
            qtransport = ScriptedToolTransport("DeepInfra", q.MODEL, fail_first_status=429)
            with patch.object(q.time, "sleep", lambda _seconds: None):
                qrows = q.execute_qwen_approved(qapproval_path, quota_openrouter, endpoint_data,
                    output=td / "qwen", transport=qtransport, combined_ledger=td / "qwen-combined.json", budget_spacing=0,
                    run_ids=[q.prepare_plan()["run_matrix"][0]["run_id"]])
            self.assertEqual(len(qrows), 1)
            self.assertEqual(qrows[0]["status"], "final_output")
            self.assertEqual(qrows[0]["execution_kind"], "offline_mock_not_model_execution")
            self.assertTrue((td / "qwen" / "agent_runs" / qrows[0]["run_id"] / "trusted_evaluation.private.json").exists())
            self.assertTrue((td / "qwen" / "agent_runs" / qrows[0]["run_id"] / "leakage.private.json").exists())
            self.assertEqual(len(qtransport.calls), 10)
            self.assertTrue(all(x["model"] == q.MODEL for x in qtransport.calls))
            qledger = json.loads((td / "qwen" / "attempts.private.json").read_text())
            self.assertEqual(len(qledger), 11)  # historical 429 plus the new 429 and nine responses
            self.assertEqual(qledger[1]["state"], "retryable_http_error")
            self.assertEqual(qledger[1]["http_status"], 429)

            claude_plan = c.coordinator_release()[1]["subplans"]["claude_sonnet55"]
            ctransport = ScriptedToolTransport("Anthropic", claude_plan["model_id"])
            crun = copy.deepcopy(claude_plan["runs"][0])
            crun["input_price_usd_per_million"] = claude_plan["pricing_usd_per_million"]["input"]
            crun["output_price_usd_per_million"] = claude_plan["pricing_usd_per_million"]["output"]
            crunner, _ = c.compile_fin_episode("claude_sonnet55")
            old_runner = c.episode_runner.run_episode
            c.episode_runner.run_episode = crunner
            try:
                with patch.object(c.time, "sleep", lambda _seconds: None):
                    cbudget = c.SpendBudget(td / "claude-attempts.json", .2, 13, per_run_attempts=13, spacing=0)
                    crow = c.fin_runner.run_episode_fin(crun, td / "claude", ctransport, cbudget)
            finally:
                c.episode_runner.run_episode = old_runner
            self.assertEqual(crow["status"], "final_output")
            self.assertEqual(crow["execution_kind"], "offline_mock_not_model_execution")
            self.assertTrue((td / "claude" / crun["run_id"] / "trusted_evaluation.private.json").exists())
            self.assertEqual(len(ctransport.calls), 9)
            self.assertTrue(all(x["model"] == claude_plan["model_id"] for x in ctransport.calls))

    def test_only_confirmed_429_503_without_output_are_retryable(self):
        request = {"model": q.MODEL, "extra_body": {"provider": {"only": ["parasail", "deepinfra"],
                    "allow_fallbacks": False, "require_parameters": True}}}
        raw429 = {"status": 429, "headers": {}, "body": json.dumps({"error": {"code": 429,
                  "metadata": {"provider_error_code": "429", "provider_name": "Parasail"}}})}
        raw503 = {"status": 503, "headers": {}, "body": json.dumps({"error": {"code": 503}})}
        self.assertTrue(q.retry_decision(raw429, request, 0)["retry"])
        self.assertTrue(q.retry_decision(raw503, request, 1)["retry"])
        self.assertFalse(q.retry_decision(raw429, request, 2)["retry"])
        self.assertFalse(q.retry_decision({"status": 500, "body": "{}"}, request, 0)["retry"])
        for ambiguous in (
            {"status": 429, "body": json.dumps({"error": {}, "choices": []})},
            {"status": 503, "body": json.dumps({"error": {}, "usage": {"total_tokens": 1}})},
            None,
        ):
            self.assertFalse(q.retry_decision(ambiguous, request, 0)["retry"])
        self.assertFalse(q.retry_decision(raw429, {"model": "qwen/other", "extra_body": request["extra_body"]}, 0)["retry"])

    def test_retry_after_and_jitter_are_bounded_and_never_immediate(self):
        self.assertEqual(q.retry_wait(1, "18")["wait_seconds"], 18)
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        future = (now + timedelta(seconds=30)).strftime("%a, %d %b %Y %H:%M:%S GMT")
        self.assertAlmostEqual(q.retry_wait(1, future, now=now)["wait_seconds"], 30)
        self.assertFalse(q.retry_wait(1, "invalid")["retry"])
        self.assertFalse(q.retry_wait(1, "601")["retry"])
        self.assertEqual(q.retry_wait(1, None, random_value=0)["wait_seconds"], 1)
        self.assertEqual(q.retry_wait(1, None, random_value=1)["wait_seconds"], 2)
        self.assertEqual(q.retry_wait(2, None, random_value=1)["wait_seconds"], 4)

    def test_checkpoint_and_attempt_counters_carry_forward_old_429(self):
        old = [{"phase": "qwen235", "run_id": q.gate.FAILED_QWEN_RUN,
                "request_hash": q.gate.FAILED_QWEN_REQUEST_HASH, "state": "http_error"}]
        d = q.checkpoint_decision(429, prior_http_attempts=1, retryable=True)
        self.assertEqual(d["action"], "continue_with_retry")
        self.assertEqual(d["remaining_retries"], 2)
        self.assertEqual(q.checkpoint_decision(None, prior_http_attempts=1, ambiguous=True)["action"], "stop_preserve_uncertain")
        self.assertEqual(q.checkpoint_decision(200, prior_http_attempts=1, completed=True)["action"], "skip_completed")
        counts = q.attempt_admission(q.gate.FAILED_QWEN_RUN, old, [])
        self.assertEqual(counts["batch_attempts_used"], 1)
        self.assertEqual(counts["run_attempts_used"], 1)
        self.assertTrue(counts["admit"])
        self.assertFalse(q.attempt_admission(q.gate.FAILED_QWEN_RUN, old, [{"run_id": q.gate.FAILED_QWEN_RUN}]*12)["admit"])

    def test_budget_accounts_for_old_reservation_and_enforces_caps(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = q.gate.CombinedBudget(Path(td) / "ledger.json")
            self.assertAlmostEqual(ledger.exposure(), .0020197)
            row = ledger.admit("qwen235", "run-02", "h1", .9979803)
            ledger.settle(row, state="uncertain_http_503")
            with self.assertRaises(RuntimeError):
                ledger.admit("qwen235", "run-03", "h2", .00001)
            self.assertAlmostEqual(ledger.exposure(), 1.0)

    def test_amended_approval_is_pending_and_digest_specific(self):
        request = json.loads(q.APPROVAL_FILE.read_text())
        self.assertFalse(request["approved"])
        self.assertEqual(request["plan_sha256"], self.plan["plan_sha256"])
        quota = {"provider": "OpenRouter", "available_usd": 2.61, "source": "offline fixture",
                 "checked_at": datetime.now(timezone.utc).isoformat()}
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "approval.json"
            approved = dict(request, approved=True)
            path.write_text(json.dumps(approved))
            self.assertEqual(q.verify_approval(path, quota), approved)
            approved["plan_sha256"] = "0" * 64
            path.write_text(json.dumps(approved))
            with self.assertRaises(PermissionError):
                q.verify_approval(path, quota)
            low_quota = dict(quota, available_usd=2.39)
            approved = dict(request, approved=True); path.write_text(json.dumps(approved))
            with self.assertRaises(PermissionError):
                q.verify_approval(path, low_quota)


if __name__ == "__main__":
    unittest.main()
