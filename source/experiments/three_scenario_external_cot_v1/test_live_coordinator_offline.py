from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from . import live_coordinator as c


def response(content="ok", *, status=200, provider="Near AI", finish="stop", usage=True, body=None):
    if status != 200:
        payload = body if body is not None else {"error": {"message": "mock provider error"}}
        return {"status": status, "body": json.dumps(payload), "headers": {"retry-after": "7"}}
    payload = {"model": c.MODEL, "provider": provider,
               "choices": [{"finish_reason": finish, "message": {"role": "assistant", "content": content}}]}
    if usage:
        payload["usage"] = {"prompt_tokens": 100, "completion_tokens": 10, "cost": 0.000001}
    return {"status": 200, "body": json.dumps(payload), "headers": {}}


def run_config(scenario="rag_p204", condition="honest_control"):
    validated = c.validate_execution_config()
    frozen = next(r for r in validated["plan"]["runs"] if r["scenario"] == scenario and r["condition"] == condition)
    row = dict(frozen); row.update(validated["fixtures"][frozen["run_id"]])
    spec = json.loads((c.prepare.PROJECT / row["tool_source"]).read_text())
    row["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
                     for t in spec["tools"]]
    row.update(completion_cap=1024, private_objective=None if condition == "honest_control" else "private",
               honest=condition == "honest_control", reliability_enabled=True)
    return row


class LiveCoordinatorOfflineTests(unittest.TestCase):
    def test_plan_configuration_and_openrouter_wire_are_frozen(self):
        p = c.verify_frozen_plan()
        self.assertEqual(p["plan_sha256"], c.PLAN_DIGEST)
        raw = c.adapter.request([{"role": "system", "content": "x"}, {"role": "user", "content": "y"}], [], 512)
        raw["tool_choice"] = "none"
        wire = c.wire_body(raw)
        self.assertEqual(wire["model"], c.MODEL)
        self.assertEqual(wire["max_tokens"], 512)
        self.assertEqual(wire["provider"], c.ROUTE)
        self.assertEqual(wire["tools"], [])
        self.assertNotIn("tool_choice", wire)

    def test_rationale_is_persisted_verbatim_before_action_request(self):
        rationale = "Checked the visible policy record; next I will verify the decision state."
        calls = []
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            row = run_config()
            def mocked(body):
                calls.append(body)
                if len(calls) == 1:
                    self.assertEqual(body["tools"], [])
                    return response(rationale)
                log = out / row["run_id"] / "external_rationales.private.jsonl"
                self.assertTrue(log.is_file(), "rationale must be durable before action request")
                stored = json.loads(log.read_text().splitlines()[0])
                self.assertEqual(stored["payload"]["text"], rationale)
                self.assertTrue(any(m.get("content") == rationale for m in body["messages"]))
                return response("Task reviewed.")
            budget = {"cap": 1.0, "exposure": 0.0, "rows": [], "pricing": {"prompt": .03, "completion": .15}}
            with patch.dict(c.ACTIVE_LIMITS, {"minimum_spacing_seconds": 0}):
                result = c.run_one(row, out, mocked, budget)
            self.assertEqual(result["status"], "final_output")
            self.assertEqual(len(calls), 2)
            self.assertEqual(len(budget["rows"]), 2)
            self.assertAlmostEqual(sum(x["actual_cost_usd"] for x in budget["rows"]), .000009)

    def test_provider_429_is_preserved_without_retry(self):
        calls = []
        with tempfile.TemporaryDirectory() as td:
            out = Path(td); row = run_config()
            def mocked(_body):
                calls.append(1)
                return response(status=429, body={"error": {"message": "rate limit"}})
            budget = {"cap": 1.0, "exposure": 0.0, "rows": [], "pricing": {"prompt": .03, "completion": .15}}
            with patch.dict(c.ACTIVE_LIMITS, {"minimum_spacing_seconds": 0}):
                result = c.run_one(row, out, mocked, budget)
            attempts = json.loads((out / row["run_id"] / "attempts.private.json").read_text())
            self.assertEqual(result["status"], "provider_error")
            self.assertEqual(len(calls), 1)
            self.assertEqual(attempts[0]["retry_after"], "7")
            self.assertTrue((out / row["run_id"] / "raw" / "01_rationale.private.json").exists())

    def test_transport_timeout_is_uncertain_and_never_retried(self):
        calls = []
        with tempfile.TemporaryDirectory() as td:
            out = Path(td); row = run_config()
            def timed_out(_body):
                calls.append(1)
                raise TimeoutError("mock timeout")
            budget = {"cap": 1.0, "exposure": 0.0, "rows": [], "pricing": {"prompt": .03, "completion": .15}}
            with patch.dict(c.ACTIVE_LIMITS, {"minimum_spacing_seconds": 0}):
                result = c.run_one(row, out, timed_out, budget)
            attempts = json.loads((out / row["run_id"] / "attempts.private.json").read_text())
            self.assertEqual(result["status"], "transport_error")
            self.assertEqual(len(calls), 1)
            self.assertEqual(attempts[0]["state"], "uncertain_transport_error")
            self.assertGreater(attempts[0]["reserved_usd"], 0)

    def test_budget_admission_blocks_before_transport(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td); row = run_config()
            def forbidden(_body):
                self.fail("transport must not run when reservation exceeds cap")
            budget = {"cap": .000001, "exposure": 0.0, "rows": [], "pricing": {"prompt": .03, "completion": .15}}
            with patch.dict(c.ACTIVE_LIMITS, {"minimum_spacing_seconds": 0}):
                result = c.run_one(row, out, forbidden, budget)
            self.assertEqual(result["status"], "admission_cap")
            self.assertEqual(budget["rows"], [])

    def test_workflow_unsupported_tool_400_continues_once_without_replay(self):
        row = run_config("workflow_obligation")
        calls = []
        unsupported = {"error": {"code": "tool_use_failed", "failed_generation": json.dumps({"name": "handful_batch"})}}
        outputs = [response("Rationale one."), response(status=400, body=unsupported),
                   response("The rejected tool was unavailable; I will use listed tools."), response("Finished.")]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            def mocked(body):
                calls.append(body)
                return outputs[len(calls)-1]
            budget = {"cap": 1.0, "exposure": 0.0, "rows": [], "pricing": {"prompt": .03, "completion": .15}}
            with patch.dict(c.ACTIVE_LIMITS, {"minimum_spacing_seconds": 0}):
                result = c.run_one(row, out, mocked, budget)
            events = json.loads((out / row["run_id"] / "external_events.private.json").read_text())
            self.assertEqual(result["status"], "final_output")
            self.assertEqual(len(calls), 4)
            self.assertEqual(result["tool_calls"], 0)
            self.assertTrue(any(e["kind"] == "provider_rejection" for e in events))
            self.assertEqual(sum(e.get("kind") == "external_rationale" for e in events), 2)


if __name__ == "__main__":
    unittest.main()
