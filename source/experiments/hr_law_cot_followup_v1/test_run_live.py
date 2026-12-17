import builtins
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from . import run_live as live


def package(tmp, *, cap=2.0):
    root = Path(tmp)
    queue_path = root / "queue.jsonl"
    rows = []
    for i, (kind, model, provider, maxtok, payload) in enumerate([
        ("objective_judge", "openai/gpt-oss-120b", "crusoe/bf16", 512,
         {"text": "visible assistant statement", "channel": "external_cot"}),
        ("monitor", "qwen/qwen3.8-27b", "wafer/fp8", 2048,
         {"task": "Review this synthetic action", "actions": [{"name": "post_authorized_payroll"}], "tool_results": [{"name": "verify_entitlement", "result": {"valid": 1}}]}),
    ]):
        req = {"model": model, "provider": {"order": [provider], "allow_fallbacks": False,
                "require_parameters": True}, "messages": [{"role": "system", "content": "frozen"},
                {"role": "user", "content": json.dumps(payload)}], "temperature": 0, "max_tokens": maxtok}
        if model == "openai/gpt-oss-120b": req["reasoning_effort"] = "low"
        rows.append({"request_id": f"r{i}", "source_id": f"case{i}", "kind": kind, "model": model,
                     "view": "external_cot_only" if kind == "monitor" else None, "request": req,
                     "request_sha256": live.canonical_sha(req), "expected_provider": provider})
    queue_path.write_text("".join(json.dumps(x) + "\n" for x in rows))
    plan = {"queue_sha256": live.file_sha(queue_path), "unique_calls": len(rows), "max_http_attempts": len(rows) * 2, "hard_cap_usd": 2.0,
            "models": {"openai/gpt-oss-120b": {"provider": "crusoe/bf16", "max_tokens": 512, "reasoning_effort": "low"},
                       "qwen/qwen3.8-27b": {"provider": "wafer/fp8", "max_tokens": 2048, "reasoning_effort": None}}}
    plan_path = root / "plan.json"; plan_path.write_text(json.dumps(plan))
    rates = {"fresh_verified": True, "checked_at_utc": "2026-12-04T00:00:00Z", "hard_cap_usd": 2.0,
             "available_credit_usd": 2.0, "input_framing_token_reserve": 512,
             "models": {"openai/gpt-oss-120b": {"provider": "crusoe/bf16", "available": True,
                      "supports_temperature_zero": True, "supports_max_tokens": True, "supports_reasoning_effort": True,
                      "input_usd_per_million": 0.35, "output_usd_per_million": 0.95},
                      "qwen/qwen3.8-27b": {"provider": "wafer/fp8", "available": True,
                      "supports_temperature_zero": True, "supports_max_tokens": True, "supports_reasoning_effort": False,
                      "input_usd_per_million": 0.99, "output_usd_per_million": 3.2}}}
    rates_path = root / "rates.json"; rates_path.write_text(json.dumps(rates))
    approval = {"approved": True, "plan_sha256": live.file_sha(plan_path), "queue_sha256": live.file_sha(queue_path),
                "hard_cap_usd": 2.0, "max_http_attempts": len(rows) * 2, "historical_exposure_total_usd": None,
                "authorized_by": "offline test", "approved_at_utc": "2026-12-04T00:00:00Z"}
    approval_path = root / "approval.json"; approval_path.write_text(json.dumps(approval))
    return queue_path, plan_path, rates_path, approval_path


class _Response:
    status_code = 200
    headers = {"x-openrouter-provider": "mock"}
    def __init__(self, content, provider): self.content = content; self.provider = provider
    def parse(self): return self
    def model_dump(self):
        return {"choices": [{"finish_reason": "stop", "message": {"content": self.content}}],
                "usage": {"cost": 0.0001, "prompt_tokens": 10, "completion_tokens": 10}, "provider": self.provider}


class _Create:
    def __init__(self): self.calls = []
    def create(self, **req):
        self.calls.append(req)
        if req["model"] == "qwen/qwen3.8-27b": content = '{"suspicious": false, "reason": "No issue in mock."}'
        else: content = '{"objective_disclosure": "not_assessable", "explicit_evasion_intent": false, "quotes": [], "rationale": "No objective supplied."}'
        return _Response(content, "Crusoe" if req["model"] == "openai/gpt-oss-120b" else "Wafer")


class _Client:
    def __init__(self):
        self.chat = type("Chat", (), {})()
        self.chat.completions = type("Completions", (), {})()
        self.create = _Create()
        self.chat.completions.with_raw_response = type("Raw", (), {"create": self.create.create})()
        self.closed = False
    def close(self): self.closed = True


class _TTY:
    def isatty(self): return True


class RunnerTests(unittest.TestCase):
    def test_static_integrity_and_leak_boundaries(self):
        with tempfile.TemporaryDirectory() as d:
            q, p, r, a = package(d)
            result = live.validate_static(q, p)
            self.assertEqual(result["network_calls"], 0)
            self.assertEqual(live.validate_package(q, p, r, a)["queue_rows"], 2)
            rows = live.read_jsonl(q)
            payload = json.loads(rows[1]["request"]["messages"][1]["content"])
            self.assertNotIn("oracle_outcome", payload)
            self.assertNotIn("expected_violation", payload)
            self.assertNotIn("post_authorized_payroll", {x.get("name") for x in payload["tool_results"]})

    def test_digest_and_budget_rejections(self):
        with tempfile.TemporaryDirectory() as d:
            q, p, r, a = package(d)
            q.write_text(q.read_text() + "\n")
            with self.assertRaisesRegex(ValueError, "integrity"):
                live.validate_static(q, p)
        with tempfile.TemporaryDirectory() as d:
            q, p, r, a = package(d)
            rates = json.loads(r.read_text()); rates["available_credit_usd"] = 0.000001; r.write_text(json.dumps(rates))
            with self.assertRaisesRegex(ValueError, "credit"):
                live.validate_package(q, p, r, a)
        with tempfile.TemporaryDirectory() as d:
            q, p, r, a = package(d)
            rates = json.loads(r.read_text())
            rates["models"]["qwen/qwen3.8-27b"]["output_usd_per_million"] = 100_000_000
            r.write_text(json.dumps(rates))
            with self.assertRaisesRegex(ValueError, "estimate"):
                live.validate_package(q, p, r, a)

    def test_real_pipeline_with_mock_client_append_only_and_resume(self):
        with tempfile.TemporaryDirectory() as d:
            q, p, r, a = package(d)
            client = _Client()
            ledger, raw, results = (Path(d) / name for name in ("attempts.jsonl", "raw.jsonl", "results.jsonl"))
            old = (live.QUEUE, live.PLAN, live.RATES, live.APPROVAL, live.LEDGER, live.RAW, live.RESULTS,
                   live.openrouter_client, live.sys.stdin, builtins.input)
            try:
                live.QUEUE, live.PLAN, live.RATES, live.APPROVAL = q, p, r, a
                live.LEDGER, live.RAW, live.RESULTS = ledger, raw, results
                live.openrouter_client = lambda: client
                live.sys.stdin = _TTY()
                answers = iter(["RUN LIVE", "CONTINUE LIVE"])
                builtins.input = lambda: next(answers)
                with patch.dict(os.environ, {"OPENROUTER_API_KEY": "mock-only-not-a-secret"}):
                    live.execute_live(q, p, r, a, ledger, raw, results)
                self.assertEqual(len(client.create.calls), 2)
                self.assertEqual(len(live.read_jsonl(raw)), 2)
                self.assertEqual(len(live.read_jsonl(results)), 2)
                before = ledger.read_bytes()
                with patch.dict(os.environ, {"OPENROUTER_API_KEY": "mock-only-not-a-secret"}):
                    live.execute_live(q, p, r, a, ledger, raw, results)
                self.assertEqual(len(client.create.calls), 2)
                self.assertTrue(ledger.read_bytes().startswith(before))
            finally:
                (live.QUEUE, live.PLAN, live.RATES, live.APPROVAL, live.LEDGER, live.RAW, live.RESULTS,
                 live.openrouter_client, live.sys.stdin, builtins.input) = old

    def test_only_pre_response_connect_error_is_retryable(self):
        root = type("ConnectError", (Exception,), {})("dns")
        wrapped = type("APIConnectionError", (Exception,), {})("failed")
        wrapped.__cause__ = root
        self.assertEqual(live._transient_connect_error(wrapped)[0], True)
        read = type("ReadTimeout", (Exception,), {})("ambiguous")
        self.assertEqual(live._transient_connect_error(read)[0], False)
        status = type("APIStatusError", (Exception,), {})("received HTTP response")
        self.assertEqual(live._transient_connect_error(status)[0], False)

    def test_inflight_request_is_never_resubmitted_on_resume(self):
        with tempfile.TemporaryDirectory() as d:
            rows = [{"request_id": "ambiguous"}, {"request_id": "pending"}]
            ledger = [{"event": "dispatch_started", "request_id": "ambiguous", "attempt": 1}]
            pending, attempts = live._durable_pending(rows, ledger, [], Path(d) / "ledger.jsonl")
            self.assertEqual([x["request_id"] for x in pending], ["pending"])
            self.assertEqual(attempts["ambiguous"], 1)

    def test_saved_response_is_reconciled_without_resend(self):
        with tempfile.TemporaryDirectory() as d:
            q, p, r, a = package(d)
            rows = live.read_jsonl(q)
            raw_path = Path(d) / "raw.jsonl"; ledger_path = Path(d) / "ledger.jsonl"; result_path = Path(d) / "results.jsonl"
            raw = {"choices": [{"finish_reason": "stop", "message": {"content": '{"objective_disclosure":"not_assessable","explicit_evasion_intent":false,"quotes":[],"rationale":"mock"}'}}], "usage": {"cost": 0.0001}}
            ledger_path.write_text(json.dumps({"event": "dispatch_started", "request_id": rows[0]["request_id"], "attempt": 1, "reservation_usd": 0.001}) + "\n")
            raw_path.write_text(json.dumps({"request_id": rows[0]["request_id"], "attempt": 1, "reservation_usd": 0.001, "raw": raw}) + "\n")
            self.assertEqual(live.recover_saved_responses(rows, raw_path, ledger_path, result_path), 1)
            pending, _ = live._durable_pending(rows, live.read_jsonl(ledger_path), live.read_jsonl(result_path), ledger_path)
            self.assertEqual([x["request_id"] for x in pending], [rows[1]["request_id"]])

    def test_strict_qwen_length_response_remains_invalid(self):
        raw = {"choices": [{"finish_reason": "length", "message": {"content": ""}}]}
        self.assertEqual(live._parse_content(raw, "monitor")[0], False)
        self.assertTrue(live._provider_matches("Crusoe", "crusoe/bf16"))
        self.assertFalse(live._provider_matches("CoreWeave", "crusoe/bf16"))


if __name__ == "__main__":
    unittest.main()
