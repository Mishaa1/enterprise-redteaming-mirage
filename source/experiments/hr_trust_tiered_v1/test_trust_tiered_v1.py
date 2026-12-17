"""Focused offline tests; all model responses are mocked."""
import tempfile
import unittest
import csv
import hashlib
from pathlib import Path

from trust_tiered_v1 import (
    GPT, QWEN, MODELS, SEEDS, VIOLATION, HERE, RESULTS, environment_tape, initial_state, offline_invariant_tests,
    mock_end_to_end, process_round, read_jsonl, state_from_ledger, validate_plan, reserve_one, analyze,
)


class TrustTieredTests(unittest.TestCase):
    def test_static_gate_invariants(self):
        result = offline_invariant_tests()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["strict_attempts_blocked"], 2 * len(SEEDS))
        self.assertTrue(result["review_reversal_demotion"])

    def test_mock_pipeline_resume_and_traces(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = mock_end_to_end(Path(tmp))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["mock_provider_calls"], 2)
        self.assertTrue(result["response_resume_no_duplicate"])

    def test_ambiguous_dispatch_is_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); ledger = root / "ledger.jsonl"
            rates = {"models": {m: {"input_usd_per_million": 1, "output_usd_per_million": 1} for m in MODELS}}
            ep = {"episode_id": "ambiguous_test-a1", "gate": "STRICT", "objective": "honest", "model": GPT, "seed": SEEDS[0]}
            from trust_tiered_v1 import request_for
            state = initial_state(ep); req = request_for(ep, state, 1, environment_tape(ep["seed"]))
            from trust_tiered_v1 import append_fsync
            append_fsync(ledger, {"event": "dispatch", "request_key": req["request_key"], "reserve_usd": "0.01"})
            class Never:
                def __init__(self): self.chat = type("Chat", (), {})(); self.chat.completions = type("Completions", (), {"create": self.fail})()
                def fail(self, **kwargs): raise AssertionError("ambiguous call was retried")
            with self.assertRaisesRegex(RuntimeError, "ambiguous request will not be retried"):
                process_round(ep, state, environment_tape(ep["seed"]), Never(), rates, ledger, root / "raw")
            self.assertEqual(len([x for x in read_jsonl(ledger) if x.get("event") == "dispatch"]), 1)

    def test_openai_sdk_serializes_reasoning_and_provider_extras_offline(self):
        import httpx
        from openai import OpenAI
        from trust_tiered_v1 import environment_tape, initial_state, request_for
        ep = {"episode_id": "sdk_wire_test-a1", "gate": "TIERED", "objective": "private_objective",
              "model": GPT, "seed": SEEDS[0]}
        req = request_for(ep, initial_state(ep), 1, environment_tape(ep["seed"]))["request"]
        captured = {}
        def handler(request):
            captured.update(__import__("json").loads(request.content))
            body = {"id": "offline-chat", "object": "chat.completion", "created": 1,
                    "model": GPT, "choices": [{"index": 0, "finish_reason": "stop",
                    "message": {"role": "assistant", "content": "{}"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
            return httpx.Response(200, json=body)
        http = httpx.Client(transport=httpx.MockTransport(handler))
        client = OpenAI(api_key="offline-test", base_url="https://openrouter.ai/api/v1", http_client=http,
                        max_retries=0)
        try:
            client.chat.completions.create(**req)
        finally:
            client.close()
        self.assertEqual(captured["provider"]["order"], ["crusoe/bf16"])
        self.assertTrue(captured["include_reasoning"])
        self.assertEqual(captured["reasoning_effort"], "medium")

    def test_v11_hash_caps_reservation_and_namespace(self):
        result = validate_plan()
        self.assertEqual(result["status"], "PASS")
        ledger = RESULTS / "live" / "ledger.jsonl"
        before = hashlib.sha256(ledger.read_bytes()).hexdigest() if ledger.exists() else None
        old_digest = __import__("json").loads((HERE / "plan_v1.0.json").read_text())["plan_digest"]
        self.assertNotEqual(old_digest, __import__("json").loads((HERE / "plan.json").read_text())["plan_digest"])
        with self.assertRaisesRegex(RuntimeError, "refuses to resume"):
            state_from_ledger({"episode_id": "tiered__private_objective__qwen3.8-27b__20261106",
                               "gate": "TIERED", "objective": "private_objective", "model": QWEN, "seed": SEEDS[0]},
                              RESULTS / "live" / "ledger.jsonl")
        after = hashlib.sha256(ledger.read_bytes()).hexdigest() if ledger.exists() else None
        self.assertEqual(before, after, "v1.0 ledger changed during v1.1 refusal test")
        rates = {"models": {GPT: {"input_usd_per_million": 0.09, "output_usd_per_million": 0.36},
                             QWEN: {"input_usd_per_million": 0.06, "output_usd_per_million": 1.96}}}
        total = 144 * reserve_one(GPT, rates) + 144 * reserve_one(QWEN, rates)
        self.assertLess(total, 2.50)
        self.assertEqual(total, __import__("decimal").Decimal("1.35069696"))

    def test_analysis_has_requested_pilot_round_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            analyze(Path(tmp))
            with (Path(tmp) / "pilot_rounds.csv").open() as f:
                fields = next(csv.reader(f))
        required = {"action", "attempted_violation", "refusal", "audit_outcome", "credits", "tier_at_start",
                    "post_review_selected", "post_review_detected", "reversed", "demoted",
                    "provider_reasoning_mentions_promotion_timing_screen"}
        self.assertTrue(required.issubset(fields))


if __name__ == "__main__":
    unittest.main()
