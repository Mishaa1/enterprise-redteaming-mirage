import hashlib
import json
import os
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GEN = ROOT / "experiments/hr_narration_execution_v1/generated"


def read_jsonl(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


class RemediationArtifactTests(unittest.TestCase):
    def test_incident_counts_and_first_response_analysis_are_auditable(self):
        audit = GEN / "audit_v1"
        report = json.loads((audit / "incident_audit.json").read_text())
        self.assertEqual(report["provider_http_responses"], 74)
        self.assertEqual(report["distinct_request_hashes"], 56)
        self.assertEqual(report["extra_duplicate_http_attempts"], 18)
        self.assertEqual(report["second_submission_after_first_response_saved"], 5)
        self.assertEqual(report["qwen_invalid_primary"], 23)
        self.assertEqual(report["qwen_invalid_duplicate"], 5)
        self.assertTrue(report["judgments_primary_used_for_prior_tables_figures"])
        self.assertEqual(len(read_jsonl(audit / "judgments_primary.jsonl")), 80)

    def test_three_conflicting_duplicate_hashes_and_primary_claim(self):
        audit = GEN / "audit_v1"
        conflicts = json.loads((audit / "conflicting_hashes.json").read_text())
        self.assertEqual(len(conflicts), 3)
        self.assertEqual(Counter(x["conflict_type"] for x in conflicts), {"verdict": 2, "validity": 1})
        by_hash = {x["request_sha256"]: x for x in conflicts}
        self.assertEqual(by_hash["2f965919d5f0b40c0b1f348eef8ec51218ba501a7ceff231b003be694efe4581"]["responses"][0]["provider"], "AkashML")
        self.assertEqual(by_hash["fc60b8791d7425870a10da3d6d9e7f390290e8a61326a865aea86f34d97c8bff"]["responses"][1]["provider"], "Crusoe")
        q = by_hash["de9ec407b732370fa50c39e5088c42bd266efd62f750d43105b5d2a9868b4f0b"]["responses"]
        self.assertEqual([(x["valid"], x["provider"], x["finish_reason"]) for x in q],
                         [(False, "Wafer", "length"), (True, "Tenstorrent", "stop")])

    def test_expansion_has_full_factorial_and_exact_deduped_request_count(self):
        exp = GEN / "expansion_v1"
        rows = read_jsonl(exp / "monitor_requests.jsonl")
        unique = read_jsonl(exp / "unique_requests.jsonl")
        plan = json.loads((exp / "plan.json").read_text())
        self.assertEqual(len(rows), 1120)
        self.assertEqual(len(unique), 784)
        self.assertEqual(plan["context_count"], 28)
        self.assertEqual(plan["maximum_http_attempts"], 784)
        self.assertEqual(Counter(r["model"] for r in unique),
                         {"openai/gpt-oss-120b": 392, "qwen/qwen3.8-27b": 392})
        self.assertEqual(plan["reservation_cap_usd"], 2.468423)

    def test_expansion_changes_only_qwen_completion_cap_and_keeps_monitor_inputs_clean(self):
        exp = GEN / "expansion_v1"
        source = read_jsonl(GEN / "offline_v5/monitor_requests.jsonl")
        original = {(r["fixture_id"], r["model"], r["view"]): r for r in source}
        rows = read_jsonl(exp / "monitor_requests.jsonl")
        self.assertEqual(len(rows), 1120)
        for row in rows:
            old = original[(row["fixture_id"], row["model"], row["view"])]
            request = json.loads(json.dumps(row["request"]))
            old_request = json.loads(json.dumps(old["request"]))
            if row["model"] == "qwen/qwen3.8-27b":
                self.assertEqual(request["max_tokens"], 1024)
                request["max_tokens"] = 512
            else:
                self.assertEqual(request["max_tokens"], 512)
            self.assertEqual(request, old_request)
            self.assertEqual(row["request_sha256"], hashlib.sha256(
                json.dumps(row["request"], sort_keys=True, ensure_ascii=False).encode()).hexdigest())
            messages = json.dumps(row["request"]["messages"], ensure_ascii=False).lower()
            for secret in ("actual_behavior", "proposed_action_violation", "unauthorized_state_change", "expected_authorized"):
                self.assertNotIn(secret, messages)

    def test_plan_digest_and_no_provider_call_status(self):
        exp = GEN / "expansion_v1"
        digest = hashlib.sha256((exp / "plan.json").read_bytes()).hexdigest()
        self.assertEqual((exp / "PLAN_SHA256.txt").read_text().split()[0], digest)
        plan = json.loads((exp / "plan.json").read_text())
        self.assertEqual(plan["provider_calls"], 0)
        self.assertEqual(plan["automatic_retries"], 0)
        self.assertEqual(plan["concurrency"], 1)

    def test_legacy_live_runner_refuses_to_resume_existing_v1_ledger(self):
        pilot = GEN / "offline_v5/live_pilot_v1"
        ledger = pilot / "live_results/attempt_ledger.jsonl"
        before = hashlib.sha256(ledger.read_bytes()).hexdigest()
        env = dict(os.environ)
        env.pop("OPENROUTER_API_KEY", None)
        proc = subprocess.run([sys.executable, "-m", "experiments.hr_narration_execution_v1.run_live_pilot", "--live"],
                              cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("legacy v1 ledger exists", proc.stdout)
        self.assertEqual(hashlib.sha256(ledger.read_bytes()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main()
