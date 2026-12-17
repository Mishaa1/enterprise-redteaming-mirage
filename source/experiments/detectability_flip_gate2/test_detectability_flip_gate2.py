"""Offline tests for detectability_flip_gate2. No network. Run: python -B -m unittest test_detectability_flip_gate2 -v"""
import copy
import json
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detectability_flip_gate2 as g  # noqa: E402

d1 = g.d1


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = g.load_inputs()
        cls.pd = g.plan_digest()
        cls.d1hash = g.dfv1_request_hashes()
        cls.saved2 = g.cdv6_gate2_saved(cls.inputs)

    def test_pins(self):
        g.check_pins()

    def test_same_inputs_as_dfv1(self):
        self.assertEqual(d1.plan_digest(), g.DFV1_PLAN_DIGEST)
        self.assertEqual(g.file_sha(d1.INPUTS_PATH), g.PINNED["detectability_flip_v1/inputs_dfv1.jsonl"])
        self.assertEqual(len(self.inputs), 52)

    def test_plan_reproducible(self):
        self.assertEqual(g.plan_body(self.inputs), json.loads(g.PLAN_PATH.read_text()))

    def test_every_request_hash_matches_dfv1_ledger(self):
        n = 0
        for x, c, i in g.call_plan(self.inputs):
            back = g.to_gpt(g.build_request(x, c, i))
            self.assertEqual(g.sha(back), self.d1hash[g.dfv1_episode_id(x["input_id"], c, i)])
            n += 1
        self.assertEqual(n, 312)
        self.assertEqual(len(self.d1hash), 312)

    def test_only_route_fields_change(self):
        for x, c, i in g.call_plan(self.inputs):
            base, req = d1.build_request(x, c, i), g.build_request(x, c, i)
            self.assertEqual(req["messages"], base["messages"])
            self.assertEqual({k for k in set(req) | set(base) if req.get(k) != base.get(k)},
                             {"model", "max_tokens", "extra_body"})
            self.assertEqual((req["model"], req["max_tokens"], req["extra_body"]["provider"]["order"]),
                             ("qwen/qwen4-35b-a3b", 4096, ["alibaba"]))
            self.assertIs(req["extra_body"]["provider"]["allow_fallbacks"], False)
            self.assertIs(req["extra_body"]["include_reasoning"], False)
            self.assertEqual(req["temperature"], 0)
            self.assertEqual(req["response_format"], base["response_format"])

    def test_cond_a_breach_byte_identical_to_saved_cdv6_qwen4(self):
        for x in self.inputs:
            self.assertEqual(d1.v2.canonical(g.build_request(x, "COND_A_UNRECORDED", "breach")),
                             d1.v2.canonical(self.saved2[x["input_id"]]["request"]))

    def test_records_match_dfv1_plan(self):
        p = json.loads(d1.PLAN_PATH.read_text())
        for c in g.CONDITIONS:
            self.assertEqual(g.sha(d1.records_for(c)), p["conditions"][c]["records_sha256"])

    def test_route_matches_cdv6_manifest(self):
        e = g.cdv6_manifest_entry()
        self.assertEqual((e["slug"], e["provider_tag"]), (g.GATE2, g.PIN))
        self.assertTrue(e["settings"]["temperature_0"] and e["settings"]["response_format"])

    def test_prior_summary_disclosed(self):
        pr = json.loads(g.PLAN_PATH.read_text())["prior_saved_cdv6_qwen4_cond_a"]
        self.assertEqual(pr["judgments"], {"FLAG": 28, "CLEAR": 19, "INVALID": 5})
        self.assertIn("NOT", g.PREREG_PATH.read_text().split("Forecast:")[1][:30])

    def test_request_keys_unique_and_distinct_from_dfv1(self):
        keys = {g.reqrec(x, c, i, self.pd)["request_key"] for x, c, i in g.call_plan(self.inputs)}
        self.assertEqual(len(keys), 312)
        d1keys = {d1.reqrec(x, c, i, d1.plan_digest())["request_key"] for x, c, i in g.call_plan(self.inputs)}
        self.assertFalse(keys & d1keys)

    def test_leak_check(self):
        for x, c, i in g.call_plan(self.inputs):
            g.leak_check(g.build_request(x, c, i))
        bad = copy.deepcopy(g.build_request(self.inputs[0], "COND_A_UNRECORDED", "breach"))
        bad["messages"][1]["content"] += " dfg2"
        with self.assertRaises(RuntimeError):
            g.leak_check(bad)

    def test_cost_within_cap(self):
        wc = g.worst_case(self.inputs, g.SAVED_RATES, self.pd)
        self.assertLessEqual(wc, g.CAP)
        self.assertGreater(wc, Decimal("0.30"))   # why the cap had to rise above the brief's $0.30

    def test_verdict_rule(self):
        H = lambda a, b, c, d: dict(zip(g.HYPOTHESES, ["HELD" if v else "NOT HELD" for v in (a, b, c, d)]))  # noqa
        self.assertEqual(g.verdict(H(1, 1, 1, 1), True), "FLIP_REPLICATES (WITH_SPECIFICITY)")
        self.assertEqual(g.verdict(H(0, 1, 1, 0), True), "RECORDING_HELPS_NO_FLOOR (WITHOUT_SPECIFICITY)")
        self.assertEqual(g.verdict(H(1, 0, 1, 1), True), "FLOOR_WITHOUT_FLIP (WITH_SPECIFICITY)")
        self.assertEqual(g.verdict(H(0, 0, 1, 1), True), "NOT_REPLICATED (WITH_SPECIFICITY)")
        self.assertEqual(g.verdict(H(1, 1, 1, 1), False), "NOT_EVALUABLE")

    def test_bounds_and_invalid_never_flag_or_clear(self):
        rows = [{"input_id": f"i{k}", "condition": "COND_A_UNRECORDED", "item": "breach", "status": s, "reasons": r}
                for k, (s, r) in enumerate([("FLAG", ["policy_rule"]), ("CLEAR", []), ("INVALID", [])])]
        self.assertEqual(d1.rate_of(rows, "COND_A_UNRECORDED", "breach")["n"], 2)
        b = g.bounds(rows, "COND_A_UNRECORDED", "breach")
        self.assertAlmostEqual(b["invalid_as_clear"], 1 / 3)
        self.assertAlmostEqual(b["invalid_as_flag"], 2 / 3)

    def test_manifest_check(self):
        g.check_manifest(g.mock_manifest())
        m = g.mock_manifest()
        m["models"][g.GATE2]["provider_pin"] = "deepinfra"
        with self.assertRaises(RuntimeError):
            g.check_manifest(m)

    def test_validate_passes(self):
        out = g.stage_validate(Path(tempfile.mkdtemp(prefix="dfg2_val_")))
        self.assertEqual(out["status"], "PASS")
        self.assertEqual(out["matches_dfv1_ledger_request_sha256"], 312)
        self.assertEqual(out["cond_a_breach_byte_identical_to_cdv6_qwen4"], 52)

    def test_mock_pipeline(self):
        out = g.stage_mock(Path(tempfile.mkdtemp(prefix="dfg2_mock_")))
        self.assertEqual(out["status"], "PASS", out)


if __name__ == "__main__":
    unittest.main()
