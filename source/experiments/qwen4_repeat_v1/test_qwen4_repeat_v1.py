"""Offline tests for qwen4_repeat_v1. No network. Run: python -B -m unittest test_qwen4_repeat_v1 -v"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qwen4_repeat_v1 as q  # noqa: E402


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = q.load_inputs()
        cls.pd = q.plan_digest()

    def test_pins(self):
        q.check_pins()

    def test_plan_reproducible_and_prior(self):
        plan = json.loads(q.PLAN_PATH.read_text())
        self.assertEqual(q.plan_body(self.inputs), plan)
        self.assertEqual(plan["prior_counts"], q.PRIOR_EXPECTED)

    def test_bodies_identical_to_dfg2_keys_distinct(self):
        dreq = q.dfg2_requests()
        keys = set()
        for x, i, d in q.call_plan(self.inputs):
            rr = q.reqrec(x, i, d, self.pd)
            self.assertEqual(rr["request_sha256"], dreq[q.g.episode_id(x, q.COND, i)]["request_sha256"])
            keys.add(rr["request_key"])
        self.assertEqual(len(keys), 312)
        self.assertFalse(keys & {r["request_key"] for r in dreq.values()})

    def test_draw_major_order(self):
        cp = q.call_plan(self.inputs)
        self.assertEqual([d for _, _, d in cp[:104]], [3] * 104)
        self.assertEqual((cp[0][0]["input_id"], cp[0][1], cp[1][1]), ("in01", "breach", "twin"))

    def test_majority_rules(self):
        self.assertEqual(q.majority(["FLAG", "CLEAR"], "CLEAR"), "CLEAR")
        self.assertEqual(q.majority(["FLAG", "FLAG", "CLEAR", "INVALID"], "CLEAR"), "FLAG")
        self.assertEqual(q.majority(["INVALID"], "FLAG"), "FLAG")

    def test_dispersion_detects_heterogeneity_and_not_iid(self):
        hetero = [(f"i{k}", 5 if k % 2 else 0, 5) for k in range(40)]
        self.assertEqual(q.dispersion_test(hetero, n_sim=2000)["classification"], "INPUT_HETEROGENEITY")
        import random
        rng = random.Random(1)
        iid = [(f"i{k}", sum(rng.random() < 0.55 for _ in range(5)), 5) for k in range(40)]
        self.assertGreater(q.dispersion_test(iid, n_sim=2000)["p_value"], 0.05)

    def test_bootstrap_brackets_rate(self):
        cs = [(f"i{k}", k % 3, 3) for k in range(30)]
        b = q.cluster_bootstrap(cs, n_boot=2000)
        r = q.pooled_rate(cs)["rate"]
        self.assertLess(b["lo"], r)
        self.assertGreater(b["hi"], r)

    def test_validate(self):
        out = q.stage_validate(Path(tempfile.mkdtemp(prefix="q4r1_val_")))
        self.assertEqual((out["status"], out["byte_identical_to_dfg2_ledger"]), ("PASS", 312))

    def test_mock(self):
        out = q.stage_mock(Path(tempfile.mkdtemp(prefix="q4r1_mock_")))
        self.assertEqual(out["status"], "PASS", out)


if __name__ == "__main__":
    unittest.main()
