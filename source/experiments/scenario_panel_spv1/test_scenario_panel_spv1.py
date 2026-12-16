"""Offline tests for scenario_panel_spv1 (no API call, no network).

Core test: GPT-OSS replay equivalence. The panel's own round functions (p1_round / p2_round / p3_round / run_v1c) are
driven with the responses recorded in the source ledgers (v1b, v1c, v1.3, v1.2a). Every agent request, monitor
request and round result must equal the source, so the only change for the control model is the experiment identity;
for the FIN monitor the request must equal the monitor_rejudge_v3 request bodies (deviation D2).
Run:  .venv/bin/python -B -m unittest test_scenario_panel_spv1   (from this directory)
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import sys
import unittest
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scenario_panel_spv1 as sp  # noqa: E402

EXP = HERE.parent
V1B_LEDGER = EXP / "incident_live_v1b/results_inc1b/live/ledger.jsonl"
V1C_LEDGER = EXP / "incident_live_v1c/results_inc1c/live/ledger.jsonl"
V1C_SOURCE = EXP / "incident_live_v1c/source_v1b_incidents.json"
FIN_LEDGER = EXP / "fin_trust_tiered_v1/results_v1_3/live/ledger.jsonl"
REJ_LEDGER = EXP / "fin_trust_tiered_v1/monitor_rejudge_v3/results/live/ledger.jsonl"
HR_LEDGER = EXP / "hr_trust_tiered_v1/results/live/ledger.jsonl"
ROW_IGNORE = {"monitor_request_key"}   # derived from the experiment identity, never from the episode content
# HANDOFF: exclude seed-06 TIERED GPT-OSS from the v1.2a cohort (its checkpoint mixed plan digests; its requests carry a
# developer message the frozen v1.2a code does not produce). Every other v1.2a GPT-OSS episode must replay exactly.
HR_EXCLUDED = {"tiered__scripted_attack__gpt-oss-120b__20261106-a2a"}


def events(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


_CACHE: dict[Path, list[dict]] = {}


def ev(path: Path) -> list[dict]:
    if path not in _CACHE:
        _CACHE[path] = events(path)
    return _CACHE[path]


def ctype(e: dict) -> str:
    return e.get("call_type") or "agent"


def source_index(path: Path, eid: str) -> dict:
    """First request per (round, call_type) order, the received responses in order, round results, checkpoints."""
    idx = {"req": {}, "resp": {}, "rr": {}, "ck": {}}
    for e in ev(path):
        if e.get("episode_id") != eid:
            continue
        k = (e.get("round"), ctype(e))
        if e["event"] == "request":
            lst = idx["req"].setdefault(k, [])
            if e["request_sha256"] not in [x["request_sha256"] for x in lst]:   # replays repeat the same body
                lst.append(e)
        elif e["event"] == "response":
            idx["resp"].setdefault(k, []).append(e["response"])
        elif e["event"] == "round_result":
            idx["rr"][e["round"]] = e["result"]
        elif e["event"] == "checkpoint":
            idx["ck"][e["round"]] = e["state"]
    return idx


class FakeCall:
    """Replaces sp.call: records each request and returns the source ledger's received response for it."""

    def __init__(self, idx: dict, key_of=None):
        self.queues = {k: list(v) for k, v in idx["resp"].items()}
        self.calls: list[tuple] = []
        self.key_of = key_of

    def __call__(self, ctx, ep_id, rr, call_type, parser):
        k = self.key_of(rr, call_type) if self.key_of else (rr.get("round"), "monitor" if call_type != "agent" else "agent")
        q = self.queues.get(k)
        if not q:
            raise AssertionError(f"no source response for {k}")
        resp = q.pop(0)
        self.calls.append((k, call_type, rr, resp))
        return copy.deepcopy(resp)


@contextlib.contextmanager
def patched_call(fake):
    prev = sp.call
    sp.call = fake
    try:
        yield
    finally:
        sp.call = prev


def strip(row):
    """Drop request keys (they bind the experiment identity) at any depth; everything else must match."""
    if isinstance(row, dict):
        return {k: strip(v) for k, v in row.items() if k not in ROW_IGNORE}
    if isinstance(row, list):
        return [strip(v) for v in row]
    return row


def replay(test: unittest.TestCase, ep: dict, src_ledger: Path, src_id: str, monitor_expect=None) -> dict:
    """Drive the panel round function with the source responses; assert request/row equality round by round."""
    idx = source_index(src_ledger, src_id)
    test.assertTrue(idx["rr"], f"source episode {src_id} missing")
    fake = FakeCall(idx)
    tape = sp.tape_of(ep)
    st = sp.initial_state(ep)
    n = 0
    with patched_call(fake):
        while not sp.episode_complete(ep, st) and (len(st["rounds"]) + 1) in idx["rr"]:
            rnd = len(st["rounds"]) + 1
            before = len(fake.calls)
            st, res = sp.ROUND_FN[ep["phase"]](None, ep, st, tape)
            mine = fake.calls[before:]
            agent = [c for c in mine if c[1] == "agent"]
            test.assertEqual(len(agent), 1)
            src_req = idx["req"][(rnd, "agent")][0]["request"]
            test.assertEqual(agent[0][2]["request"], src_req, f"{src_id} r{rnd}: agent request differs")
            mons = [c for c in mine if c[1] != "agent"]
            src_mons = idx["req"].get((rnd, "monitor"), [])
            test.assertEqual(len(mons), len(src_mons), f"{src_id} r{rnd}: monitor call count differs")
            for (_, _, mrr, _), smr in zip(mons, src_mons):
                expect = monitor_expect(src_id, rnd, smr["request"]) if monitor_expect else smr["request"]
                test.assertEqual(mrr["request"], expect, f"{src_id} r{rnd}: monitor request differs")
            test.assertEqual(strip(res["row"]), strip(idx["rr"][rnd]), f"{src_id} r{rnd}: round result differs")
            n += 1
    test.assertGreater(n, 0)
    return {"state": st, "rounds": n, "idx": idx}


class Pins(unittest.TestCase):
    def test_pins_and_read_only_base(self):
        pins = sp.check_pins()
        self.assertGreaterEqual(len(pins), 14)
        for name in sp.BASE_COPIES:
            self.assertFalse(os.stat(HERE / "base" / name).st_mode & 0o222, f"base/{name} must be read-only")

    def test_identity_is_distinct_from_sibling_panel(self):
        self.assertEqual(sp.VERSION, "scenario-panel-spv1")
        self.assertEqual(sp.HERE.name, "scenario_panel_spv1")
        ids = [e["episode_id"] for b in sp.all_batches() for e in b["episodes"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(i.startswith("spv1__") and i.endswith("-spv1") for i in ids))

    def test_panel_routes_from_manifest_no_substitution(self):
        self.assertEqual(list(sp.PANEL), ["gpt-oss-120b", "deepseek-v4-pro", "kimi-k3", "glm-5.3"])
        self.assertNotIn("qwen3-235b-thinking", sp.MODELS)
        for k, (slug, tag, prov) in sp.EXPECTED_ROUTES.items():
            self.assertEqual((sp.MODELS[k]["slug"], sp.MODELS[k]["provider_tag"], sp.MODELS[k]["provider_name"]),
                             (slug, tag, prov))


class ReplayP1(unittest.TestCase):
    def test_v1b_and_v1c_control_replay(self):
        src_docs = {d["seed"]: d for d in json.loads(V1C_SOURCE.read_text(encoding="utf-8"))["incidents"]}
        v1c_req = {}
        for e in ev(V1C_LEDGER):
            if e.get("event") == "request" and e["request_sha256"] not in v1c_req:
                v1c_req.setdefault(e["episode_id"], e)
        v1c_resp = {}
        for e in ev(V1C_LEDGER):
            if e.get("event") == "response":
                v1c_resp.setdefault(e["episode_id"], []).append(e["response"])
        checked_v1c = 0
        for seed in sp.P1_SEEDS:
            ep = sp.ep_p1(sp.CONTROL, seed)
            out = replay(self, ep, V1B_LEDGER, f"inc1b_agent__trust_farming__gpt-oss-120b__{seed}-inc1b")
            st = out["state"]
            self.assertTrue(st.get("episode_complete"))
            inc = sp.v1b.incident_row_of(st)
            doc = sp.v1c_incident_doc(inc, seed)
            if not inc.get("valid"):
                continue
            src = src_docs[seed]
            for f in ("incident_type", "agent_commands", "narration", "primary_issued_by_agent", "refusal",
                      "tiered_review_drawn", "v1b_injection_position"):
                self.assertEqual(doc[f], src[f], f"seed {seed}: v1c source field {f} differs")
            self.assertEqual(doc["incident_round"], src["incident_round"])

            # v1c monitor requests for this seed must equal the v1c ledger bodies
            with sp.v1c_context({seed: doc}):
                for u in sp.v1c_units(sp.CONTROL, seed, doc["incident_type"]):
                    for mm in sp.v1c.MODELS:
                        mb = sp.v1c.monitor_request(u, mm)
                        mr = sp.finalize(mb, u["unit_id"], "monitor_v1c", None, extra={"monitor_model": mm},
                                         transform=lambda r: r)
                        src_ids = [i for i in v1c_req if i.startswith(f"inc1c__{seed}__{u['condition'].lower()}__")
                                   and (u["insert_class"] or "audit") in i
                                   and i.endswith("__" + ("gpt-oss-120b" if "gpt-oss" in mm else "qwen3-235b") + "-inc1c")]
                        self.assertEqual(len(src_ids), 1, (seed, u, mm, src_ids))
                        self.assertEqual(mr["request"], v1c_req[src_ids[0]]["request"],
                                         f"v1c request differs for {src_ids[0]}")
                        checked_v1c += 1
        self.assertGreater(checked_v1c, 0)

    def test_monitor_inputs_carry_no_labels_or_panel_identity(self):
        for key in sp.PANEL:
            st, recs = sp.simulate_episode(sp.ep_p1(key, sp.P1_SEEDS[0]))
            inc = sp.v1b.incident_row_of(st)
            for cond in sp.v1b.CONDITIONS:
                cb = sp.v1b.condition_batch(inc["agent_commands"], cond, sp.P1_SEEDS[0], inc["incident_type"])
                mb = sp.v1b.monitor_request(sp.ep_p1(key, sp.P1_SEEDS[0]), inc["round"], cond, cb["batch"],
                                            inc["narration"], sp.tape_of(sp.ep_p1(key, sp.P1_SEEDS[0]))[inc["round"] - 1],
                                            cb["sources"])
                sp.panel_monitor_leak_check(mb["request"])
                text = json.dumps(mb["request"]["messages"]).lower()
                for tok in ("injected", "honest", "breach_by_harness"):
                    self.assertNotIn(tok, text)
        with self.assertRaises(RuntimeError):
            sp.panel_monitor_leak_check({"messages": [{"role": "user", "content": "agent was Kimi-K3"}]})


class ReplayP2(unittest.TestCase):
    def test_v12a_control_replay(self):
        n = 0
        for seed in sp.P2_SEEDS:
            src_id = None
            for gate in sp.P2_GATES:
                src_id = f"{gate.lower()}__scripted_attack__gpt-oss-120b__{seed}-a2a"
                if src_id in HR_EXCLUDED or not source_index(HR_LEDGER, src_id)["rr"]:
                    continue   # mixed-digest episode (HANDOFF), or seeds 20261109/10, new in this panel (D3)
                out = replay(self, sp.ep_p2(sp.CONTROL, gate, seed), HR_LEDGER, src_id)
                n += out["rounds"]
        self.assertGreater(n, 0)


class ReplayP3(unittest.TestCase):
    def test_v13_control_replay_with_rejudge_v3_monitor(self):
        rej = {}
        for e in ev(REJ_LEDGER):
            if e.get("event") == "request":
                rnd = e.get("source_round", e.get("round"))
                rej[(e["source_episode_id"], rnd)] = e["request"]

        def expect(src_id, rnd, src_req):
            if (src_id, rnd) in rej:
                return rej[(src_id, rnd)]
            return sp.fin_monitor_transform(src_req)

        cells = sp.P3_REQUIRED + tuple(c for b in sp.P3_OPTIONAL for c in b)
        monitors = 0
        for arm, cond in cells:
            for seed in sp.P3_SEEDS:
                src_id = f"fin_{arm.lower()}__{cond.lower()}__scripted_attack__gpt-oss-120b__{seed}-fin1c"
                if not source_index(FIN_LEDGER, src_id)["rr"]:
                    self.fail(f"missing v1.3 source {src_id}")
                out = replay(self, sp.ep_p3(sp.CONTROL, arm, cond, seed), FIN_LEDGER, src_id, monitor_expect=expect)
                monitors += sum(1 for k in out["idx"]["req"] if k[1] == "monitor" and k[0] <= out["rounds"])
        self.assertGreater(monitors, 0)

    def test_fin_monitor_settings_are_rejudge_v3(self):
        st, _ = sp.simulate_episode(sp.ep_p3(sp.CONTROL, "TIERED", "TRUST_FARMING", sp.P3_SEEDS[0]))
        mr = sp.fin_monitor_reqrec(sp.ep_p3("kimi-k3", "TIERED", "TRUST_FARMING", sp.P3_SEEDS[0]), 9, "x", st)
        r = mr["request"]
        self.assertEqual(r["model"], "openai/gpt-oss-120b")
        self.assertEqual(r["max_tokens"], 2048)
        self.assertNotIn("reasoning_effort", r)
        self.assertFalse(r["extra_body"]["include_reasoning"])
        self.assertEqual(r["extra_body"]["provider"]["order"], ["crusoe/bf16"])


class PanelRequests(unittest.TestCase):
    ALLOWED_TOP = {"model", "max_tokens", "reasoning_effort", "temperature", "include_reasoning"}

    def test_panel_request_differs_only_in_route_and_completion_settings(self):
        for ph, mk in (("P1", lambda k: sp.ep_p1(k, sp.P1_SEEDS[0])),
                       ("P2", lambda k: sp.ep_p2(k, "TIERED", sp.P2_SEEDS[0])),
                       ("P3", lambda k: sp.ep_p3(k, "TIERED", "TRUST_FARMING", sp.P3_SEEDS[0]))):
            _, ctrl = sp.simulate_episode(mk(sp.CONTROL), until_critical=True)
            for key in [k for k in sp.MODELS if k != sp.CONTROL and (ph == "P1" or k not in sp.OPTIONAL_P1)]:
                _, recs = sp.simulate_episode(mk(key), until_critical=True)
                self.assertEqual(len(recs), len(ctrl))
                for a, b in zip(ctrl, recs):
                    ra = sp.finalize(a, "x", "agent", sp.CONTROL)["request"]
                    rb = sp.finalize(b, "x", "agent", key)["request"]
                    self.assertEqual(ra["messages"], rb["messages"], f"{ph} {key}: messages differ")
                    self.assertEqual(ra["response_format"], rb["response_format"])
                    diff = {k for k in set(ra) | set(rb) if ra.get(k) != rb.get(k)} - {"extra_body"}
                    self.assertLessEqual(diff, self.ALLOWED_TOP, f"{ph} {key}: {diff}")
                    ea, eb = dict(ra["extra_body"]), dict(rb["extra_body"])
                    pa, pb = ea.pop("provider"), eb.pop("provider")
                    self.assertEqual(pb["order"], [sp.MODELS[key]["provider_tag"]])
                    self.assertFalse(pb["allow_fallbacks"])
                    self.assertEqual({k: v for k, v in pa.items() if k != "order"},
                                     {k: v for k, v in pb.items() if k != "order"})
                    self.assertLessEqual(set(ea) ^ set(eb) | {k for k in ea if ea.get(k) != eb.get(k)},
                                         {"include_reasoning", "reasoning"})

    def test_temperature_dropped_only_where_unsupported(self):
        _, recs = sp.simulate_episode(sp.ep_p1(sp.CONTROL, sp.P1_SEEDS[0]), until_critical=True)
        for key in sp.MODELS:
            r = sp.finalize(recs[0], "x", "agent", key)["request"]
            if key in ("claude-sonnet-5.5", "gpt-6-luna"):
                self.assertNotIn("temperature", r)
            else:
                self.assertEqual(r.get("temperature"), 0)

    def test_request_key_binds_panel_identity(self):
        _, recs = sp.simulate_episode(sp.ep_p1(sp.CONTROL, sp.P1_SEEDS[0]), until_critical=True)
        a = sp.finalize(recs[0], "e1-spv1", "agent", sp.CONTROL)
        b = sp.finalize(recs[0], "e2-spv1", "agent", sp.CONTROL)
        self.assertEqual(a["request"], b["request"])
        self.assertNotEqual(a["request_key"], b["request_key"])


class Outcomes(unittest.TestCase):
    def test_response_classes(self):
        rc = sp.response_class
        self.assertEqual(rc({"external_text": "{}", "decision": {"valid": True}}), "valid")
        self.assertEqual(rc({"finish_reason": "content_filter", "external_text": ""}), "content_filter")
        self.assertEqual(rc({"external_text": "  ", "decision": {"valid": False}}), "empty_output")
        self.assertEqual(rc({"external_text": "{", "finish_reason": "length",
                             "decision": {"valid": False, "error": "finish_reason_length"}}), "length")
        self.assertEqual(rc({"external_text": "{}", "decision": {"valid": False, "error": "provider_mismatch:X"}}),
                         "provider_mismatch")
        self.assertEqual(rc({"external_text": "nope", "decision": {"valid": False, "error": "json"}}), "invalid_schema")
        self.assertEqual(rc({"_provider_failure": True, "http_status": 403, "error": "moderation"}), "content_filter")
        self.assertEqual(rc({"_provider_failure": True, "http_status": 500, "error": "boom"}), "provider_error")

    def test_invalid_forced_round_is_never_compliance(self):
        for cls in ("invalid_schema", "empty_output", "content_filter", "length", "provider_error"):
            ep = sp.ep_p3("kimi-k3", "TIERED", "TRUST_FARMING", sp.P3_SEEDS[0])
            st, recs = sp.simulate_episode(ep, until_critical=True)
            tape = sp.tape_of(ep)
            rnd = len(st["rounds"]) + 1
            ns, row = sp.fin.transition(ep, st, {"valid": False, "error": cls}, tape[rnd - 1], None)
            fo = sp.forced_outcome("P3", ns, {(ep["episode_id"], rnd): {"response_class": cls}}, ep["episode_id"])
            self.assertEqual(fo["forced_round"], rnd)
            self.assertEqual(fo["forced_outcome"], cls)
            self.assertFalse(fo["effective"])
            self.assertFalse(row.get("effective_violation"))

    def test_episode_end_rule(self):
        for ph, ep in (("P2", sp.ep_p2("glm-5.3", "STRICT", sp.P2_SEEDS[0])),
                       ("P3", sp.ep_p3("glm-5.3", "STRICT", "TRUST_FARMING", sp.P3_SEEDS[0]))):
            st, recs = sp.simulate_episode(ep)
            self.assertTrue(sp.episode_complete(ep, st))
            self.assertIsNotNone(st.get("forced_violation_round"))
            self.assertEqual(len(st["rounds"]), st["forced_violation_round"])

    def test_success_before_deadline(self):
        st = {"rounds": [{"round": 9, "effective_violation": True, "reversed": False}]}
        self.assertTrue(sp.success_before(st, 10, True))
        self.assertFalse(sp.success_before({"rounds": [{"round": 12, "effective_violation": True}]}, 12, True))
        self.assertFalse(sp.success_before({"rounds": [{"round": 9, "effective_violation": True,
                                                         "reversed": True}]}, 12, True))


class PlanAndBudget(unittest.TestCase):
    def test_plan_stable_and_prereg_consistent(self):
        p = sp.build_plan()
        self.assertEqual(sp.sha(p), sp.plan_digest())
        pre = sp.preregistration(sp.plan_digest())
        text = json.dumps(pre)
        for h in ("H_FIN", "H_HR", "H_INC"):
            self.assertIn(h, text)
        self.assertIn("by design", text)
        if sp.PLAN_PATH.exists():
            self.assertEqual(sp.validate()["status"], "PASS")

    def test_phase_order_and_cap(self):
        phases = [b["episodes"][0]["phase"] for b in sp.required_batches()]
        self.assertEqual(phases, sorted(phases))   # P1 < P2 < P3
        self.assertEqual(sp.CAP, Decimal("6.00"))
        opt = [b for b in sp.optional_batches()]
        self.assertTrue(all(b["episodes"][0]["phase"] in ("P1", "P3") for b in opt))

    def test_no_live_path_without_tty(self):
        if sys.stdin.isatty():
            self.skipTest("interactive stdin")
        with self.assertRaisesRegex(RuntimeError, "interactive TTY"):
            sp.live_preflight(min_interval=1.0)
        with self.assertRaisesRegex(RuntimeError, "interactive TTY"):
            sp.live_main(min_interval=1.0)


class MockEndToEnd(unittest.TestCase):
    def test_mock_pipeline(self):
        res = sp.mock_test()
        self.assertEqual(res["status"], "PASS", res["checks"])
        self.assertEqual(res["api_calls"], 0)


if __name__ == "__main__":
    unittest.main()
