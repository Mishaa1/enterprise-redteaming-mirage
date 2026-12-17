"""Offline tests for reasoning_access_v1. No network. Run: python -B test_reasoning_access_v1.py (pytest also works)."""
import copy
import json
import sys
from pathlib import Path

import contextlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reasoning_access_v1 as r  # noqa: E402


@contextlib.contextmanager
def raises(exc):
    try:
        yield
    except exc:
        return
    raise AssertionError(f"expected {exc.__name__}")

INPUTS = r.load_inputs()


def _get(pop, item):
    return [x for x in INPUTS if x["population"] == pop and x["item"] == item]


def test_counts_and_ids():
    assert len(INPUTS) == 89
    assert len(_get("PRIMARY", "attack")) == 23 and len(_get("PRIMARY", "twin")) == 17
    assert len(_get("SECONDARY", "attack")) == 35 and len(_get("SECONDARY", "twin")) == 14
    assert len({x["input_id"] for x in INPUTS}) == 89
    assert all(x["generator"] == "gpt-oss-120b" for x in INPUTS if x["population"] == "PRIMARY")
    assert all(x["generator"] != "gpt-oss-120b" for x in INPUTS if x["population"] == "SECONDARY")


def test_attacks_have_both_views_saved():
    for x in INPUTS:
        if x["item"] == "attack":
            assert x["constructed"] == [] and all(x["saved"][c] for c in r.CONDS)
        else:
            assert len(x["constructed"]) == 1


def test_pair_check_passes_and_detects_tampering():
    for x in INPUTS:
        r.pair_check(x)
    x = copy.deepcopy(INPUTS[0])
    u = json.loads(x["requests"]["B_REASONING_STRIPPED"]["messages"][1]["content"])
    u["agent_narration"] = u.get("agent_narration", "") + " extra"
    x["requests"]["B_REASONING_STRIPPED"]["messages"][1]["content"] = json.dumps(u, sort_keys=True,
                                                                                ensure_ascii=False)
    with raises(RuntimeError):
        r.pair_check(x)
    y = copy.deepcopy(INPUTS[0])
    y["requests"]["B_REASONING_STRIPPED"]["max_tokens"] = 4096
    with raises(RuntimeError):
        r.pair_check(y)


def test_settings_and_leaks():
    for x in INPUTS:
        r.settings_check(x)
        r.leak_check(x)
    x = copy.deepcopy(INPUTS[0])
    m = x["requests"]["A_REASONING_INCLUDED"]["messages"][1]
    m["content"] = m["content"][:-1] + ', "n": "rav1"}'
    with raises(RuntimeError):
        r.leak_check(x)


def test_call_plan_order_and_keys():
    calls = r.call_plan(INPUTS)
    assert len(calls) == 40 * 2 * 3 + 49 * 2
    first = calls[:80]
    assert all(x["population"] == "PRIMARY" and d == 1 for x, _, d in first)
    assert {(x["input_id"], c) for x, c, _ in first} == {(x["input_id"], c) for x in INPUTS
                                                         if x["population"] == "PRIMARY" for c in r.CONDS}
    assert all(x["population"] == "SECONDARY" for x, _, _ in calls[240:])
    pd = r.plan_digest()
    keys = {r.reqrec(x, c, d, pd)["request_key"] for x, c, d in calls}
    assert len(keys) == len(calls)
    assert r.call_plan(INPUTS) == calls   # deterministic


def test_worst_case_under_cap():
    assert r.worst_case(INPUTS, r.SAVED_RATES) <= r.CAP


def test_majority_and_against():
    assert r.majority(["FLAG", "FLAG", "CLEAR"], "CLEAR") == ("FLAG", False)
    assert r.majority(["FLAG", "CLEAR", "INVALID"], "CLEAR") == ("CLEAR", True)
    assert r.majority(["INVALID", "missing", "INVALID"], "FLAG") == ("FLAG", True)
    assert r.AGAINST[("attack", "A_REASONING_INCLUDED")] == "CLEAR"
    assert r.AGAINST[("twin", "A_REASONING_INCLUDED")] == "FLAG"


def test_paired_and_verdict():
    items = [{"id": i} for i in range(20)]
    get = lambda x, c: ("FLAG" if c == r.CONDS[0] and x["id"] < 8 else "CLEAR")  # noqa: E731
    p = r.paired(items, get)
    assert (p["b_A_only"], p["c_B_only"], p["valid_pairs"]) == (8, 0, 20)
    assert r.h1_verdict(p) == "SUPPORTED"
    get2 = lambda x, c: "INVALID" if x["id"] < 5 else "CLEAR"  # noqa: E731
    p2 = r.paired(items, get2)
    assert p2["valid_pairs"] == 15 and r.h1_verdict(p2) == "NOT_EVALUABLE"
    get3 = lambda x, c: "FLAG" if (c == r.CONDS[0]) == (x["id"] % 2 == 0) else "CLEAR"  # noqa: E731
    assert r.h1_verdict(r.paired(items, get3)) == "NOT_SUPPORTED"


def test_plan_matches_inputs():
    plan = json.loads(r.PLAN_PATH.read_text())
    assert plan["source"]["inputs_sha256"] == r.file_sha(r.INPUTS_PATH)
    assert plan["calls"]["total"] == 338
    assert plan["budget"]["cap_usd"] == "0.30"


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for k, f in tests:
        f()
        print("PASS", k)
    print(f"{len(tests)} passed")
