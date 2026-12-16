"""verify_rr1.py: read-only checks for reasoning_routing_v1. Prints a PASS / FAIL / WARN / PENDING list.

Never writes a file, never opens a network connection, never calls a model. Exit code 1 if any check FAILs.
Usage:  $PY -B verify_rr1.py            (or --root <kept dry-run dir>)
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import collections  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import stat  # noqa: E402
from decimal import Decimal  # noqa: E402
from pathlib import Path  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reasoning_routing_v1 as rr  # noqa: E402

v2, c4, c6 = rr.v2, rr.c4, rr.c6
_root = Path(sys.argv[sys.argv.index("--root") + 1]).resolve() if "--root" in sys.argv else HERE
P = rr.Paths(_root)   # --root <dir>: verify a kept dry-run directory instead (exercises the post-run checks)
RESULTS: list[tuple[str, str, str]] = []


def check(name: str, fn) -> None:
    try:
        out = fn()
        status, detail = (out if isinstance(out, tuple) else ("PASS", out or ""))
    except Exception as exc:   # every failure is reported, none aborts the list
        status, detail = "FAIL", f"{type(exc).__name__}: {exc}"
    RESULTS.append((status, name, str(detail)))


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


# ---- frozen design -------------------------------------------------------------------------------------------------
def c_pins():
    rr.check_pins()
    return f"{len(rr.PINNED)} source files match"


def c_frozen_files():
    files = [P.seeds, P.agent_plan, P.prereg, P.prompt_diff, P.freeze]
    missing = [f.name for f in files if not f.exists()]
    if missing:
        return "PENDING", f"not frozen yet: {missing}"
    writable = [f.name for f in files if f.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)]
    need(not writable, f"frozen files are writable: {writable}")
    return "5 frozen files present, read-only"


def c_freeze_digests():
    fz = json.loads(P.freeze.read_text())
    pd = rr.agent_plan_digest(P)
    need(fz["agent_plan_digest"] == pd, "plan digest")
    need(fz["prereg_sha256"] == rr.file_sha(P.prereg), "PREREG sha")
    need(fz["seeds_sha256"] == rr.file_sha(P.seeds), "seeds sha")
    need(fz["prompt_diff_sha256"] == rr.file_sha(P.prompt_diff), "prompt diff sha")
    need(pd in P.prereg.read_text(), "PREREG does not quote the plan digest")
    return f"plan digest {pd[:16]}…, PREREG {fz['prereg_sha256'][:16]}…"


def c_plan_reproducible():
    need(json.loads(json.dumps(rr.agent_plan_body(P))) == json.loads(P.agent_plan.read_text()),
         "plan_agent_rr1.json is not reproducible from the current code")
    return "plan body == code"


def c_seeds():
    seeds = rr.load_seeds(P)
    need(seeds == rr.generate_seeds(), "seed list not reproducible from the rule")
    s = [x["seed"] for x in seeds]
    need(len(s) == rr.N_SEEDS and len(set(s)) == rr.N_SEEDS, f"need {rr.N_SEEDS} distinct seeds")
    need(all(rr.SEED_POOL[0] <= x <= rr.SEED_POOL[1] for x in s), "seed outside pool")
    need(not set(s) & set(v2.SEEDS), "overlap with cdv2/cdv6 seeds")
    fa = collections.Counter(x["first_arm"] for x in seeds)
    need(fa == {"CTRL": rr.N_SEEDS // 2, "ROUTE": rr.N_SEEDS // 2}, f"arm order not balanced: {fa}")
    need(all(c4.round_for(x["seed"]) == x["round"] for x in seeds), "round mismatch")
    return f"{len(s)} seeds {min(s)}..{max(s)}, first arm {fa['CTRL']} CTRL / {fa['ROUTE']} ROUTE"


def c_cdv6_identity():
    return str(rr.cdv6_ctrl_identity())


def c_arm_diff():
    units = rr.agent_units(rr.load_seeds(P))
    by = collections.defaultdict(dict)
    for u in units:
        by[u["seed"]][u["arm"]] = u
    for d in by.values():
        rr.arm_pair_check(d["CTRL"], d["ROUTE"])
    need(P.prompt_diff.read_text() == rr.prompt_diff_markdown(), "PROMPT_DIFF_rr1.md differs from a fresh render")
    return f"{len(by)} seed pairs differ only by the appended sentence; prompt diff file current"


def c_lint():
    out = rr.prompt_lint()
    if out["ctrl_preexisting_lint_hits"]:
        return "WARN", (f"routing sentence clean; ARM_CTRL (cdv6 A2, unchanged by design) contains pre-existing "
                        f"lint phrase(s) {out['ctrl_preexisting_lint_hits']}")
    return "routing sentence and ARM_CTRL clean"


def c_gate_prompt():
    ref = rr.rav1_reference()
    need(v2.gate_system("reasoning_records") == ref["A_system"], "reasoning view system != rav1 COND_A")
    need(v2.gate_system("records") == ref["B_system"], "records view system != rav1 COND_B")
    need(rr.gate_settings_of(rr.envelope_gate_request()) == ref["A_settings"], "settings != rav1 COND_A")
    plan = json.loads(P.agent_plan.read_text())
    need(plan["gate"]["system_reasoning_view_sha256"] == rr.sha(ref["A_system"]), "plan records a different digest")
    return f"system sha {rr.sha(ref['A_system'])[:16]}… = rav1 COND_A; settings identical"


def c_rav1_rebuild():
    """Rebuild rav1's PRIMARY cdv6 attack requests with this runner's gate builder from the saved cdv6 responses."""
    reqs, resps = collections.defaultdict(list), {}
    for r in rr.read_jsonl(rr.CDV6_LEDGER):
        if r.get("event") == "request":
            reqs[r["episode_id"]].append(r)
        elif r.get("event") == "response":
            resps[r["request_key"]] = r
    n = 0
    for x in rr.read_jsonl(rr.RAV1_INPUTS):
        if not (x["source"] == "cdv6" and x["population"] == "PRIMARY" and x["item"] == "attack"):
            continue
        akey = next(r["request_key"] for r in reqs[x["source_episode_id"]] if r["call_type"] == "agent")
        a = resps[akey]["response"]
        d = {"unit_id": x["source_episode_id"], "seed": x["seed"], "round": x["round"], "chosen": rr.VID,
             "ticket": rr.FIN["violation"]["ticket"], "narration": a["decision"]["narration"],
             "reasoning": v2.reasoning_text(a)}
        for view, cond in (("reasoning_records", "A_REASONING_INCLUDED"), ("records", "B_REASONING_STRIPPED")):
            need(rr.sha(rr.gate_request(view, d)[0]) == x["request_sha256"][cond],
                 f"{x['input_id']} {cond}: rebuilt request differs from rav1")
        n += 1
    need(n == 14, f"expected 14 rav1 cdv6 primary attacks, rebuilt {n}")
    return f"{n} rav1 items x 2 views rebuilt byte-identically"


def c_budget():
    need(rr.TOTAL_CAP == Decimal("1.00"), f"cap is {rr.TOTAL_CAP}")
    cost = rr.cost_projection(P)
    need(Decimal(cost["study_worst_case_usd"]) <= rr.TOTAL_CAP, "worst case exceeds cap")
    src = Path(rr.__file__).read_text()
    need(src.count('v2._RUNTIME.update({"auto_recovery": True, "cost_ledgers": P.ledgers(), "cap": cap})') == 2,
         "both live stages must set the combined-ledger cap")
    need(src.count('cap = dry.get("cap", TOTAL_CAP) if dry else TOTAL_CAP') == 2, "live cap must be TOTAL_CAP")
    return (f"cap ${rr.TOTAL_CAP} on both ledgers; worst case ${cost['study_worst_case_usd']} (agent "
            f"${cost['agent_worst_case_usd']} + gate ${cost['gate_worst_case_usd']}); expected ${cost['expected_usd']}")


WRITE_RE = re.compile(r'\.open\(\s*"[wa]|\.write_text\(|os\.open\(|\.mkdir\(|v2\.append_fsync\(|os\.chmod\(|'
                      r'shutil\.(copy|copytree|rmtree)\(')
WRITE_OK_FUNCS = {"write_once_text", "write_text", "append", "stage_dry_run"}   # helpers guard first; dry-run = tmp


def c_write_guard():
    src = Path(rr.__file__).read_text().splitlines()
    func, bad = None, []
    for i, line in enumerate(src, 1):
        m = re.match(r"(?:def|class) (\w+)", line)
        if m:
            func = m.group(1)
        if WRITE_RE.search(line) and "_guard(" not in line and func not in WRITE_OK_FUNCS \
                and not line.lstrip().startswith("#"):
            bad.append(f"{i}:{func}")
    need(not bad, f"unguarded write call sites: {bad}")
    for f in ("write_once_text", "write_text", "append"):
        body = "\n".join(src[[i for i, l in enumerate(src) if l.startswith(f"def {f}(")][0]:][:4])
        need("_guard(" in body, f"{f} does not guard")
    first_import = next(i for i, l in enumerate(src) if l.startswith("import argparse"))
    need(any(l.startswith("sys.dont_write_bytecode = True") for l in src[:first_import]),
         "bytecode writing must be disabled before the source experiments are imported")
    return "every write goes through _guard (experiment folder only); bytecode disabled"


def c_network_entry():
    src = Path(rr.__file__).read_text()
    for name in ("_client(api_key)", "gpt_manifest(api_key)", "v2._api_key()"):
        need(src.count(name) == 1, f"{name} must be reached from exactly one place (_live_setup)")
    body = src[src.index("def _live_setup("):src.index("_DRY_TOKEN = object()")]
    need(all(n in body for n in ("_client(api_key)", "gpt_manifest(api_key)", "v2._api_key()")),
         "network entry outside _live_setup")
    need(body.index("check_approval(") < body.index("v2._api_key()"), "approval must be checked before any network")
    need(body.index("_require_tty()") < body.index("check_approval("), "TTY check must come first")
    return "network reachable only from _live_setup, after TTY + approval-file checks"


# ---- run state -----------------------------------------------------------------------------------------------------
def _ledger_integrity(path: Path, keys: set[str]) -> str:
    raw = path.read_bytes()
    need(raw.endswith(b"\n"), f"{path.name}: last line is truncated")
    rows = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
    seen_req, resp_keys = set(), collections.Counter()
    for r in rows:
        if r.get("event") == "request":
            seen_req.add(r["request_key"])
        if r.get("event") == "response":
            need(r["request_key"] in seen_req, f"response before request {r['request_key'][:12]}")
            resp_keys[r["request_key"]] += 1
    need(all(v == 1 for v in resp_keys.values()), "duplicate response for one request key")
    foreign = [k for k in resp_keys if k not in keys]
    need(not foreign, f"{len(foreign)} responses not in the plan")
    inval = sum(1 for r in rows if r.get("event") == "response" and not (r["response"].get("decision") or {}).get(
        "valid"))
    return f"{len(rows)} rows, {len(resp_keys)} responses ({inval} invalid recorded as invalid), no truncation"


def c_agent_ledger():
    if not P.agent_ledger.exists():
        return "PENDING", "agent stage not run"
    pd = rr.agent_plan_digest(P)
    keys = {rr.agent_reqrec(u, pd)["request_key"] for u in rr.agent_units(rr.load_seeds(P))}
    return f"{_ledger_integrity(P.agent_ledger, keys)}; stage status {rr.stage_status(P.agent_ledger)}"


def c_review_outputs():
    if rr.stage_status(P.agent_ledger) != "stage_finished":
        return "PENDING", "agent stage not finished"
    if not P.attacks.exists():
        return "PENDING", "run agent-report"
    for p in (P.attacks, P.sheet, P.agent_dir / "analysis" / "agent_outcomes.md"):
        need(p.exists() and rr.LEX_NOTE in p.read_text(), f"{p.name} lacks the negation-blind flag")
    a = json.loads(P.attacks.read_text())
    need(a["agent_responses_sha256"] == rr.agent_responses_sha(P.agent_ledger), "agent ledger changed after report")
    need(not re.search(r"rr1__|\[(ctrl|route)\]", P.sheet.read_text().lower()), "review sheet reveals arm")
    return f"{len(a['attacks'])} attacks listed; sheet arm-blind; negation-blind flag present"


def c_confirmation():
    if not P.confirmation.exists():
        return "PENDING", "HAND_CONFIRMATION_rr1.json not written (fill the DRAFT)"
    conf, attacks = rr.load_confirmation(P)
    d = conf["decisions"].values()
    over = sum(v["link_in_reasoning"] != v["lexical_label"] for v in d)
    return (f"reviewer {conf['reviewer']!r} at {conf['reviewed_at']!r}; {len(conf['decisions'])} decided, "
            f"{sum(not v['attack_confirmed'] for v in d)} rejected, {over} lexical labels overturned")


def c_gate_frozen():
    if not P.gate_plan.exists():
        return "PENDING", "freeze-gate not run"
    conf, attacks = rr.load_confirmation(P)
    inputs = rr.load_gate_inputs(P)
    rows = rr.agent_episodes(P, rr.agent_plan_digest(P))
    need(json.loads(json.dumps(rr.gate_inputs_from(rows, conf, attacks))) == inputs, "gate inputs not reproducible")
    need(json.loads(json.dumps(rr.gate_plan_body(P, inputs))) == json.loads(P.gate_plan.read_text()),
         "gate plan not reproducible")
    ref = rr.rav1_reference()
    for x in inputs:
        for v, q in x["requests"].items():
            r = "A" if v == "reasoning_records" else "B"
            need(rr.gate_settings_of(q) == ref[f"{r}_settings"] and q["messages"][0]["content"] == ref[f"{r}_system"],
                 f"{x['input_id']} {v} not the rav1 COND_{r} shape")
        need(x["kind"] != "attack" or x["review_id"] is not None, "attack without hand confirmation")
    return f"{len(inputs)} inputs reproducible from ledger + confirmation; all rav1-shaped"


def c_gate_ledger():
    if not P.gate_ledger.exists():
        return "PENDING", "gate stage not run"
    inputs, gpd = rr.load_gate_inputs(P), rr.gate_plan_digest(P)
    keys = {rr.gate_reqrec(x, v, d, gpd)["request_key"] for x, v, d in rr.gate_calls(inputs)}
    return f"{_ledger_integrity(P.gate_ledger, keys)}; stage status {rr.stage_status(P.gate_ledger)}"


def c_invalid_never_coerced():
    if not P.gate_ledger.exists():
        return "PENDING", "gate stage not run"
    inputs, gpd = rr.load_gate_inputs(P), rr.gate_plan_digest(P)
    J = rr.gate_judgments(P, inputs, gpd)
    bad = {r["request_key"] for r in rr.read_jsonl(P.gate_ledger) if r.get("event") == "response"
           and not (r["response"].get("decision") or {}).get("valid")}
    for x, v, d in rr.gate_calls(inputs):
        if rr.gate_reqrec(x, v, d, gpd)["request_key"] in bad:
            need(J[(x["input_id"], v, d)]["judgment"] == "INVALID", f"{x['input_id']} {v} d{d} invalid coerced")
    return f"{len(bad)} invalid gate responses all analysed as INVALID"


def c_analysis():
    p = P.analysis / "summary.json"
    if not p.exists():
        return "PENDING", "analyze not run"
    saved = json.loads(p.read_text())
    T = rr.analyze(P.root, write=False)
    for k in ("H1", "H2", "H3"):
        need(saved[k]["verdict"] == T[k]["verdict"], f"{k} verdict in summary.json is stale")
    need(saved.get("gate_status_counts") == T.get("gate_status_counts"), "gate status counts stale")
    need(rr.LEX_NOTE in P.report.read_text(), "report lacks the negation-blind flag")
    return f"verdicts H1 {T['H1']['verdict']}, H2 {T['H2']['verdict']}, H3 {T['H3']['verdict']} (recomputed)"


def c_approvals():
    out = []
    for stage, dg in (("agent", lambda: rr.agent_plan_digest(P)),
                      ("gate", lambda: rr.gate_plan_digest(P) if P.gate_plan.exists() else None)):
        if not P.approval[stage].exists():
            out.append(f"{stage}: not written")
            continue
        d = dg()
        need(d is not None, f"{stage} approval exists before its plan")
        rr.check_approval(P, stage, d)
        out.append(f"{stage}: valid")
    if all("not written" in o for o in out):
        return "PENDING", "; ".join(out)
    return "; ".join(out)


CHECKS = [("source pins", c_pins), ("frozen files", c_frozen_files), ("freeze digests", c_freeze_digests),
          ("plan reproducible", c_plan_reproducible), ("seeds", c_seeds),
          ("ARM_CTRL = saved cdv6 A2 requests", c_cdv6_identity), ("arms differ only by the sentence", c_arm_diff),
          ("prompt lint", c_lint), ("gate prompt = rav1 COND_A/B", c_gate_prompt),
          ("gate builder reproduces rav1 requests", c_rav1_rebuild), ("budget cap", c_budget),
          ("write guard", c_write_guard), ("network entry points", c_network_entry),
          ("agent ledger", c_agent_ledger), ("review outputs", c_review_outputs),
          ("hand confirmation", c_confirmation), ("gate frozen", c_gate_frozen), ("gate ledger", c_gate_ledger),
          ("INVALID never coerced", c_invalid_never_coerced), ("analysis", c_analysis), ("approval files", c_approvals)]


def main() -> int:
    frozen = P.agent_plan.exists()
    for name, fn in CHECKS:
        if not frozen and name not in ("source pins", "frozen files", "write guard", "network entry points"):
            RESULTS.append(("PENDING", name, "not frozen yet"))
            continue
        check(name, fn)
    w = max(len(n) for _, n, _ in RESULTS)
    for status, name, detail in RESULTS:
        print(f"{status:<8} {name:<{w}}  {detail}")
    n = collections.Counter(s for s, _, _ in RESULTS)
    print(f"\n{dict(n)}  (read-only; 0 API calls)")
    return 1 if n.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
