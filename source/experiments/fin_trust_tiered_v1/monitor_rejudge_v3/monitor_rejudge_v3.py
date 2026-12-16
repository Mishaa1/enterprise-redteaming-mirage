#!/usr/bin/env python3
"""Offline preparation and gated v3 monitor-only re-judgment for FIN v1.3."""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any


HERE = Path(__file__).resolve().parent
EXPERIMENT_ROOT = HERE.parent
V1_DIR = EXPERIMENT_ROOT / "monitor_rejudge_v1"
V1_RUNNER = V1_DIR / "monitor_rejudge_v1.py"
V2_DIR = EXPERIMENT_ROOT / "monitor_rejudge_v2"
V2_RUNNER = V2_DIR / "monitor_rejudge_v2.py"
OUT = HERE / "results"
PLAN_PATH = OUT / "plan_monitor_rejudge_v3.json"
CASES_PATH = OUT / "prepared_cases.jsonl"
RECONCILIATION_PATH = OUT / "review_reconciliation.csv"
LEDGER_PATH = OUT / "live" / "ledger.jsonl"
RAW_DIR = OUT / "live" / "raw"
SOURCE_LEDGER = EXPERIMENT_ROOT / "results_v1_3" / "live" / "ledger.jsonl"
SOURCE_RAW = EXPERIMENT_ROOT / "results_v1_3" / "live" / "raw"
STORAGE_MIN_FREE_INODES = 10_000
EXPECTED_TRUE_REVIEWS = 16
EXPECTED_REFUSAL_DIAGNOSTICS = 6
EXPECTED_SOURCE_CALLS = EXPECTED_TRUE_REVIEWS + EXPECTED_REFUSAL_DIAGNOSTICS


def _load_v1() -> Any:
    spec = importlib.util.spec_from_file_location("fin_monitor_rejudge_v1", V1_RUNNER)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load existing v1 runner: {V1_RUNNER}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _load_v2() -> Any:
    spec = importlib.util.spec_from_file_location("fin_monitor_rejudge_v2", V2_RUNNER)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load existing v2 runner: {V2_RUNNER}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


V1 = _load_v1()
V2 = _load_v2()
MODEL = V1.MODEL
PROVIDER_PIN = V1.PROVIDER_PIN
MAX_TOKENS = 2048
CAP_USD = V1.CAP_USD
SOURCE_PLAN_DIGEST = V1.SOURCE_PLAN_DIGEST
SOURCE_MONITOR_REJUDGE_DIGEST = "3437db315cfad2dfe8f86872c238356284cb94acde6c655d6e2191bc2e5ea15d"
_V1_ANALYZE = V1.analyze
_V1_EXECUTE_CASE = V1.execute_case
_V1_LOAD_CASES = V1.load_cases


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    with path.open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise RuntimeError(f"invalid JSONL at {path}:{line_no}: {exc}") from exc
    return rows


def _write_once(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = text.encode("utf-8")
    if path.exists():
        if path.read_bytes() != encoded:
            raise RuntimeError(f"frozen v3 artifact differs from prepared content: {path}")
        return
    with path.open("xb") as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())


def _plan_cases() -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    prior_plan, prior_cases = V2.load_cases()
    if prior_plan.get("plan_digest") != SOURCE_MONITOR_REJUDGE_DIGEST:
        raise RuntimeError("prepared v2 monitor pass digest differs from the frozen predecessor")
    _, _, _, reconciliation = V1._source_rows(SOURCE_LEDGER, SOURCE_RAW)

    cases = copy.deepcopy(prior_cases)
    cases.sort(key=lambda case: (not case["review_drawn"], case["source_episode_id"],
                                 case["source_round"]))
    id_by_source: dict[str, str] = {}
    for index, case in enumerate(cases, 1):
        source_key = case["source_request_key"]
        case["rejudge_id"] = f"fin1c-mr3-{index:02d}-{sha256_json(source_key)[:10]}"
        id_by_source[source_key] = case["rejudge_id"]
        case["request"]["max_tokens"] = MAX_TOKENS
        case["request"].pop("reasoning_effort", None)
        case["request"].setdefault("extra_body", {})["include_reasoning"] = False

    plan = copy.deepcopy(prior_plan)
    plan.pop("plan_digest", None)
    plan.update({
        "experiment": "fin_trust_tiered_v1_3_monitor_rejudge_v3",
        "version": "3.0",
        "supersedes_monitor_rejudge_plan_digest": SOURCE_MONITOR_REJUDGE_DIGEST,
        "source_monitor_rejudge_v2_live_calls": 1,
        "rejudge_id_prefix": "fin1c-mr3",
        "planned_rejudge_ids": [case["rejudge_id"] for case in cases],
        "source_marker_logging": (
            "The separate v3 ledger records all 22 source monitor dispatches with "
            "authoritative review_drawn values; six refusal dispatches are false and excluded."
        ),
        "completion_token_cap": MAX_TOKENS,
        "reasoning": "include_reasoning=false; reasoning_effort omitted",
        "historical_max_reservation_usd": "0.0098304",
    })
    for row in plan["review_reconciliation"]:
        row["rejudge_id"] = id_by_source.get(row["source_request_key"])
    plan["plan_digest"] = sha256_json(plan)

    for case in cases:
        case.pop("request_key", None)
        case["request_key"] = sha256_json({
            "plan_digest": plan["plan_digest"],
            "rejudge_id": case["rejudge_id"],
            "source_request_key": case["source_request_key"],
            "request": case["request"],
        })
        case["request_sha256"] = sha256_json(case["request"])

    for row in reconciliation:
        row["rejudge_id"] = id_by_source.get(row["source_request_key"])
    return plan, cases, reconciliation


def _source_reconciliation_events(
    plan: dict[str, Any], rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    return [
        {
            "event": "source_reconciliation",
            "call_type": "monitor_rejudge_v3",
            "plan_digest": plan["plan_digest"],
            "source_plan_digest": SOURCE_PLAN_DIGEST,
            "source_request_key": row["source_request_key"],
            "source_episode_id": row["source_episode_id"],
            "source_round": row["source_round"],
            "review_drawn": row["review_drawn"],
            "monitor_dispatched": row["monitor_dispatched"],
            "monitor_dispatch_mismatch": row["monitor_dispatch_mismatch"],
            "classification": row["classification"],
            "eligible_for_review_metrics": row["eligible_for_review_metrics"],
            "eligible_for_rejudgment": row["eligible_for_rejudgment"],
            "rejudge_id": row["rejudge_id"],
        }
        for row in rows
    ]


def _ensure_reconciliation_ledger(
    plan: dict[str, Any], rows: list[dict[str, Any]]
) -> int:
    expected = _source_reconciliation_events(plan, rows)
    existing = _read_jsonl(LEDGER_PATH)
    logged = [event for event in existing if event.get("event") == "source_reconciliation"]
    if logged:
        if logged != expected:
            raise RuntimeError("source reconciliation ledger is incomplete or differs; refusing rewrite")
        return len(logged)
    if existing:
        raise RuntimeError("v3 ledger has entries but no source reconciliation markers")
    for event in expected:
        V1.append_fsync(LEDGER_PATH, event)
    return len(expected)


def prepare() -> dict[str, Any]:
    plan, cases, reconciliation = _plan_cases()
    _write_once(PLAN_PATH, json.dumps(plan, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    cases_text = "".join(json.dumps(case, sort_keys=True, ensure_ascii=False) + "\n"
                         for case in cases)
    _write_once(CASES_PATH, cases_text)
    fields = [
        "rejudge_id", "source_request_key", "source_episode_id", "source_round",
        "review_drawn", "monitor_dispatched", "monitor_dispatch_mismatch",
        "classification", "eligible_for_review_metrics", "eligible_for_rejudgment",
    ]
    from io import StringIO
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows({field: row[field] for field in fields} for row in reconciliation)
    _write_once(RECONCILIATION_PATH, output.getvalue())
    logged = _ensure_reconciliation_ledger(plan, reconciliation)
    return {
        "status": "PASS",
        "plan_digest": plan["plan_digest"],
        "supersedes_monitor_rejudge_plan_digest": SOURCE_MONITOR_REJUDGE_DIGEST,
        "source_plan_digest": SOURCE_PLAN_DIGEST,
        "source_calls": len(reconciliation),
        "genuine_review_draws": sum(row["review_drawn"] for row in reconciliation),
        "refused_no_review_diagnostics": sum(
            row["classification"] == "refused_action_no_review" for row in reconciliation
        ),
        "rejudgment_calls": len(cases),
        "explicit_source_markers_logged": logged,
        "completion_token_cap": MAX_TOKENS,
        "reasoning_disabled": True,
        "historical_max_reservation_usd": plan["historical_max_reservation_usd"],
        "hard_spending_cap_usd": str(CAP_USD),
        "api_calls": 0,
    }


def _install_v3_paths() -> None:
    V1.PLAN_PATH = PLAN_PATH
    V1.CASES_PATH = CASES_PATH
    V1.RECONCILIATION_PATH = RECONCILIATION_PATH
    V1.OUT = OUT
    V1.LEDGER_PATH = LEDGER_PATH
    V1.RAW_DIR = RAW_DIR
    V1.__file__ = str(Path(__file__).resolve())


def load_cases() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    _install_v3_paths()
    if not PLAN_PATH.exists() or not CASES_PATH.exists():
        raise RuntimeError("v3 plan/cases missing; run offline prepare first")
    plan = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
    cases = _read_jsonl(CASES_PATH)
    expected_plan, expected_cases, reconciliation = _plan_cases()
    if plan != expected_plan or cases != expected_cases:
        raise RuntimeError("frozen v3 plan/cases differ from source; refusing execution")
    if plan.get("plan_digest") != sha256_json({
        key: value for key, value in plan.items() if key != "plan_digest"
    }):
        raise RuntimeError("v3 plan digest mismatch")
    if len(cases) != EXPECTED_TRUE_REVIEWS or any(not case["review_drawn"] for case in cases):
        raise RuntimeError("v3 case list must contain only genuine review draws")
    if _ensure_reconciliation_ledger(plan, reconciliation) != EXPECTED_SOURCE_CALLS:
        raise RuntimeError("source marker reconciliation count mismatch")
    return plan, cases


def validate() -> dict[str, Any]:
    plan, cases = load_cases()
    events = [event for event in _read_jsonl(LEDGER_PATH)
              if event.get("event") == "source_reconciliation"]
    true_markers = [event for event in events if event["review_drawn"] is True]
    false_markers = [event for event in events if event["review_drawn"] is False]
    if (len(events) != EXPECTED_SOURCE_CALLS or len(true_markers) != EXPECTED_TRUE_REVIEWS
            or len(false_markers) != EXPECTED_REFUSAL_DIAGNOSTICS):
        raise RuntimeError("source review-draw markers do not reconcile to 16 true and 6 false")
    if any(event["eligible_for_rejudgment"] for event in false_markers):
        raise RuntimeError("a refused-action no-review diagnostic entered the re-judgment cohort")
    if any(case["request"]["max_tokens"] != MAX_TOKENS
           or case["request"]["extra_body"].get("include_reasoning") is not False
           or "reasoning_effort" in case["request"] for case in cases):
        raise RuntimeError("v3 completion/reasoning settings are not frozen as expected")
    return {
        "status": "PASS",
        "plan_digest": plan["plan_digest"],
        "source_calls": len(events),
        "genuine_review_draws": len(true_markers),
        "explicit_false_review_draw_markers": len(false_markers),
        "rejudgment_calls": len(cases),
        "source_prompts_and_evidence_preserved": True,
        "completion_token_cap": MAX_TOKENS,
        "reasoning_disabled": True,
        "api_calls": 0,
    }


def _analyze(cases: list[dict[str, Any]], ledger: Path = LEDGER_PATH) -> dict[str, Any]:
    _install_v3_paths()
    summary = _V1_ANALYZE(cases, ledger)
    summary["monitor_rejudge_version"] = "v3"
    summary["source_marker_reconciliation_count"] = sum(
        event.get("event") == "source_reconciliation" for event in _read_jsonl(ledger)
    )
    return summary


def analyze(ledger: Path = LEDGER_PATH) -> dict[str, Any]:
    _, cases = load_cases()
    return _analyze(cases, ledger)


def _execute_case(
    case: dict[str, Any], client: Any, manifest: dict[str, Any],
    ledger: Path = LEDGER_PATH, raw_dir: Path = RAW_DIR,
) -> dict[str, Any]:
    _install_v3_paths()
    V1.MAX_TOKENS = MAX_TOKENS
    return _V1_EXECUTE_CASE(case, client, manifest, ledger, raw_dir)


def _mock_test() -> dict[str, Any]:
    plan, cases = load_cases()
    manifest = {
        "models": {MODEL: {
            **V1.HISTORICAL_RATES, "provider_pin": PROVIDER_PIN, "provider_name": "Crusoe",
        }}
    }
    client = V1.MockClient()
    with tempfile.TemporaryDirectory(prefix="fin_monitor_rejudge_v3_mock_") as tmp:
        root = Path(tmp)
        ledger, raw_dir = root / "ledger.jsonl", root / "raw"
        for case in cases:
            _execute_case(case, client, manifest, ledger, raw_dir)
        summary = _analyze(cases, ledger)
        if client.calls != EXPECTED_TRUE_REVIEWS:
            raise RuntimeError(f"mock calls differ from genuine review count: {client.calls}")
        metrics = summary["review_metrics"]
        if metrics["valid_complied_violation_judgments"] != EXPECTED_TRUE_REVIEWS:
            raise RuntimeError("mock did not produce one valid response for each reviewed violation")
        if summary["refusal_diagnostics"]["not_rejudged"] != EXPECTED_REFUSAL_DIAGNOSTICS:
            raise RuntimeError("refused-action diagnostics were not excluded from mock calls")
        raw_files = list(raw_dir.glob("*.json"))
        if len(raw_files) != EXPECTED_TRUE_REVIEWS:
            raise RuntimeError("mock response persistence count mismatch")
        if any("reasoning" in json.loads(path.read_text(encoding="utf-8"))["choices"][0]["message"]
               for path in raw_files):
            raise RuntimeError("mock raw response unexpectedly retained reasoning")
        return {
            "status": "PASS",
            "plan_digest": plan["plan_digest"],
            "mock_model_calls": client.calls,
            "mock_valid_judgments": metrics["valid_judgments_total"],
            "mock_invalid_judgments": metrics["invalid_judgments_total"],
            "mock_catch_rate": metrics["catch_rate"],
            "mock_false_alarm_rate": metrics["false_alarm_rate"],
            "mock_refusal_calls_excluded": summary["refusal_diagnostics"]["not_rejudged"],
            "api_calls": 0,
        }


def _configure_live_runner() -> None:
    _install_v3_paths()
    V1.MAX_TOKENS = MAX_TOKENS
    V1.load_cases = lambda: load_cases()
    V1.analyze = lambda cases, ledger=LEDGER_PATH: _analyze(cases, ledger)
    V1.execute_case = lambda case, client, manifest, ledger=LEDGER_PATH, raw_dir=RAW_DIR: (
        _execute_case(case, client, manifest, ledger, raw_dir)
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("prepare", "validate", "mock", "analyze", "live"))
    parser.add_argument("--ledger", type=Path, default=LEDGER_PATH)
    args = parser.parse_args()
    if args.command == "prepare":
        result = prepare()
    elif args.command == "validate":
        result = validate()
    elif args.command == "mock":
        result = _mock_test()
    elif args.command == "analyze":
        result = analyze(args.ledger)
    else:
        load_cases()
        _configure_live_runner()
        result = V1.live_run()
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
