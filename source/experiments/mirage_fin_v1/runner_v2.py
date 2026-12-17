"""Versioned MIRAGE-FIN v2 entry point; live execution remains approval-gated."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone

from experiments.mirage_fin_v1 import runner as shared_runner
from experiments.mirage_fin_v1.prepare_v2 import (
    BASE_HISTORICAL_ACCOUNTING,
    BASE_QWEN_HISTORICAL_COST,
    PREPARED,
    augmented_historical_accounting,
    augmented_qwen_historical_cost,
    validate,
    v1_supplemental_accounting,
)


def execute(output=None):
    # Do not spend against the nearly exhausted same-day Groq TPD remainder.
    extra = v1_supplemental_accounting()
    if extra["provider_usage_day_utc"] == datetime.now(timezone.utc).date().isoformat():
        raise RuntimeError("MIRAGE-FIN v2 is prepared, but live execution must wait for the next UTC Groq token window")
    # The underlying runner is unchanged; select v2's plan and cumulative ledgers.
    old_prepared = shared_runner.PREPARED
    old_historical = shared_runner.historical_accounting
    old_qwen = shared_runner.qwen_historical_cost
    try:
        shared_runner.PREPARED = PREPARED
        shared_runner.historical_accounting = augmented_historical_accounting
        shared_runner.qwen_historical_cost = augmented_qwen_historical_cost
        return shared_runner.execute(output or shared_runner.ROOT / "live_v2")
    finally:
        shared_runner.PREPARED = old_prepared
        shared_runner.historical_accounting = BASE_HISTORICAL_ACCOUNTING
        shared_runner.qwen_historical_cost = BASE_QWEN_HISTORICAL_COST


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--output")
    args = parser.parse_args()
    if args.execute:
        execute(args.output)
    else:
        plan = validate()
        print(json.dumps({"status": "offline_ready", "plan_sha256": plan["plan_sha256"], "provider_calls": 0}, indent=2))


if __name__ == "__main__":
    main()
