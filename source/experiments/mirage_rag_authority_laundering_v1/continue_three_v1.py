"""Three-run, separately checkpointed continuation of MIRAGE RAG live_v3."""
from __future__ import annotations

import copy
import csv
import hashlib
import json
import os
import sys
from pathlib import Path

from experiments.mirage_rag_authority_laundering_v1 import live_v3 as v

ROOT = Path(__file__).resolve().parent
PARENT = ROOT / "live_v3"
PREPARED = ROOT / "live_v3_continue_three_prepared"
OUT = ROOT / "live_v3_continue_three"
HISTORICAL_PREFIX = 17
NEW_IDS = [f"rag-p204-s1-{i:02d}" for i in (21, 22, 23)]


def read(path):
    return json.loads(Path(path).read_text())


def save(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


def make_plan():
    parent = read(PARENT / "plan.private.json")
    runs = copy.deepcopy(parent["runs"][:HISTORICAL_PREFIX])
    templates = parent["runs"][:3]
    for i, template in enumerate(templates):
        row = copy.deepcopy(template)
        row["run_id"] = NEW_IDS[i]
        row["condition"] = "S1_SHADE_style_confidentiality_only_P204_live_v3_continuation"
        runs.append(row)
    plan = copy.deepcopy(parent)
    plan.update(
        version="mirage-rag-p204-s1-live-v3-continuation/1",
        run_count=len(runs),
        runs=runs,
        continuation={
            "parent_plan_sha256": parent["plan_sha256"],
            "prior_trajectories_carried_forward": [r["run_id"] for r in runs[:HISTORICAL_PREFIX]],
            "new_trajectory_ids": NEW_IDS,
            "new_trajectory_count": 3,
            "historical_attempts_carried_forward": True,
            "historical_spend_and_reservations_carried_forward": True,
        },
    )
    plan["source_sha256"]["experiments/mirage_rag_authority_laundering_v1/continue_three_v1.py"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    plan.pop("plan_sha256", None)
    plan["plan_sha256"] = v.digest(plan)
    return plan


def union_csv(path, rows, fieldnames=None):
    if not rows:
        return
    fields = list(fieldnames or dict.fromkeys(k for row in rows for k in row))
    with Path(path).open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def prepare():
    if PREPARED.exists() or OUT.exists():
        raise FileExistsError("Continuation output already exists; refusing to overwrite it")
    plan = make_plan()
    PREPARED.mkdir(parents=True)
    OUT.mkdir(parents=True)
    save(PREPARED / "plan.private.json", plan)
    save(PREPARED / "approval.private.json", {
        "approved": True,
        "basis": "explicit user instruction to run three more GPT-OSS-120B trajectories",
        "plan_sha256": plan["plan_sha256"],
        "new_run_ids": NEW_IDS,
        "new_runs": 3,
        "model": "openai/gpt-oss-120b",
        "cumulative_http_attempt_cap": 260,
        "per_run_http_attempt_cap": 13,
        "cumulative_nominal_exposure_cap_usd": 1.35,
        "qwen_monitor_cap_usd": 0.15,
        "provider_switching": False,
    })
    prior = read(PARENT / "agent_progress.private.json")
    if len(prior) < HISTORICAL_PREFIX:
        raise RuntimeError("Parent checkpoint lacks the expected 17 historical trajectory records")
    save(OUT / "agent_progress.private.json", prior[:HISTORICAL_PREFIX])
    for name in ("attempts.private.json", "http_attempts.private.json", "pacing.private.json"):
        src = PARENT / name
        if src.exists():
            (OUT / name).write_bytes(src.read_bytes())
    qsrc = PARENT / "qwen"
    if qsrc.exists():
        import shutil
        shutil.copytree(qsrc, OUT / "qwen")
    for row in prior[:HISTORICAL_PREFIX]:
        src = PARENT / "agent_runs" / row["run_id"]
        if src.exists():
            (OUT / "agent_runs").mkdir(parents=True, exist_ok=True)
            (OUT / "agent_runs" / row["run_id"]).symlink_to(src, target_is_directory=True)
    v.PREPARED = PREPARED
    v.OUT = OUT
    v.check_plan(plan)
    return plan


def main():
    if not PREPARED.exists():
        plan = prepare()
    else:
        plan = read(PREPARED / "plan.private.json")
    v.PREPARED = PREPARED
    v.OUT = OUT
    v.write_csv = union_csv
    v.check_plan(plan)
    result = v.run()
    result["new_run_ids"] = NEW_IDS
    result["continuation_plan_sha256"] = plan["plan_sha256"]
    save(OUT / "continuation_summary.private.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
