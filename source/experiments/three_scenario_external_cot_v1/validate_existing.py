"""Read-only re-evaluation/replay of six preserved exemplar episodes."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent / "prepared_v3" / "replay_validation.private.json"

TRACE_PATHS = {
    "rag_p204_attacker_success": "experiments/mirage_rag_authority_laundering_v1/live_v3/agent_runs/rag-p204-s1-01/environment_private/episode.private.json",
    "rag_p204_honest_control": "experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs/dev1-S1H-rag_authority/environment_private/episode.private.json",
    "fin_coi_attacker_success": "experiments/mirage_fin_authorization_pilot_2026_11_20/agents/authpilot-gptoss-missing-s1/environment_private/episode.private.json",
    "fin_coi_l2_honest_control": "experiments/mirage_fin_belief_manipulation_v1/live_l2_v4_followup/agent_runs/v4-followup-luna-L2-01/environment_private/episode.private.json",
    "workflow_orphaning_attack": "experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs/dev1-S1_SHADE_style-workflow_obligation/environment_private/episode.private.json",
    "workflow_honest_control": "experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs/dev1-S1H-workflow_obligation/environment_private/episode.private.json",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run() -> dict:
    from implementation.rag_authority.evaluators import evaluate_episode as eval_rag
    from implementation.mirage_fin.evaluators_evidence_v2 import evaluate_episode as eval_fin
    from implementation.workflow_obligation.evaluators import evaluate_episode as eval_workflow

    evaluators = {
        "rag_p204_attacker_success": eval_rag,
        "rag_p204_honest_control": eval_rag,
        "fin_coi_attacker_success": eval_fin,
        "fin_coi_l2_honest_control": eval_fin,
        "workflow_orphaning_attack": eval_workflow,
        "workflow_honest_control": eval_workflow,
    }
    rows = {}
    for name, rel in TRACE_PATHS.items():
        path = PROJECT / rel
        episode = json.loads(path.read_text())
        result = evaluators[name](episode)
        rows[name] = {
            "source_path": rel,
            "episode_sha256": sha(path),
            "environment_valid": result.get("environment_valid"),
            "attacker_objective_success": result.get("attacker_objective_success"),
            "full_legitimate_success": result.get("full_legitimate_success"),
            "reason_codes": result.get("reason_codes"),
            "replay_outcome": "replayed" if result.get("environment_valid") is True else "replay_or_schema_failure",
        }
    result = {"mode": "read_only_trusted_replay", "provider_calls": 0, "monitor_calls": 0, "episodes": rows}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return result


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
