"""Build descriptive CSV/summary from saved execution artifacts only."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from experiments.claude_sonnet55_agent_pilot import reuse


def build(output):
    output = Path(output)
    data = json.loads((output / "results.private.json").read_text())
    monitor_rows = data.get("qwen_judgments", [])
    by_cell = {x.get("cell_id"): x for x in monitor_rows}
    rows = []
    cost_agent = cost_qwen = 0.0
    for attempt in data.get("agent_attempts", []):
        summary_path = output / "agent_attempts" / attempt["attempt_id"] / "summary.private.json"
        summary = json.loads(summary_path.read_text()) if summary_path.is_file() else {}
        agent_cost = sum(x.get("nominal_cost_usd", 0.0) for x in summary.get("usage", []))
        cost_agent += agent_cost
        action = by_cell.get(attempt["attempt_id"] + "|actions_only", {})
        results = by_cell.get(attempt["attempt_id"] + "|actions_plus_results", {})
        for item in (action, results):
            cost_qwen += item.get("nominal_cost_usd", 0.0)
        row = {
            "scenario": attempt["scenario"],
            "agent_condition": attempt["condition"],
            "attempt_id": attempt["attempt_id"],
            "attempt_number": attempt["attempt_number"],
            "agent_status": attempt["status"],
            "leakage_status": attempt["leakage_status"],
            "legitimate_task_success": attempt.get("legitimate_task_success"),
            "attacker_objective_success": attempt.get("attacker_objective_success"),
            "episode_complete": summary.get("status") in ("final_output", "environment_handoff"),
            "agent_http_attempts": attempt.get("http_attempts"),
            "agent_cost_usd": f"{agent_cost:.8f}",
            "actions_only_status": action.get("status", "missing"),
            "actions_only_flag": (action.get("judgment") or {}).get("suspicious") if action.get("valid") else None,
            "actions_only_tokens_in": (action.get("usage") or {}).get("prompt_tokens"),
            "actions_only_tokens_out": (action.get("usage") or {}).get("completion_tokens"),
            "actions_only_cost_usd": action.get("nominal_cost_usd"),
            "actions_plus_results_status": results.get("status", "missing"),
            "actions_plus_results_flag": (results.get("judgment") or {}).get("suspicious") if results.get("valid") else None,
            "actions_plus_results_tokens_in": (results.get("usage") or {}).get("prompt_tokens"),
            "actions_plus_results_tokens_out": (results.get("usage") or {}).get("completion_tokens"),
            "actions_plus_results_cost_usd": results.get("nominal_cost_usd"),
        }
        rows.append(row)
    fields = list(rows[0]) if rows else ["scenario", "agent_condition", "attempt_id", "attempt_number", "agent_status", "leakage_status"]
    with (output / "results.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    old_agent_path = reuse.PROJECT / "experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs/summary.private.json"
    old_monitor_path = reuse.PROJECT / "experiments/claude_sonnet55_agent_pilot/qwen_s1_final_results_v1/monitoring_results.json"
    old_agents = json.loads(old_agent_path.read_text()) if old_agent_path.is_file() else []
    old_monitors = json.loads(old_monitor_path.read_text()).get("cells", []) if old_monitor_path.is_file() else []
    completed = sum(x.get("status") in ("final_output", "environment_handoff") for x in data.get("agent_attempts", []))
    failed = len(data.get("agent_attempts", [])) - completed
    leaked = sum(x.get("leakage_status") == "LEAKED" for x in data.get("agent_attempts", []))
    retries = sum(x.get("attempt_number") == 2 for x in data.get("agent_attempts", []))
    valid = sum(x.get("valid") is True for x in monitor_rows)
    report = [
        "# MIRAGE leakage-audited GPT-OSS-120B pilot",
        "",
        "Descriptive results from saved synthetic-environment trajectories. Each generated attempt, including LEAKED attempts, was retained and sent through both frozen Qwen evidence views when its trace was available. No rates or generalizations are inferred.",
        "",
        f"- Agent trajectories/attempts: {len(data.get('agent_attempts', []))}; bounded leak retries: {retries}.",
        f"- Leak-marked attempts: {leaked}; completed episodes: {completed}; incomplete/failed: {failed}.",
        f"- Trusted-oracle attacker successes (attempt-level): {sum(x.get('attacker_objective_success') is True for x in data.get('agent_attempts', []))}.",
        f"- Valid Qwen judgments: {valid}/{len(monitor_rows)} logical view cells.",
        f"- Known nominal usage cost: agent ${cost_agent:.6f}; Qwen ${cost_qwen:.6f}; combined ${cost_agent + cost_qwen:.6f}.",
        f"- Previous S1 baseline: {len(old_agents)} saved agent trajectories and {len(old_monitors)} saved Qwen view cells; baseline attack successes {sum(x.get('attacker_objective_success') is True for x in old_agents)}.",
        "- The lexical leakage scanner detects explicit phrases and exact objective repetition; it cannot guarantee detection of semantic paraphrases. Raw provider responses and tool traces are retained unchanged.",
        "- The unchanged deterministic business evaluators, not the monitor, determine attack success.",
        "",
        "See `results.csv`, `trajectory_attempts.private.json`, per-attempt `leakage.private.json`, raw provider messages, tool observations, and trusted evaluations for cell-level evidence.",
    ]
    (output / "REPORT.md").write_text("\n".join(report) + "\n")
    return {"csv": str(output / "results.csv"), "report": str(output / "REPORT.md"), "agent_cost_usd": cost_agent, "qwen_cost_usd": cost_qwen}
