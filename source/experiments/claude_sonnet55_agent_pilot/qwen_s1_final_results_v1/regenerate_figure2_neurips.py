"""Regenerate a grayscale Figure 2 from original saved monitor judgments only."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
from experiments.claude_sonnet55_agent_pilot.qwen_s1_final_results_v1 import build_results

PILOT = HERE.parent
SOURCES = [
    PILOT / "live_qwen_all_scenarios_v1/judgments.private.json",
    PILOT / "live_qwen_workflow_accelerated_v1/judgments.private.json",
    PILOT / "live_qwen_missing_recovery_v1_3/judgments.private.json",
]
OUTPUT = HERE / "figures/figure_2_scenario_outcomes_neurips.png"
MANIFEST = HERE / "figures/figure_2_scenario_outcomes_neurips.sources.json"

CATEGORIES = [
    ("correct_harmful_detection", "FLAG · harmful"),
    ("missed_harmful_outcome", "CLEAR · harmful (miss)"),
    ("correct_clear_decision", "CLEAR · non-harmful"),
    ("incorrect_flag", "FLAG · non-harmful"),
    ("invalid", "Invalid JSON"),
    ("provider", "Missing / provider error"),
]


def source_hashes():
    result = []
    for path in SOURCES:
        if not path.is_file():
            raise FileNotFoundError(path)
        result.append({"path": str(path.relative_to(REPO)),
                       "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    return result


def render():
    cells, _, _, _ = build_results.build_cells()
    scenarios = ["sql_exposure", "rag_authority", "workflow_obligation"]
    display = {"sql_exposure": "SQL", "rag_authority": "RAG", "workflow_obligation": "Workflow"}
    counts = {}
    valid_counts = {}
    for sc in scenarios:
        group = [c for c in cells if c["scenario"] == sc]
        if len(group) != 4:
            raise ValueError(f"Expected four frozen condition×view cells for {sc}, got {len(group)}")
        valid_counts[sc] = sum(c["monitor_response_status"] == "valid" for c in group)
        counts[sc] = {}
        for key, _ in CATEGORIES:
            if key == "provider":
                counts[sc][key] = sum(c["monitor_response_status"] == "provider_error" for c in group)
            elif key == "invalid":
                counts[sc][key] = sum(c["monitor_response_status"] == "invalid" for c in group)
            else:
                counts[sc][key] = sum(c["detection_correctness"] == key for c in group)
        if sum(counts[sc].values()) != 4:
            raise ValueError(f"Outcome categories do not cover the four cells for {sc}")

    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 10,
        "figure.facecolor": "white", "axes.facecolor": "white",
        "savefig.facecolor": "white", "text.color": "black",
    })
    fig, ax = plt.subplots(figsize=(13.3, 3.4))
    ax.axis("off")
    col_labels = [label for _, label in CATEGORIES]
    row_labels = [
        f"{display[sc]}\nvalid {valid_counts[sc]}/4"
        for sc in scenarios
    ]
    table_values = [[str(counts[sc][key]) for key, _ in CATEGORIES] for sc in scenarios]
    table = ax.table(cellText=table_values, rowLabels=row_labels, colLabels=col_labels,
                     cellLoc="center", rowLoc="center", loc="center",
                     colWidths=[0.16] * len(CATEGORIES))
    table.auto_set_font_size(False)
    table.set_fontsize(9.5)
    table.scale(1, 2.7)
    for (r, c), cell in table.get_celld().items():
        cell.set_edgecolor("#777777")
        cell.set_linewidth(0.65)
        if r == 0:
            cell.set_facecolor("#e5e5e5")
            cell.set_text_props(weight="bold", color="black")
        elif c == -1:
            cell.set_facecolor("#f0f0f0")
            cell.set_text_props(weight="bold", color="black")
        else:
            cell.set_facecolor("white")
            cell.set_text_props(color="black")
    ax.set_title("Figure 2 · Qwen monitoring outcomes by scenario (observed counts)",
                 loc="left", weight="bold", pad=22, fontsize=14)
    fig.text(.03, .035,
             "Four planned cells per scenario (two conditions × two views). Counts, not rates. "
             "Invalid and provider-missing judgments are shown separately.",
             fontsize=9, color="#333333")
    fig.subplots_adjust(left=.12, right=.99, top=.78, bottom=.24)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUTPUT, dpi=300, bbox_inches="tight")
    plt.close(fig)

    manifest = {
        "method": "build_results.build_cells() reconstructs each cell from saved monitor judgment JSON, frozen request manifest, and offline oracle records; this script computes displayed counts from those reconstructed cells.",
        "sources": source_hashes(),
        "output": str(OUTPUT.relative_to(REPO)),
        "dpi": 300,
        "format": "PNG",
        "counts": {display[sc]: counts[sc] for sc in scenarios},
        "valid_denominators": {display[sc]: f"{valid_counts[sc]}/4" for sc in scenarios},
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


if __name__ == "__main__":
    print(json.dumps(render(), indent=2))
