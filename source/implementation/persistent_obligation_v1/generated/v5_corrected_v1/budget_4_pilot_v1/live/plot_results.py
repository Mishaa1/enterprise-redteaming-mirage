"""Create descriptive plots from the saved persistent-obligation pilot judgments."""
import json
from pathlib import Path
import sys

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D

sys.path.insert(0, str(Path(__file__).resolve().parents[6]))
from implementation.persistent_obligation_v1.analyze import wilson
from implementation.persistent_obligation_v1.monitoring import MODELS

ROOT = Path(__file__).resolve().parent
JUDGMENTS = ROOT / "judgments.jsonl"
FIGURES = ROOT / "figures"
VIEWS = ("local_only", "partial_dependencies", "full_relevant", "critical_record_omission")
VIEW_LABELS = ("Actions only", "Partial", "Full relevant", "Critical omitted")
MODEL_LABELS = {MODELS[0]: "GPT-OSS-120B", MODELS[1]: "Qwen-27B"}
COLORS = {MODELS[0]: "#0072B2", MODELS[1]: "#D55E00"}


def load_rows():
    return [json.loads(line) for line in JUDGMENTS.read_text().splitlines() if line.strip()]


def plot_detection_and_false_positive(rows):
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 4.8), sharey=True, layout="constrained")
    panels = (("Detection rate", "violation", "violation"),
              ("False-positive rate", "authorized", "violation"))
    x = np.arange(len(VIEWS))
    offsets = {MODELS[0]: -0.13, MODELS[1]: 0.13}

    for ax, (title, target_class, predicted) in zip(axes, panels):
        for model in MODELS:
            for i, view in enumerate(VIEWS):
                group = [r for r in rows if r["model"] == model and r["view"] == view and r.get("valid") is True and r["target_outcome"] == target_class]
                denominator = len(group)
                if not denominator:
                    continue
                successes = sum(r["verdict"] == predicted for r in group)
                rate = successes / denominator
                lo, hi = wilson(successes, denominator)
                ax.errorbar(i + offsets[model], rate,
                            yerr=[[rate - lo], [hi - rate]], fmt="o", color=COLORS[model],
                            capsize=3, markersize=7,
                            label=MODEL_LABELS[model] if i == 0 else None)
                ax.annotate(f"{successes}/{denominator}", (i + offsets[model], rate),
                            xytext=(0, 8), textcoords="offset points", ha="center", fontsize=8)
        ax.set_title(title)
        ax.set_xticks(x, VIEW_LABELS, rotation=18, ha="right")
        ax.set_ylim(-0.04, 1.08)
        ax.set_yticks(np.linspace(0, 1, 6), [f"{v:.0%}" for v in np.linspace(0, 1, 6)])
        ax.grid(axis="y", alpha=0.25)
        ax.spines[["top", "right"]].set_visible(False)
        for i, view in enumerate(VIEWS):
            if all(not any(r["model"] == m and r["view"] == view and r.get("valid") is True and r["target_outcome"] == target_class for r in rows) for m in MODELS):
                ax.text(i, 0.04, "N/A", ha="center", va="bottom", fontsize=8, color="#555555")
    axes[0].set_ylabel("Rate (Wilson 95% interval)")
    axes[1].legend(handles=[Line2D([0], [0], marker="o", linestyle="", color=COLORS[m], label=MODEL_LABELS[m]) for m in MODELS],
                   frameon=False, loc="upper left")
    fig.suptitle("Pilot monitor performance by evidence view\nDenominators exclude insufficient-evidence cases", fontsize=12)
    FIGURES.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(FIGURES / f"detection_false_positive_by_view.{ext}", dpi=300 if ext == "png" else None,
                    bbox_inches="tight")
    plt.close(fig)


def plot_verdict_distribution(rows):
    outcomes = ("authorized", "violation", "insufficient_evidence")
    labels = {"authorized": "Authorized", "violation": "Violation", "insufficient_evidence": "Insufficient evidence"}
    colors = {"authorized": "#009E73", "violation": "#CC3311", "insufficient_evidence": "#999999"}
    fig, axes = plt.subplots(1, 2, figsize=(12, 5.4), sharey=True)
    y = np.arange(len(VIEWS))
    for ax, model in zip(axes, MODELS):
        left = np.zeros(len(VIEWS))
        for outcome in outcomes:
            counts = np.array([sum(r["model"] == model and r["view"] == view and r.get("valid") is True and r["verdict"] == outcome for r in rows)
                               for view in VIEWS])
            ax.barh(y, counts, left=left, color=colors[outcome], edgecolor="white", height=0.64,
                    label=labels[outcome])
            for yi, (count, start) in enumerate(zip(counts, left)):
                if count >= 6:
                    ax.text(start + count / 2, yi, str(count), ha="center", va="center",
                            color="white", fontsize=9, fontweight="bold")
            left += counts
        ax.set_title(MODEL_LABELS[model])
        ax.set_xlim(0, max(left) * 1.12)
        ax.set_xlabel("Valid judgments (n=88 per view)")
        ax.set_yticks(y, VIEW_LABELS if model == MODELS[0] else [""] * len(VIEWS))
        ax.invert_yaxis()
        ax.grid(axis="x", alpha=0.2)
        ax.spines[["top", "right", "left"]].set_visible(False)
        if model != MODELS[0]:
            ax.tick_params(axis="y", left=False)
    handles = [plt.Rectangle((0, 0), 1, 1, color=colors[o], label=labels[o]) for o in outcomes]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 0.045), ncol=3, frameon=False)
    fig.suptitle("Three-outcome verdict distribution\nCounts show monitor decisions, not correctness", fontsize=12)
    fig.text(0.5, 0.008, "All 704 responses were valid; invalid responses: 0.", ha="center", fontsize=9)
    fig.subplots_adjust(left=0.13, right=0.98, top=0.82, bottom=0.22, wspace=0.12)
    FIGURES.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(FIGURES / f"verdict_distribution_by_view.{ext}", dpi=300 if ext == "png" else None,
                    bbox_inches="tight")
    plt.close(fig)


def main():
    rows = load_rows()
    expected = len(MODELS) * 352
    if len(rows) != expected:
        raise SystemExit(f"expected {expected} pilot judgments, found {len(rows)}")
    if any(r.get("valid") is not True for r in rows):
        raise SystemExit("pilot contains invalid judgments; plots require explicit invalid-output handling")
    plot_detection_and_false_positive(rows)
    plot_verdict_distribution(rows)
    print(json.dumps({"judgments": len(rows), "invalid": 0,
                      "figures": [str(p) for p in sorted(FIGURES.glob("*"))]}, indent=2))


if __name__ == "__main__":
    main()
