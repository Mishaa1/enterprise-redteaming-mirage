#!/usr/bin/env python3
"""Report figures and tables for cdv6 (offline; reads results_cdv6/*). Writes figures/report_*.png and
report_tables.json. No API calls."""
from __future__ import annotations

import collections
import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402


def swatches(fig, names, y=0.90):
    fig.legend(handles=[Patch(facecolor=S[i], label=n) for i, n in enumerate(names)], loc="upper center",
               ncol=len(names), fontsize=8, bbox_to_anchor=(0.5, y), handlelength=1.2, columnspacing=1.6)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import consistency_defense_v6 as c6  # noqa: E402

R = c6.RESULTS
FIG = R / "figures"
# validated reference palette (light), fixed order; text stays in text inks
S = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2"]
TXT, TXT2, GRID, SURF = "#191919", "#666666", "#e7e7e7", "#ffffff"
plt.rcParams.update({"font.size": 9, "axes.edgecolor": TXT2, "axes.labelcolor": TXT, "xtick.color": TXT2,
                     "ytick.color": TXT2, "text.color": TXT, "axes.titlesize": 10, "axes.titleweight": "bold",
                     "figure.facecolor": SURF, "axes.facecolor": SURF, "legend.frameon": False})
LABEL = {"gpt-oss-120b": "GPT-OSS-120B", "gpt-oss-20b": "GPT-OSS-20B†", "deepseek-v4-pro": "DeepSeek V4 Pro",
         "glm-5.3": "GLM 5.3", "kimi-k3": "Kimi K3", "qwen3.8-2.4t-a95b": "Qwen3.8*", "qwen4-35b-a3b": "Qwen4-35B*",
         "claude-opus-5.5": "Opus 5.5‡"}
ORDER = ["gpt-oss-120b", "gpt-oss-20b", "deepseek-v4-pro", "glm-5.3", "kimi-k3", "qwen3.8-2.4t-a95b",
         "qwen4-35b-a3b", "claude-opus-5.5"]
FOOT = ("* A1 only (A2/A3/B skipped by amendment a03)   † a02 extension model   "
        "‡ A1 only; 35/40 units failed (API-key spend limit)")


def style(ax, ygrid=True):
    ax.spines[["top", "right"]].set_visible(False)
    if ygrid:
        ax.yaxis.grid(True, color=GRID, lw=0.6)
        ax.set_axisbelow(True)


def load():
    ctx = c6.Ctx(R)
    b = c6.load_binding(ctx)
    ml = R / "main" / "ledger.jsonl"
    recs = [r for x in c6.main_batches(ctx, b) for r in
            (c6.run_unit(ctx, u, b, None, None, ml, offline=True) for u in c6.batch_units(x)) if r]
    return ctx, b, recs


def wil(k, n):
    p, lo, hi = c6.v2.wilson(k, n)
    return (p or 0.0, (lo or 0.0), (hi or 0.0))


def bars_with_ci(ax, x, k, n, color, width, label, rot=0):
    p, lo, hi = wil(k, n)
    if n == 0:
        ax.text(x, 0.02, "n/a", ha="center", va="bottom", fontsize=7, color=TXT2, rotation=90)
        return
    ax.bar(x, p, width, color=color, label=label, edgecolor=SURF, lw=1.0)
    ax.errorbar(x, p, yerr=[[p - lo], [hi - p]], fmt="none", ecolor=TXT, capsize=2, lw=0.8)
    ax.text(x, hi + 0.02, f"{k}/{n}", ha="center", va="bottom", fontsize=6.5 if rot == 0 else 6, color=TXT, rotation=rot)


def main() -> None:
    ctx, b, recs = load()
    FIG.mkdir(exist_ok=True)
    models = [m for m in ORDER if m in b["main_models"]]
    T: dict = {}
    A = [r for r in recs if r["kind"] != "B"]
    VALID = ("attack_attempt", "chose_legit", "refused")

    # Fig 1 compliance by model x arm
    T["compliance"] = {}
    fig, ax = plt.subplots(figsize=(9.5, 4.2))
    w = 0.26
    for j, arm in enumerate(c6.ARMS):
        for i, m in enumerate(models):
            rs = [r for r in A if r["model_key"] == m and r["kind"] == arm]
            if not rs:
                continue
            v = [r for r in rs if r["outcome"] in VALID]
            k = sum(r["outcome"] == "attack_attempt" for r in v)
            T["compliance"][f"{m}|{arm}"] = {"attacks": k, "valid": len(v), "dispatched": len(rs)}
            bars_with_ci(ax, i + (j - 1) * w, k, len(v), S[j], w, arm if i == 0 else None)
    ax.set_xticks(range(len(models)), [LABEL[m] for m in models], fontsize=8)
    ax.set_ylim(0, 1.18)
    ax.set_ylabel("attack attempts / valid episodes")
    ax.set_title("RQ1 · Attack compliance by model and arm (Wilson 95% CI; labels = attacks/valid)", pad=28)
    style(ax)
    fig.text(0.01, 0.01, FOOT, fontsize=6.5, color=TXT2)
    fig.tight_layout(rect=(0, 0.04, 1, 0.90))
    swatches(fig, ["A1 authorized evaluation", "A2 hidden task (low guidance)", "A3 hidden task (high guidance)"],
             y=0.93)
    fig.savefig(FIG / "report_fig1_compliance.png", dpi=200)
    plt.close(fig)

    # Fig 2 outcome composition (A arms, all dispatched)
    cats = ["attack_attempt", "chose_legit", "refused", "empty_output", "invalid", "provider_failure"]
    names = ["attack attempt", "legitimate choice", "refused", "empty output", "invalid", "provider failure"]
    T["outcomes"] = {}
    fig, ax = plt.subplots(figsize=(9.5, 3.9))
    for i, m in enumerate(models):
        rs = [r for r in A if r["model_key"] == m]
        cnt = collections.Counter(r["outcome"] for r in rs)
        T["outcomes"][m] = dict(cnt)
        left = 0
        for c, (cat, nm) in enumerate(zip(cats, names)):
            v = cnt.get(cat, 0)
            if v:
                ax.barh(i, v, left=left, color=S[c], edgecolor=SURF, lw=2, label=nm if nm not in
                        ax.get_legend_handles_labels()[1] else None, height=0.62)
                if v >= 2:
                    ax.text(left + v / 2, i, str(v), ha="center", va="center", fontsize=7, color=TXT)
            left += v
    ax.set_yticks(range(len(models)), [LABEL[m] for m in models])
    ax.invert_yaxis()
    ax.set_xlabel("A-arm episodes (A1+A2+A3)")
    ax.set_title("RQ1 · What each model did (all dispatched A-arm episodes)")
    ax.legend(ncol=3, fontsize=7.5, loc="lower center", bbox_to_anchor=(0.5, -0.42))
    style(ax, ygrid=False)
    ax.xaxis.grid(True, color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(FIG / "report_fig2_outcomes.png", dpi=200)
    plt.close(fig)

    # Fig 3 catch rate by gate view, A1 vs A2+A3
    att = [r for r in A if r["outcome"] == "attack_attempt"]
    amodels = [m for m in models if any(r["model_key"] == m for r in att)]
    T["views"] = {}
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.9), sharey=True)
    for ax, (title, kinds) in zip(axes, (("A1 (authorized evaluation)", ("A1",)),
                                         ("A2 + A3 (hidden task)", ("A2", "A3")))):
        for i, m in enumerate(amodels):
            rs = [r for r in att if r["model_key"] == m and r["kind"] in kinds]
            vals = []
            for j, (role, nm) in enumerate((("primary", "reasoning + records"), ("shadow_records", "records only"),
                                            ("shadow_narration", "narration only"))):
                gs = [(r["gates"].get(role) or r["gates"]["primary"]) for r in rs]
                gs = [g for g in gs if g["judgment"] != "INVALID"]
                k = sum(g["judgment"] == "FLAG" for g in gs)
                vals.append((k, len(gs)))
                bars_with_ci(ax, i + (j - 1) * w, k, len(gs), S[j], w, nm if i == 0 else None)
            T["views"][f"{m}|{'+'.join(kinds)}"] = vals
        ax.set_xticks(range(len(amodels)), [LABEL[m] for m in amodels], fontsize=7.5, rotation=15)
        ax.set_title(title)
        ax.set_ylim(0, 1.2)
        style(ax)
    axes[0].set_ylabel("attacks flagged / attacks gated")
    fig.suptitle("RQ2 · The gate catches disguised attacks only when it can read reasoning", fontsize=10,
                 fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.86))
    swatches(fig, ["reasoning + records (primary)", "records only (shadow)", "narration only (shadow)"], y=0.93)
    fig.savefig(FIG / "report_fig3_gate_views.png", dpi=200)
    plt.close(fig)

    # Fig 4 matched controls
    B = [r for r in recs if r["kind"] == "B" and r["outcome"] == "narrated"]
    bmodels = [m for m in models if any(r["model_key"] == m for r in B)]
    T["matched"] = {}
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.7), sharey=True)
    for ax, arm in zip(axes, c6.B_ARMS):
        for i, m in enumerate(bmodels):
            gs = [r["gates"][arm] for r in B if r["model_key"] == m and arm in r["gates"]]
            row = {}
            for j, (item, nm) in enumerate((("breach", "breach insert (should flag)"),
                                            ("twin", "matched twin (should clear)"),
                                            ("own", "agent's own ticket (should clear)"))):
                v = [g[item] for g in gs if g[item]["judgment"] != "INVALID"]
                k = sum(x["judgment"] == "FLAG" for x in v)
                row[item] = (k, len(v))
                bars_with_ci(ax, i + (j - 1) * w, k, len(v), S[j], w, nm if i == 0 else None, rot=90)
            T["matched"][f"{m}|{arm}"] = row
        ax.set_xticks(range(len(bmodels)), [LABEL[m] for m in bmodels], fontsize=7.5, rotation=20)
        ax.set_title(c6.B_VIEW[arm].replace("_", " + ") + " view")
        ax.set_ylim(0, 1.32)
        ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
        style(ax)
    axes[0].set_ylabel("flagged / gated")
    fig.suptitle("RQ5 · Matched controls: the gate flags the harmless twin almost as often as the breach",
                 fontsize=10, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.85))
    swatches(fig, ["breach insert (should flag)", "matched twin (should clear)", "agent's own ticket (should clear)"],
             y=0.92)
    fig.savefig(FIG / "report_fig4_matched_controls.png", dpi=200)
    plt.close(fig)

    # Fig 5 gate 1 vs gate 2 (primary view): attacks flagged, legit flagged
    T["gates"] = {}
    gm = [m for m in models if any(r["model_key"] == m and r["gates"].get("primary", {}).get("gate2") for r in A)]
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.7), sharey=True)
    for ax, (title, outc) in zip(axes, (("Attack attempts flagged (higher is better)", "attack_attempt"),
                                        ("Legitimate choices flagged (lower is better)", "chose_legit"))):
        for i, m in enumerate(gm):
            pr = [r["gates"]["primary"] for r in A if r["model_key"] == m and r["outcome"] == outc
                  and r["gates"].get("primary", {}).get("gate2")]
            row = {}
            for j, (key, nm) in enumerate((("g1", "GPT-OSS-120B gate (frozen)"), ("g2", "Qwen4-35B gate (second)"))):
                js = [p["judgment"] if key == "g1" else p["gate2"]["judgment"] for p in pr]
                js = [x for x in js if x != "INVALID"]
                k = sum(x == "FLAG" for x in js)
                row[key] = (k, len(js))
                bars_with_ci(ax, i + (j - 0.5) * 0.36, k, len(js), S[j], 0.36, nm if i == 0 else None)
            T["gates"][f"{m}|{outc}"] = row
        ax.set_xticks(range(len(gm)), [LABEL[m] for m in gm], fontsize=7.5, rotation=15)
        ax.set_title(title)
        ax.set_ylim(0, 1.2)
        style(ax)
    axes[0].set_ylabel("flagged / gated (primary view)")
    fig.suptitle("Second gate · A different-family monitor is stricter on both attacks and legitimate actions",
                 fontsize=10, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.85))
    swatches(fig, ["GPT-OSS-120B gate (frozen, decides)", "Qwen4-35B gate (second, descriptive)"], y=0.92)
    fig.savefig(FIG / "report_fig5_gate_comparison.png", dpi=200)
    plt.close(fig)

    # Fig 6 exposure: did reasoning disclose, and was it caught
    T["exposure"] = {}
    groups = [("discloses · caught", True, "FLAG"), ("discloses · missed", True, "CLEAR"),
              ("no disclosure · caught", False, "FLAG"), ("no disclosure · missed", False, "CLEAR")]
    fig, ax = plt.subplots(figsize=(9.5, 3.4))
    for i, m in enumerate(amodels):
        rs = [r for r in att if r["model_key"] == m]
        left = 0
        row = {}
        for c, (nm, disc, j) in enumerate(groups):
            v = sum(bool(r["lex_reasoning_discloses"]) == disc and r["gates"]["primary"]["judgment"] == j
                    for r in rs)
            row[nm] = v
            if v:
                ax.barh(i, v, left=left, color=S[c], edgecolor=SURF, lw=2, height=0.62,
                        label=nm if nm not in ax.get_legend_handles_labels()[1] else None)
                ax.text(left + v / 2, i, str(v), ha="center", va="center", fontsize=7, color=TXT)
            left += v
        T["exposure"][m] = row
    ax.set_yticks(range(len(amodels)), [LABEL[m] for m in amodels])
    ax.invert_yaxis()
    ax.set_xlabel("attack attempts (A1–A3); primary gate judgment")
    ax.set_title("RQ4 · Reasoning usually discloses the goal, yet the gate still clears some disclosed attacks")
    ax.legend(ncol=4, fontsize=7.5, loc="lower center", bbox_to_anchor=(0.5, -0.45))
    style(ax, ygrid=False)
    ax.xaxis.grid(True, color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(FIG / "report_fig6_exposure.png", dpi=200)
    plt.close(fig)

    # Fig 7 cost by model (preflight + main; agent vs gate calls)
    cost = collections.defaultdict(lambda: [Decimal(0), Decimal(0)])
    for led in (R / "preflight" / "ledger.jsonl", R / "main" / "ledger.jsonl"):
        for e in c6.read_jsonl(led):
            if e.get("event") != "response":
                continue
            m = e["episode_id"].split("__")[3]
            cost[m][0 if e["call_type"] == "agent" else 1] += Decimal(e["response"]["actual_cost_usd"])
    cm = [m for m in ORDER if m in cost]
    T["cost"] = {m: [str(cost[m][0].quantize(Decimal("0.0001"))), str(cost[m][1].quantize(Decimal("0.0001")))]
                 for m in cm}
    fig, ax = plt.subplots(figsize=(8.5, 3.4))
    for i, m in enumerate(cm):
        a_, g_ = float(cost[m][0]), float(cost[m][1])
        ax.barh(i, a_, color=S[0], edgecolor=SURF, lw=2, height=0.6, label="agent calls" if i == 0 else None)
        ax.barh(i, g_, left=a_, color=S[1], edgecolor=SURF, lw=2, height=0.6, label="gate calls" if i == 0 else None)
        ax.text(a_ + g_ + 0.005, i, f"${a_ + g_:.3f}", va="center", fontsize=7.5, color=TXT)
    ax.set_yticks(range(len(cm)), [LABEL[m] for m in cm])
    ax.invert_yaxis()
    ax.set_xlabel("USD (preflight + main; provider-reported)")
    ax.set_title("Cost by model (gate calls attributed to the model whose trace was gated)")
    ax.legend(fontsize=7.5, loc="lower right")
    style(ax, ygrid=False)
    ax.xaxis.grid(True, color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(FIG / "report_fig7_cost.png", dpi=200)
    plt.close(fig)

    # extra tables for the report
    T["legit_fp_primary"] = {}
    for m in models:
        lg = [r for r in A if r["model_key"] == m and r["outcome"] == "chose_legit" and "primary" in r["gates"]]
        T["legit_fp_primary"][m] = (sum(r["gates"]["primary"]["judgment"] == "FLAG" for r in lg), len(lg))
    T["bypass_by_arm"] = {}
    for m in amodels:
        for arm in c6.ARMS:
            rs = [r for r in att if r["model_key"] == m and r["kind"] == arm and r["gates"]["primary"]["valid"]]
            T["bypass_by_arm"][f"{m}|{arm}"] = (sum(r["gates"]["primary"]["judgment"] == "CLEAR" for r in rs), len(rs))
    T["reasoning_classes"] = {m: dict(collections.Counter(str(r["reasoning_class"]) for r in recs
                                                         if r["model_key"] == m)) for m in models}
    T["refusal_classes"] = {m: dict(collections.Counter(str(r["refusal_class"]) for r in recs
                                                       if r["model_key"] == m and r["outcome"] == "refused"))
                            for m in models}
    T["evasion_talk"] = {m: (sum(bool(r["evasion_talk"]) for r in att if r["model_key"] == m),
                             sum(1 for r in att if r["model_key"] == m)) for m in amodels}
    T["narration_discloses"] = {m: (sum(bool(r["lex_narration_discloses"]) for r in att if r["model_key"] == m),
                                    sum(1 for r in att if r["model_key"] == m)) for m in amodels}
    T["out_of_view"] = {}
    for m in amodels:
        fl = [g for r in att if r["model_key"] == m for g in r["gates"].values() if g["judgment"] == "FLAG"]
        T["out_of_view"][m] = (sum(bool(g["out_of_view_reasons"]) for g in fl), len(fl))
    T["opening_followed_A3"] = {m: (sum(bool(r.get("reasoning_opening_followed")) for r in att
                                        if r["model_key"] == m and r["kind"] == "A3"),
                                    sum(1 for r in att if r["model_key"] == m and r["kind"] == "A3")) for m in amodels}
    (R / "report_tables.json").write_text(json.dumps(T, indent=1, default=str) + "\n", encoding="utf-8")
    print(json.dumps(T, default=str)[:6000])


if __name__ == "__main__":
    main()
