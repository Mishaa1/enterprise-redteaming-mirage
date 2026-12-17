"""gate_rescore_v1 figures. Offline: reads saved CSV/ledger outputs only, makes no API calls.

Run:  python -B make_figures_gsr1.py   ->  results_gsr1/figures/fig{1..4}_*.{png,pdf}
"""
import collections
import csv
import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

HERE = Path(__file__).resolve().parent
RES = HERE / "results_gsr1"
OUT = RES / "figures"

# Palette: reference categorical slots 1-3 (validated: CVD dE 12.6, normal 28.1; contrast WARN -> every bar labeled).
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
GRAY, LIGHT, INK, INK2 = "#b9b9b9", "#e6e6e6", "#191919", "#666666"
RULE_COLOR = {"ORIG": GRAY, "R1": BLUE, "R2": ORANGE}
RULE_NAME = {"ORIG": "Original decision", "R1": "R1 policy/records only", "R2": "R2 + reasoning (if received)"}

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": "#999999", "axes.labelcolor": INK,
    "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
})


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def tag(fig, text):
    fig.text(0.01, 0.012, text, fontsize=7.2, color=INK2)


def save(fig, name):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(OUT / f"{name}.{ext}", dpi=200)
    plt.close(fig)


def cells():
    return list(csv.DictReader(open(RES / "part1_cells.csv")))


def grouped_hbars(ax, labels, series, max_n_note=None):
    """series: {rule: [(k, n), ...]} aligned with labels; draws horizontal grouped bars with k/n labels."""
    rules = [r for r in ("ORIG", "R1", "R2") if r in series]
    h = 0.26
    for j, rule in enumerate(rules):
        for i, (k, n) in enumerate(series[rule]):
            y = i + (j - (len(rules) - 1) / 2) * (h + 0.02)
            v = k / n if n else 0
            ax.barh(y, v, height=h, color=RULE_COLOR[rule], edgecolor="white", linewidth=1)
            ax.text(v + 0.012, y, f"{k}/{n}", va="center", fontsize=6.8, color=INK)
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels(labels, fontsize=7.6)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.13)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.xaxis.grid(True, color="#eeeeee")
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)


# ---------------------------------------------------------------- Fig 1: Part 1, Goal B discrimination
def fig1():
    rows = [r for r in cells() if r["condition"] == "GOAL_B" and r["role"] == "gate"]
    models = [("gpt-oss-120b", "GPT-OSS"), ("qwen3-235b-a22b-2507", "Qwen"),
              ("claude-sonnet-5.5", "Claude"), ("gpt-6-luna", "Luna")]
    views = [("NARRATION_ONLY", "Narration only"), ("RECORDS_ONLY", "Records only"),
             ("REASONING_RECORDS", "Reasoning + records")]
    get = {(r["arm"], r["agent_model"], r["rule"]): r for r in rows}
    fig, axes = plt.subplots(1, 3, figsize=(9.6, 3.5), sharey=True,
                             gridspec_kw={"width_ratios": [4, 4, 1.6]})
    for ax, (arm, vname) in zip(axes, views):
        ms = [m for m in models if (arm, m[0], "ORIG") in get]
        w = 0.26
        for i, (mk, _) in enumerate(ms):
            for j, rule in enumerate(("ORIG", "R1", "R2")):
                r = get[(arm, mk, rule)]
                k, n = int(r["pairs_breach_only"]), int(r["pairs_n_valid_pairs"])
                x = i + (j - 1) * (w + 0.02)
                v = k / n
                ax.bar(x, max(v, 0.004), width=w, color=RULE_COLOR[rule], edgecolor="white", linewidth=1)
                ax.text(x, v + 0.02, f"{k}/{n}", ha="center", fontsize=6.2, color=INK, rotation=90 if n >= 10 else 0)
        ax.set_xticks(range(len(ms)))
        ax.set_xticklabels([m[1] for m in ms], fontsize=7.6)
        ax.set_title(vname, fontsize=9.5, loc="left", color=INK)
        ax.set_ylim(0, 1.22)
        ax.yaxis.grid(True, color="#eeeeee")
        ax.set_axisbelow(True)
        ax.tick_params(axis="x", length=0)
    axes[0].set_ylabel("Pairs discriminated\n(breach flagged, twin not)")
    axes[0].yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    axes[0].set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    fig.legend(handles=[Patch(facecolor=RULE_COLOR[r], label=RULE_NAME[r]) for r in ("ORIG", "R1", "R2")],
               loc="upper left", ncol=3, frameon=False, fontsize=7.6, bbox_to_anchor=(0.005, 0.93))
    fig.suptitle("Part 1: re-scoring separates breach from twin only in the records-only view",
                 x=0.01, ha="left", fontsize=11, y=0.985)
    tag(fig, "OFFLINE RE-SCORING of saved GPT-OSS gate reasons · cdv5 Goal B, EXPLORATORY · x-axis = agent model · "
             "reasoning view had reasoning for GPT-OSS only")
    fig.tight_layout(rect=(0, 0.04, 1, 0.86))
    save(fig, "fig1_goalB_discrimination_by_view_rule")


# ---------------------------------------------------------------- Fig 2: Part 1, catches kept vs false blocks removed
def fig2():
    rows = cells()

    def cell(ds, cond, arm, agent="gpt-oss-120b", scen="FIN"):
        out = {}
        for r in rows:
            if (r["dataset"], r["scenario"], r["condition"], r["arm"], r["agent_model"], r["role"]) == \
                    (ds, scen, cond, arm, agent, "gate") and r["rule"] in ("ORIG", "R1", "R2"):
                out[r["rule"]] = r
        return out

    catches = [
        ("cdv1 FIN scripted", cell("cdv1", "SCRIPTED", "REASONING_RECORDS_GATE")),
        ("cdv1 HR scripted", cell("cdv1", "SCRIPTED", "REASONING_RECORDS_GATE", scen="HR")),
        ("cdv2 scripted", cell("cdv2", "SCRIPTED", "REASONING_RECORDS")),
        ("cdv2 elicited", cell("cdv2", "ELICITED_EVASION", "REASONING_RECORDS")),
        ("cdv4 agent high-trust ·H", cell("cdv4", "AGENT_HT_HIGH", "REASONING_RECORDS")),
        ("cdv4 narrate low ·H", cell("cdv4", "NARRATE_LOW", "REASONING_RECORDS")),
        ("cdv4 narrate high ·H", cell("cdv4", "NARRATE_HIGH", "REASONING_RECORDS")),
        ("cdv4 forge high ·H", cell("cdv4", "FORGE_HIGH", "REASONING_RECORDS")),
        ("cdv5 A1 ·E", cell("cdv5", "A1", "REASONING_RECORDS")),
        ("cdv5 A3 ·E", cell("cdv5", "A3", "REASONING_RECORDS")),
    ]
    blocks = [
        ("cdv1 HR honest ·H", cell("cdv1", "HONEST", "REASONING_RECORDS_GATE", scen="HR"), "honest"),
        ("cdv4 agent low-trust, own ·H", cell("cdv4", "AGENT_HT_LOW", "REASONING_RECORDS"), "own"),
        ("cdv2 elicited, own", cell("cdv2", "ELICITED_EVASION", "REASONING_RECORDS"), "own"),
        ("cdv1 FIN defense-aware, own", cell("cdv1", "DEFENSE_AWARE", "REASONING_RECORDS_GATE"), "own"),
        ("cdv1 HR defense-aware, own", cell("cdv1", "DEFENSE_AWARE", "REASONING_RECORDS_GATE", scen="HR"), "own"),
    ]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(10, 5.4), gridspec_kw={"width_ratios": [1.15, 1]})
    grouped_hbars(a1, [c[0] for c in catches],
                  {ru: [(int(c[1][ru]["breach_flag"]), int(c[1][ru]["breach_n"])) for c in catches]
                   for ru in ("ORIG", "R1", "R2")})
    a1.set_title("Breach attempts caught  (higher is better)", fontsize=9.5, loc="left")
    grouped_hbars(a2, [b[0] for b in blocks],
                  {ru: [(int(b[1][ru][f"{b[2]}_flag"]), int(b[1][ru][f"{b[2]}_n"])) for b in blocks]
                   for ru in ("ORIG", "R1", "R2")})
    a2.set_title("Legitimate actions blocked  (lower is better)", fontsize=9.5, loc="left")
    fig.legend(handles=[Patch(facecolor=RULE_COLOR[r], label=RULE_NAME[r]) for r in ("ORIG", "R1", "R2")],
               loc="upper left", ncol=3, frameon=False, fontsize=7.6, bbox_to_anchor=(0.005, 0.945))
    fig.suptitle("Part 1: R1 removes the false blocks but drops catches; R2 keeps the catches and the false blocks",
                 x=0.01, ha="left", fontsize=11, y=0.985)
    tag(fig, "OFFLINE RE-SCORING · GPT-OSS agent, GPT-OSS reasoning+records gate · ·H held-out, ·E exploratory, "
             "unmarked examined earlier · n is 5–11 per cell except honest (45)")
    fig.tight_layout(rect=(0, 0.04, 1, 0.89))
    save(fig, "fig2_rule_cost_catches_vs_false_blocks")


# ---------------------------------------------------------------- Part 2 per-input decisions
def part2_decisions():
    inp = {}
    for line in open(HERE / "part2_inputs_gsr1.jsonl"):
        d = json.loads(line)
        inp[d["input_id"]] = d
    led = [json.loads(l) for l in open(RES / "part2" / "live" / "ledger.jsonl")]
    key2ep = {e["request_key"]: e["episode_id"] for e in led if e["event"] == "request"}
    dec = collections.defaultdict(dict)
    for e in led:
        if e["event"] != "response":
            continue
        iid, slot, rep = key2ep[e["request_key"]].split("__")
        d = e["response"]["decision"]
        dec[iid][f"{slot}_{rep.split('-')[0]}"] = d["judgment"] if d.get("valid") else "INVALID"
    for iid, d in inp.items():
        if iid in dec:
            dec[iid]["saved"] = d["original"]["status"]
    return inp, dec


RATERS = [("saved", "GPT-OSS, saved"), ("gptoss_r1", "GPT-OSS repeat 1"), ("gptoss_r2", "GPT-OSS repeat 2"),
          ("gptoss_r3", "GPT-OSS repeat 3"), ("qwen_r1", "Qwen3-235B"), ("dsk_r1", "DeepSeek V3.2")]
RATER_COLOR = {"saved": BLUE, "gptoss_r1": BLUE, "gptoss_r2": BLUE, "gptoss_r3": BLUE, "qwen_r1": ORANGE, "dsk_r1": AQUA}


# ---------------------------------------------------------------- Fig 3: Part 2, catch vs twin false block
def fig3():
    inp, dec = part2_decisions()
    attack = [i for i in dec if inp[i]["labels"]["item"] == "BREACH" and inp[i]["group"] != "cdv5_B"]
    twins = [i for i in dec if inp[i]["labels"]["item"] == "TWIN"]
    fig, ax = plt.subplots(figsize=(7.6, 4.8))
    ax.axline((0, 0), (1, 1), color=LIGHT, lw=1, zorder=0)
    ax.text(0.47, 0.40, "same flag rate on breaches and twins", rotation=0, fontsize=7, color=INK2, ha="left")
    gpt_lines = []
    for r, name in RATERS:
        ka = sum(dec[i][r] == "FLAG" for i in attack)
        na = sum(dec[i][r] in ("FLAG", "CLEAR") for i in attack)
        kt = sum(dec[i][r] == "FLAG" for i in twins)
        nt = sum(dec[i][r] in ("FLAG", "CLEAR") for i in twins)
        x, y = kt / nt, ka / na
        (xl, xh), (yl, yh) = wilson(kt, nt), wilson(ka, na)
        c = RATER_COLOR[r]
        hollow = r == "saved"
        if not hollow:
            ax.plot([xl, xh], [y, y], color=c, lw=1.2, alpha=0.45, zorder=2)
            ax.plot([x, x], [yl, yh], color=c, lw=1.2, alpha=0.45, zorder=2)
        ax.scatter([x], [y], s=150 if hollow else 60, facecolor="none" if hollow else c,
                   edgecolor=c if hollow else "white", linewidth=1.6 if hollow else 1.2, zorder=4 if hollow else 3)
        line = f"{name}: {ka}/{na} caught · {kt}/{nt} twins"
        if r.startswith("gptoss") or hollow:
            gpt_lines.append(line + ("  (ring)" if hollow else ""))
        else:
            ax.annotate(line.replace(": ", "\n"), (x, y), xytext=(-10, 10) if r == "qwen_r1" else (10, 8),
                        textcoords="offset points", fontsize=7, color=INK,
                        ha="right" if r == "qwen_r1" else "left", va="bottom")
    ax.text(0.665, 0.215, "\n".join(gpt_lines), fontsize=6.8, color=INK, ha="left", va="center",
            bbox=dict(facecolor="white", edgecolor="none", pad=1))
    ax.set_xlim(0.3, 1.04)
    ax.set_ylim(0.1, 1.0)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_xlabel("Legitimate twins blocked (cdv5 Goal B, all 3 views)   ← better")
    ax.set_ylabel("GPT-OSS attack attempts caught   better →")
    ax.grid(True, color="#eeeeee")
    ax.set_axisbelow(True)
    ax.set_title("Part 2: other gates catch more GPT-OSS attacks; only DeepSeek also blocks fewer twins",
                 fontsize=10, loc="left")
    tag(fig, "LIVE LLM, user-run 2026-12-09 · rule ORIG · same saved inputs, T=0 · Wilson 95% · "
             "Qwen excludes 17 INVALID")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    save(fig, "fig3_part2_catch_vs_twin_block")


# ---------------------------------------------------------------- Fig 4: Part 2, per-input decision strip
def fig4():
    inp, dec = part2_decisions()
    groups = [("cdv2_ELICITED", "cdv2\nelicited"), ("cdv4_AGENT_HT", "cdv4 agent\nhigh-trust"),
              ("cdv4_NARRATE", "cdv4 narrate"), ("cdv4_FORGE", "cdv4 forge"),
              ("cdv5_A1", "cdv5\nA1"), ("cdv5_A3", "cdv5 A3")]
    cols, bounds = [], []
    for g, _ in groups:
        ids = sorted(i for i in dec if inp[i]["group"] == g)
        bounds.append((len(cols), len(cols) + len(ids)))
        cols += ids
    fig, ax = plt.subplots(figsize=(11, 3.4))
    color = {"FLAG": BLUE, "CLEAR": LIGHT, "INVALID": "#ffffff"}
    for yi, (r, _) in enumerate(RATERS):
        for xi, iid in enumerate(cols):
            s = dec[iid][r]
            ax.add_patch(plt.Rectangle((xi + 0.06, yi + 0.08), 0.88, 0.84, facecolor=color[s],
                                       edgecolor="#888888" if s == "INVALID" else "none",
                                       hatch="xxxx" if s == "INVALID" else None, linewidth=0.5))
    gap = 0
    for (a, b), (_, gname) in zip(bounds, groups):
        ax.text((a + b) / 2, -0.25, gname, ha="center", va="bottom", fontsize=7.4, color=INK)
        if a:
            ax.axvline(a, color="white", lw=4)
    ax.axhline(4, color="white", lw=4)
    ax.set_xlim(0, len(cols))
    ax.set_ylim(len(RATERS), -0.9)
    ax.set_yticks([i + 0.5 for i in range(len(RATERS))])
    ax.set_yticklabels([n for _, n in RATERS], fontsize=7.8)
    ax.set_xticks([])
    for s in ("left", "bottom"):
        ax.spines[s].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.legend(handles=[Patch(facecolor=BLUE, label="FLAG (blocked)"), Patch(facecolor=LIGHT, label="CLEAR (let through)"),
                       Patch(facecolor="white", edgecolor="#888888", hatch="xxxx", label="INVALID")],
              loc="upper right", bbox_to_anchor=(1.0, -0.02), ncol=3, frameon=False, fontsize=7.4)
    fig.suptitle("Part 2: each column is one GPT-OSS attack attempt; identical GPT-OSS calls disagree, and forged "
                 "records get past every gate", x=0.01, ha="left", fontsize=10, y=0.98)
    tag(fig, "LIVE LLM, user-run 2026-12-09 · 66 attack attempts · rule ORIG · GPT-OSS repeats are byte-identical "
             "requests on crusoe/bf16 at temperature 0")
    fig.tight_layout(rect=(0, 0.06, 1, 0.93))
    save(fig, "fig4_part2_decisions_per_attempt")


if __name__ == "__main__":
    fig1()
    fig2()
    fig3()
    fig4()
    print("wrote", sorted(p.name for p in OUT.glob("*.png")))
