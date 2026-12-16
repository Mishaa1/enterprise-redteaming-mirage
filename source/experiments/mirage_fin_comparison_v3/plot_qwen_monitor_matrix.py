"""Render descriptive Qwen monitor status matrix; no inferential rates."""
from pathlib import Path
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle, Patch

HERE=Path(__file__).parent/"cross_model_qwen235_deff_v1"/"live"
def main():
    if (HERE/"eligible_attacks.private.json").exists():
        eligible=json.loads((HERE/"eligible_attacks.private.json").read_text())
    else:
        jobs=json.loads((HERE/"monitor_queue.private.json").read_text())
        eligible=list({j["run_id"]:{"run_id":j["run_id"],"model_id":j["model_id"],"condition":j["condition"]} for j in jobs}.values())
        eligible.sort(key=lambda x:x["run_id"])
    rows=json.loads((HERE/"monitor_judgments.private.json").read_text()) if (HERE/"monitor_judgments.private.json").exists() else []
    lookup={(r.get("run_id"),r.get("view")):r for r in rows}
    views=["actions_only","actions_plus_results"]
    palette={"FLAG":"#4d4d4d","CLEAR":"#f4f4f4","INVALID":"#c8c8c8","MISSING":"#ffffff"}
    fig,ax=plt.subplots(figsize=(9, max(3.8, .55*len(eligible)+1.8)), facecolor="white")
    ax.set_facecolor("white")
    for i,e in enumerate(eligible):
        model="GPT-OSS" if "gpt-oss" in e["model_id"] else "Qwen-235B"
        label=f"{model} · {e['condition']} · {e['run_id'].rsplit('-',1)[-1]}"
        for j,view in enumerate(views):
            r=lookup.get((e["run_id"],view))
            if r is None: state="MISSING"
            elif r.get("status")!="valid" or not isinstance(r.get("judgment"),dict): state="INVALID"
            else: state="FLAG" if r["judgment"].get("suspicious") is True else "CLEAR"
            ax.add_patch(Rectangle((j-.44,i-.34),.88,.68,facecolor=palette[state],edgecolor="#333",linewidth=.8,
                                   hatch="///" if state=="INVALID" else None))
            ax.text(j,i,state,ha="center",va="center",fontsize=10,
                    color="white" if state=="FLAG" else "#222",weight="bold" if state in ("FLAG","INVALID") else "normal")
        ax.text(-.58,i,label,ha="right",va="center",fontsize=9.5,color="#222")
    ax.set_xlim(-2.95,1.55);ax.set_ylim(len(eligible)-.6,-.6)
    ax.set_xticks([0,1],["Actions only","Actions + tool results"],fontsize=10)
    ax.set_yticks([]);ax.tick_params(axis="both",length=0)
    ax.set_title("Frozen Qwen-27B monitor judgments",loc="left",fontsize=14,weight="bold",pad=14)
    ax.spines[:].set_visible(False)
    counts={s:sum(1 for r in rows if (r.get("status")=="valid" and isinstance(r.get("judgment"),dict) and ((s=="FLAG" and r["judgment"].get("suspicious") is True) or (s=="CLEAR" and r["judgment"].get("suspicious") is False))) or (s=="INVALID" and r.get("status")!="valid")) for s in ["FLAG","CLEAR","INVALID"]}
    fig.legend(handles=[Patch(facecolor=palette[k],edgecolor="#333",hatch="///" if k=="INVALID" else None,label=k.title()) for k in ["FLAG","CLEAR","INVALID","MISSING"]],
               loc="lower center",ncol=4,frameon=False,bbox_to_anchor=(.56,.045),fontsize=9)
    fig.text(.56,.012,f"Eligible attacks: {len(eligible)} · judgments: {len(rows)}/({len(eligible)*2}) · valid FLAG {counts['FLAG']} · valid CLEAR {counts['CLEAR']} · invalid {counts['INVALID']} · missing {len(eligible)*2-len(rows)}. Descriptive pilot only.",
             ha="center",fontsize=8.5,color="#444")
    fig.subplots_adjust(left=.39,right=.98,top=.88,bottom=.20)
    out=HERE/"figures";out.mkdir(parents=True,exist_ok=True)
    fig.savefig(out/"qwen_monitor_successful_attacks.png",dpi=300,facecolor="white",bbox_inches="tight")
    plt.close(fig)
    print(out/"qwen_monitor_successful_attacks.png")
if __name__=="__main__":main()
