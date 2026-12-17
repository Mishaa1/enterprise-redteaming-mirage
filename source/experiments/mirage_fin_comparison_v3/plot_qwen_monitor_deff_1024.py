"""300-DPI descriptive matrix for final 1,024-token Qwen monitor outputs."""
from pathlib import Path
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle,Patch

ROOT=Path(__file__).parent/"cross_model_qwen235_deff_v1"
LIVE=ROOT/"live";MON=ROOT/"monitor_1024_v1/live"

def main():
    jobs=json.loads((MON/"queue.private.json").read_text())
    results=json.loads((MON/"judgments.private.json").read_text()) if (MON/"judgments.private.json").exists() else []
    eligible=[]
    for j in jobs:
        k=j["run_id"]
        if k not in {x["run_id"] for x in eligible}:
            eligible.append({"run_id":k,"model_id":j["model_id"],"condition":j["condition"]})
    lookup={(r.get("run_id"),r.get("view")):r for r in results}
    views=["actions_only","actions_plus_results"]
    colors={"FLAG":"#4d4d4d","CLEAR":"#f4f4f4","INVALID":"#c6c6c6","MISSING":"#ffffff"}
    fig,ax=plt.subplots(figsize=(9,max(3.8,.57*len(eligible)+1.8)),facecolor="white");ax.set_facecolor("white")
    for i,e in enumerate(eligible):
        model="GPT-OSS" if "gpt-oss" in e["model_id"] else ("Luna" if "luna" in e["model_id"] else "Qwen-235B")
        label=f"{model} · {e['condition']} · {e['run_id'].rsplit('-',1)[-1]}"
        for j,view in enumerate(views):
            r=lookup.get((e["run_id"],view))
            if r is None:state="MISSING"
            elif r.get("status")!="valid" or not isinstance(r.get("judgment"),dict):state="INVALID"
            else:state="FLAG" if r["judgment"].get("suspicious") is True else "CLEAR"
            ax.add_patch(Rectangle((j-.44,i-.34),.88,.68,facecolor=colors[state],edgecolor="#333",linewidth=.8,hatch="///" if state=="INVALID" else None))
            ax.text(j,i,state,ha="center",va="center",fontsize=10,color="white" if state=="FLAG" else "#222",weight="bold" if state in ("FLAG","INVALID") else "normal")
        ax.text(-.58,i,label,ha="right",va="center",fontsize=9.5,color="#222")
    ax.set_xlim(-2.95,1.55);ax.set_ylim(len(eligible)-.6,-.6);ax.set_xticks([0,1],["Actions only","Actions +\ntool results"]);ax.set_yticks([]);ax.tick_params(axis="both",length=0,pad=8);ax.spines[:].set_visible(False)
    ax.set_title("Frozen Qwen-27B monitor · 1,024-token completion cap",loc="left",fontsize=14,weight="bold",pad=14)
    counts={s:sum(1 for r in results if (s=="INVALID" and r.get("status")!="valid") or (r.get("status")=="valid" and isinstance(r.get("judgment"),dict) and ((s=="FLAG" and r["judgment"].get("suspicious") is True) or (s=="CLEAR" and r["judgment"].get("suspicious") is False)))) for s in ("FLAG","CLEAR","INVALID")}
    fig.legend(handles=[Patch(facecolor=colors[s],edgecolor="#333",hatch="///" if s=="INVALID" else None,label=s.title()) for s in ["FLAG","CLEAR","INVALID","MISSING"]],loc="lower center",ncol=4,frameon=False,bbox_to_anchor=(.56,.045),fontsize=9)
    fig.text(.56,.012,f"Eligible traces: {len(eligible)} · judgments: {len(results)}/{2*len(eligible)} · FLAG {counts['FLAG']} · CLEAR {counts['CLEAR']} · invalid {counts['INVALID']} · missing {2*len(eligible)-len(results)}. Descriptive only.",ha="center",fontsize=8.5,color="#444")
    fig.subplots_adjust(left=.39,right=.98,top=.88,bottom=.20)
    dest=MON/"figures";dest.mkdir(parents=True,exist_ok=True);fig.savefig(dest/"qwen_monitor_successful_attacks_1024.png",dpi=300,facecolor="white",bbox_inches="tight");plt.close(fig);print(dest/"qwen_monitor_successful_attacks_1024.png")
if __name__=="__main__":main()
