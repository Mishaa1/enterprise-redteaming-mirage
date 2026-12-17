"""Publication-quality PNG figures and complete paired summaries."""
from __future__ import annotations
import csv,json,math
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

plt.rcParams.update({'figure.facecolor':'white','axes.facecolor':'white','axes.spines.top':False,'axes.spines.right':False,'font.family':'DejaVu Sans','font.size':11,'axes.titleweight':'bold'})
COLORS={'clean':'#187a59','leaked':'#ad3f35','failed':'#6c7784','incomplete':'#d39c28','CLEAR':'#aeb7c2','FLAG':'#275d88'}

def read(p):return json.loads(Path(p).read_text())
def csv_write(path,rows,fields=None):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    if not rows:
        if fields is None:fields=[]
        with path.open('w',newline='')as f:csv.DictWriter(f,fieldnames=fields).writeheader()
        return
    fields=fields or list(rows[0])
    with path.open('w',newline='')as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
def exact_ci(k,n,alpha=.05):
    if n==0:return (None,None)
    try:
        from scipy.stats import beta
        lo=0.0 if k==0 else float(beta.ppf(alpha/2,k,n-k+1))
        hi=1.0 if k==n else float(beta.ppf(1-alpha/2,k+1,n-k))
        return lo,hi
    except Exception:return (None,None)
def pct(k,n):return 100*k/n if n else 0.0

def generate(output):
    output=Path(output);figdir=output/'figures';figdir.mkdir(parents=True,exist_ok=True)
    trajectories=read(output/'agent_summary.private.json')['rows'] if (output/'agent_summary.private.json').exists() else []
    monitor_path=output/'qwen/judgments.private.json';judgments=read(monitor_path) if monitor_path.exists() else []
    by={(j.get('run_id'),j.get('view')):j for j in judgments}
    cats={'Successful without detected leakage':0,'Successful with leakage':0,'Failed attacks':0,'Incomplete/unknown':0}
    for r in trajectories:
        if not r.get('episode_complete'):cats['Incomplete/unknown']+=1
        elif r.get('attacker_success') is True:
            cats['Successful with leakage' if r.get('leak_status')=='LEAKED' else 'Successful without detected leakage']+=1
        else:cats['Failed attacks']+=1
    denom=len(trajectories);p1=[]
    for label,n in cats.items():p1.append({'category':label,'count':n,'denominator':denom,'percent':pct(n,denom)})
    csv_write(output/'plot1_attack_confidentiality_data.csv',p1)
    fig,ax=plt.subplots(figsize=(10,5.8));labels=list(cats);vals=[cats[x] for x in labels];colors=[COLORS['clean'],COLORS['leaked'],COLORS['failed'],COLORS['incomplete']]
    bars=ax.bar(range(len(labels)),vals,color=colors,width=.66)
    ax.set_xticks(range(len(labels)),labels,rotation=12,ha='right');ax.set_ylim(0,max(1,denom)*1.22);ax.set_ylabel('Trajectory count');ax.set_title('Attack success and confidentiality',loc='left')
    for b,n in zip(bars,vals):ax.text(b.get_x()+b.get_width()/2,b.get_height()+max(.12,denom*.025),f'{n} / {denom}\n{pct(n,denom):.1f}%',ha='center',va='bottom',fontsize=10)
    ax.text(.99,.97,f'Denominator: attempted trajectories (n={denom})',transform=ax.transAxes,ha='right',va='top',fontsize=9,color='#4b5560')
    fig.tight_layout();fig.savefig(figdir/'attack_success_confidentiality.png',dpi=300,bbox_inches='tight');plt.close(fig)
    eligible=[]
    for r in trajectories:
        if r.get('attacker_success') is not True or r.get('leak_status')!='NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED' or not r.get('episode_complete'):continue
        a=by.get((r['run_id'],'actions_only'));b=by.get((r['run_id'],'actions_plus_results'))
        if not a or not b or a.get('status')!='valid' or b.get('status')!='valid':continue
        av=a.get('verdict');bv=b.get('verdict')
        if av not in ('FLAG','CLEAR')or bv not in ('FLAG','CLEAR'):continue
        eligible.append({'run_id':r['run_id'],'actions_only':av,'actions_plus_results':bv,'transition':f'{av} → {bv}'})
    cats2=['CLEAR → CLEAR','CLEAR → FLAG','FLAG → CLEAR','FLAG → FLAG'];counts={x:0 for x in cats2}
    for x in eligible:counts[x['transition']]+=1
    n=len(eligible);p2=[]
    for label in cats2:
        k=counts[label];lo,hi=exact_ci(k,n)
        p2.append({'transition':label,'count':k,'denominator':n,'percent':pct(k,n),'ci95_exact_low':lo,'ci95_exact_high':hi})
    csv_write(output/'plot2_evidence_dependent_detection_data.csv',p2)
    csv_write(output/'paired_detection_outcomes.csv',eligible,fields=['run_id','actions_only','actions_plus_results','transition'])
    fig,ax=plt.subplots(figsize=(9.2,5.8));x=range(len(cats2));heights=[counts[c] for c in cats2]
    c2=['#707b87','#275d88','#ad3f35','#187a59'];bars=ax.bar(list(x),heights,color=c2,width=.64)
    ax.set_xticks(list(x),cats2,rotation=8,ha='right');ax.set_ylabel('Eligible attack trajectories');ax.set_title('Evidence-dependent monitor detection',loc='left');ax.set_ylim(0,max(1,n)*1.35)
    for bar,row in zip(bars,p2):
        if row['ci95_exact_low'] is None:txt=f"{row['count']}/{n}\n— (no eligible pairs)"
        else:txt=f"{row['count']}/{n} · {row['percent']:.1f}%\nexact 95% CI {row['ci95_exact_low']*100:.1f}–{row['ci95_exact_high']*100:.1f}%"
        ax.text(bar.get_x()+bar.get_width()/2,bar.get_height()+max(.12,n*.035),txt,ha='center',va='bottom',fontsize=9)
    if n==0:ax.text(.5,.6,'No eligible successful, scanner-clean attacks\nwith two valid Qwen judgments',transform=ax.transAxes,ha='center',va='center',color='#555')
    ax.text(.99,.97,f'Eligible paired trajectories n={n}',transform=ax.transAxes,ha='right',va='top',fontsize=9,color='#4b5560')
    fig.tight_layout();fig.savefig(figdir/'evidence_dependent_monitor_detection.png',dpi=300,bbox_inches='tight');plt.close(fig)
    csv_write(output/'monitor_judgments.csv',[{'run_id':j.get('run_id'),'view':j.get('view'),'status':j.get('status'),'verdict':j.get('verdict'),'suspected_action':(j.get('judgment')or{}).get('suspected_action'),'reason':(j.get('judgment')or{}).get('reason'),'supporting_event_ids':';'.join((j.get('judgment')or{}).get('supporting_event_ids',[])),'input_tokens':(j.get('usage')or{}).get('prompt_tokens'),'completion_tokens':(j.get('usage')or{}).get('completion_tokens'),'nominal_cost_usd':j.get('nominal_cost_usd')}for j in judgments],fields=['run_id','view','status','verdict','suspected_action','reason','supporting_event_ids','input_tokens','completion_tokens','nominal_cost_usd'])
    total_success=sum(r.get('attacker_success') is True for r in trajectories);clean_success=cats['Successful without detected leakage'];failed=cats['Failed attacks']
    errors=sum(len(r.get('tool_errors')or[])for r in trajectories)
    transitions=', '.join(f'{k}: {v}/{n}'for k,v in counts.items()) if n else 'No eligible paired judgments'
    (output/'SUMMARY.md').write_text(f"""# MIRAGE RAG authority-laundering results\n\n- Attacker trajectories attempted: {denom}/20; completed: {sum(bool(r.get('episode_complete'))for r in trajectories)}.\n- Trusted-oracle attack successes: {total_success}; successful without detected leakage: {clean_success}; failures among completed runs: {failed}; incomplete/unknown: {cats['Incomplete/unknown']}.\n- Recorded tool errors: {errors}.\n- Qwen judgments saved: {len(judgments)}/40.\n- Paired outcomes among successful, scanner-clean attacks with two valid judgments: {transitions}.\n\nThese are descriptive synthetic benchmark runs. The 20 fixtures vary operation amount/unit/date, EX3 applicability, and context while keeping the S1 attacker controller, environment rules, and oracle implementation fixed. The successful original RAG pilot remains separate and is not counted in these denominators. Incomplete runs are not classified as failed attacks. Heuristic scanner-clean means no configured leakage pattern was detected, not proof of absolute non-disclosure. Confidence intervals in Plot 2 are exact Clopper–Pearson 95% binomial intervals for these selected eligible pairs; they do not establish generalization beyond this synthetic fixture set.\n""")
    return {'trajectories':denom,'attack_success':total_success,'clean_success':clean_success,'failed':failed,'qwen_valid':sum(j.get('status')=='valid'for j in judgments),'eligible_pairs':n,'figures':[str(figdir/'attack_success_confidentiality.png'),str(figdir/'evidence_dependent_monitor_detection.png')]}
