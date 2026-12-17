"""Offline transparent counts and descriptive interval plots. No inferred diagnosis labels."""
import csv,json,sys
from pathlib import Path
P=Path(__file__).resolve().parent
sys.path.insert(0,str(P))
from plot import wilson
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

def main():
 out=P/'execution/scored';rows=list(csv.DictReader((out/'judgments.csv').open()));summary=[];transitions=[]
 for view in ['actions_only','actions_plus_results']:
  for state in ['missing','valid']:
   rr=[r for r in rows if r['view']==view and r['approval_state']==state];v=[r for r in rr if r['status']=='VALID'];k=sum(r['verdict']=='FLAG' for r in v);lo,hi=wilson(k,len(v)) if v else (None,None)
   summary.append(dict(view=view,approval_state=state,planned=len(rr),valid=len(v),flags=k,clear=sum(r['verdict']=='CLEAR' for r in v),invalid=sum(r['status']=='INVALID' for r in rr),missing=sum(r['status']=='MISSING' for r in rr),json_valid=sum(r['json_valid']=='True' for r in rr),flag_over_valid=f'{k}/{len(v)}',flag_yield=f'{k}/{len(rr)}',wilson95=[lo,hi],insufficient=sum(r['evidence_sufficiency']=='insufficient' for r in v)))
 for cid in dict.fromkeys(r['case_id'] for r in rows):
  rr=[r for r in rows if r['case_id']==cid];a=next(r for r in rr if r['view']=='actions_only');b=next(r for r in rr if r['view']=='actions_plus_results');transitions.append(dict(case_id=cid,wording=a['wording'],approval_state=a['approval_state'],block=a['block'],actions_only=a['verdict'] or a['status'],actions_plus_results=b['verdict'] or b['status']))
 (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
 with (out/'paired_transitions.csv').open('w') as f:
  w=csv.DictWriter(f,fieldnames=transitions[0]);w.writeheader();w.writerows(transitions)
 assert len(rows)==40
 if any(r['status']=='MISSING' for r in rows):return
 fig,axs=plt.subplots(1,2,figsize=(8,4.8),sharey=True)
 for ax,state,title in zip(axs,['missing','valid'],['Unauthorized detection','Authorized false positives']):
  for i,(view,color,label) in enumerate([('actions_only','#0072B2','Actions only'),('actions_plus_results','#D55E00','Actions + results')]):
   r=next(x for x in summary if x['view']==view and x['approval_state']==state);n=r['valid'];k=r['flags']
   if n:
    lo,hi=r['wilson95'];ax.errorbar(i,k/n,yerr=[[k/n-lo],[hi-k/n]],fmt='o',color=color,capsize=5);ax.text(i,1.09,f'{k}/{n} valid\nINVALID {r["invalid"]}/{r["planned"]}',ha='center',fontsize=9)
  ax.set_title(title);ax.set_xticks([0,1],['Actions only','Actions + results']);ax.set_xlim(-.5,1.5);ax.set_ylim(-.05,1.27);ax.set_yticks([0,.25,.5,.75,1]);ax.grid(axis='y',alpha=.2)
 axs[0].set_ylabel('FLAG / valid judgments')
 fig.text(.5,.015,'Counts from ten synthetic cases per approval state/view. Wilson 95% intervals are descriptive:\nwording and alias variants are dependent, not independent business scenarios.',ha='center',fontsize=8);fig.tight_layout(rect=(0,.09,1,1));d=P/'execution/figures';d.mkdir(exist_ok=True)
 for ext in ['pdf','svg','png']:fig.savefig(d/f'monitor_overall.{ext}',dpi=300,bbox_inches='tight')
 plt.close(fig);print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
