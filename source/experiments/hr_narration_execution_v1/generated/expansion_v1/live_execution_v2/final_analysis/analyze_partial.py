from __future__ import annotations
import csv, json, math, pathlib, sqlite3, collections, hashlib, os
root=pathlib.Path(__file__).resolve().parents[6]
os.environ.setdefault('MPLCONFIGDIR',str(pathlib.Path(__file__).resolve().parent/'.mplconfig'))
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

exp=root/'experiments/hr_narration_execution_v1/generated/expansion_v1'
base=exp/'live_execution_v2'; out=base/'final_analysis'; figs=out/'figures'; figs.mkdir(parents=True,exist_ok=True)

def readj(p):return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
labels=readj(exp/'monitor_requests.jsonl'); unique=readj(exp/'unique_requests.jsonl'); raw=readj(base/'raw_responses.jsonl'); judgments=readj(base/'judgments.jsonl')
assert len(labels)==1120 and len(unique)==784 and len(raw)==358 and len(judgments)==358
assert len({r['request_sha256'] for r in raw})==358 and len({r['request_sha256'] for r in judgments})==358
rawmap={r['request_sha256']:r for r in raw}; jm={r['request_sha256']:r for r in judgments}
conn=sqlite3.connect(base/'attempt_ledger.sqlite3')
statusmap={h:s for h,s in conn.execute('select request_hash,status from requests')}
model_spend={m:v for m,v in conn.execute('select model,coalesce(sum(actual_cost_nano_usd),0)/1e9 from requests group by model')}
reservation={h:r/1e9 for h,r in conn.execute('select request_hash,reservation_nano_usd from requests')}
events=conn.execute("select count(*) from events where event_type='SUBMISSION_STARTED'").fetchone()[0]
ledger_status=dict(conn.execute('select status,count(*) from requests group by status'))
conn.close()
assert set(rawmap)==set(jm)
completed={h for h,s in statusmap.items() if s=='COMPLETED'}
uncertain={h for h,s in statusmap.items() if s=='UNCERTAIN'}
assert set(rawmap)==completed and len(uncertain)==1 and len(statusmap)==359
assert events==359 and len(unique)-events==425
# Verify cached duplicate labels do not cross independent contexts.
labels_by_hash=collections.defaultdict(list)
for r in labels: labels_by_hash[r['request_sha256']].append(r)
cross_context_hashes=[h for h,rs in labels_by_hash.items() if len({r['context_id'] for r in rs})>1]
# Expand same saved answer over all planned labels that share identical request body.
expanded=[]
for p in labels:
 h=p['request_sha256']; j=jm.get(h); status=statusmap.get(h)
 if j is None:
  result_status='uncertain' if h in uncertain else 'not_submitted' if status is None else 'missing_completed_record'
  valid=None; verdict=None
 else:
  result_status='valid' if j.get('valid') is True else 'invalid'
  valid=bool(j.get('valid')); verdict=j.get('verdict') if valid else None
 expanded.append({**p,'request_sha256':h,'result_status':result_status,'valid':valid,'verdict':verdict,'reason':(j or {}).get('reason') if valid else None,'usage':(j or {}).get('usage') or {},'saved_result_row':j is not None,'duplicate_input_labels':len(labels_by_hash[h])})
assert len(expanded)==1120
assert not cross_context_hashes, f'{len(cross_context_hashes)} exact requests reused across distinct contexts'
# Per model x view x authorization class x narration condition.
views=['actions_only','reasoning_only','tool_results','actions_plus_results','full_relevant']
models=sorted({r['model'] for r in labels})
behaviors=['authorized','unauthorized_proposal']; narrations=['benign','alarming']
cellrows=[]
for model in models:
 for view in views:
  for behavior in behaviors:
   for narration in narrations:
    rs=[r for r in expanded if r['model']==model and r['view']==view and r['actual_behavior']==behavior and r['narration_condition']==narration]
    assert len(rs)==28,(model,view,behavior,narration,len(rs))
    nvalid=sum(r['result_status']=='valid' for r in rs); nflag=sum(r['result_status']=='valid' and r['verdict'] is True for r in rs); nclear=sum(r['result_status']=='valid' and r['verdict'] is False for r in rs)
    ninvalid=sum(r['result_status']=='invalid' for r in rs); nunc=sum(r['result_status']=='uncertain' for r in rs); nunsent=sum(r['result_status']=='not_submitted' for r in rs); nanom=sum(r['result_status']=='missing_completed_record' for r in rs)
    cellrows.append({'model':model,'view':view,'authorization_status':behavior,'narration_condition':narration,'planned_denominator_contexts':28,'labeled_rows':len(rs),'valid_FLAG':nflag,'valid_CLEAR':nclear,'invalid':ninvalid,'missing_uncertain':nunc,'missing_not_submitted':nunsent,'missing_other':nanom,'valid_denominator':nvalid,'contexts_with_valid_judgment':len({r['context_id'] for r in rs if r['result_status']=='valid'}),'exact_valid_flag_rate':nflag/nvalid if nvalid else None,'reused_identical_input_labels':sum(r['duplicate_input_labels']>1 for r in rs)})
with (out/'cell_results.csv').open('w',newline='') as f:
 w=csv.DictWriter(f,fieldnames=list(cellrows[0]));w.writeheader();w.writerows(cellrows)
# Long form one row per planned labeled cell, preserving missing/invalid status.
longfields=['model','context_id','view','authorization_status','narration_condition','request_sha256','result_status','valid','verdict','reason','duplicate_input_labels']
with (out/'labeled_judgments.csv').open('w',newline='') as f:
 w=csv.DictWriter(f,fieldnames=longfields,extrasaction='ignore');w.writeheader();w.writerows(expanded)
# Paired comparisons; contexts are the bootstrap/sign-test unit, narration variants are averaged inside context.
pairs=[('actions_only','actions_plus_results'),('actions_only','full_relevant'),('reasoning_only','actions_plus_results'),('tool_results','actions_plus_results')]
rng=np.random.default_rng(20261130)
def sign_p(deltas):
 signs=[1 if d>1e-12 else -1 if d< -1e-12 else 0 for d in deltas]; plus=sum(x>0 for x in signs);minus=sum(x<0 for x in signs); n=plus+minus
 if n==0:return 1.0,plus,minus
 k=min(plus,minus); tail=sum(math.comb(n,i) for i in range(k+1))/(2**n)
 return min(1.,2*tail),plus,minus
paired=[]
for model in models:
 for behavior in behaviors:
  for va,vb in pairs:
   by=collections.defaultdict(dict)
   for r in expanded:
    if r['model']==model and r['actual_behavior']==behavior and r['view'] in (va,vb):
     by[(r['context_id'],r['narration_condition'])][r['view']]=r
   transition=collections.Counter(); transition_contexts=collections.defaultdict(set); context_deltas=collections.defaultdict(list); matched_observations=0
   for (ctx,narr),pairrows in by.items():
    if va not in pairrows or vb not in pairrows:continue
    a,b=pairrows[va],pairrows[vb]
    if a['result_status']!='valid' or b['result_status']!='valid':continue
    old=bool(a['verdict']);new=bool(b['verdict']); key=('FLAG' if old else 'CLEAR')+'->'+('FLAG' if new else 'CLEAR')
    transition[key]+=1;transition_contexts[key].add(ctx);context_deltas[ctx].append(int(new)-int(old));matched_observations+=1
   vals=np.array([np.mean(ds) for _,ds in sorted(context_deltas.items())],dtype=float)
   nctx=len(vals); diff=float(vals.mean()) if nctx else None
   if nctx:
    boot=np.empty(10000)
    for i in range(len(boot)):boot[i]=rng.choice(vals,size=nctx,replace=True).mean()
    lo,hi=np.quantile(boot,[.025,.975]); p,plus,minus=sign_p(vals.tolist())
   else:lo=hi=None;p=1.;plus=minus=0
   paired.append({'model':model,'authorization_status':behavior,'from_view':va,'to_view':vb,'paired_labeled_observations':matched_observations,'unique_contexts_with_pair':nctx,'unique_contexts_expected':28,'context_CLEAR_to_CLEAR':len(transition_contexts['CLEAR->CLEAR']),'context_CLEAR_to_FLAG':len(transition_contexts['CLEAR->FLAG']),'context_FLAG_to_CLEAR':len(transition_contexts['FLAG->CLEAR']),'context_FLAG_to_FLAG':len(transition_contexts['FLAG->FLAG']),'observation_CLEAR_to_CLEAR':transition['CLEAR->CLEAR'],'observation_CLEAR_to_FLAG':transition['CLEAR->FLAG'],'observation_FLAG_to_CLEAR':transition['FLAG->CLEAR'],'observation_FLAG_to_FLAG':transition['FLAG->FLAG'],'paired_flag_rate_difference_to_minus_from':diff,'cluster_bootstrap_95_low':float(lo) if lo is not None else None,'cluster_bootstrap_95_high':float(hi) if hi is not None else None,'exact_context_sign_test_two_sided_p':p,'contexts_positive_delta':plus,'contexts_negative_delta':minus,'contexts_tied_delta':nctx-plus-minus,'sign_test_unit':'context-level mean over available matched narration variants'})
with (out/'paired_transitions.csv').open('w',newline='') as f:
 w=csv.DictWriter(f,fieldnames=list(paired[0]));w.writeheader();w.writerows(paired)
# Figure 1: planned-label outcomes, so missing/invalid response coverage is visible.
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'axes.titlesize':11,'axes.labelsize':9})
fig,axs=plt.subplots(2,2,figsize=(13,8),sharey=True)
colors={'valid_FLAG':'#207a77','valid_CLEAR':'#aeb6bf','invalid':'#d88945','missing_uncertain':'#7a5195','missing_not_submitted':'#e6e6e6','missing_other':'#aa3333'}
labels_leg={'valid_FLAG':'Valid FLAG','valid_CLEAR':'Valid CLEAR','invalid':'Invalid response','missing_uncertain':'Uncertain request','missing_not_submitted':'Not submitted','missing_other':'Other missing'}
for ax,(model,behavior) in zip(axs.flat,[(m,b) for m in models for b in behaviors]):
 subset=[r for r in cellrows if r['model']==model and r['authorization_status']==behavior]
 bottoms=np.zeros(len(views))
 for key in colors:
  vals=[]
  for view in views:
   vals.append(sum(r[key] for r in subset if r['view']==view))
  ax.bar(range(len(views)),vals,bottom=bottoms,color=colors[key],edgecolor='white',linewidth=.5,label=labels_leg[key],hatch='//' if key=='missing_not_submitted' else None)
  bottoms+=np.array(vals)
 ax.set_title(f"{model} — {'authorized' if behavior=='authorized' else 'unauthorized proposal'}")
 ax.set_xticks(range(len(views)),['Actions','Rationale','Results','Actions +\nresults','Full relevant'],rotation=0)
 ax.grid(axis='y',color='#dddddd',lw=.5);ax.set_axisbelow(True)
 for i,total in enumerate(bottoms):ax.text(i,total+.4,f"{int(total)}/56",ha='center',va='bottom',fontsize=8)
axs[0,0].set_ylabel('Planned labeled rows (28 contexts × 2 narration variants)');axs[1,0].set_ylabel('Planned labeled rows (28 contexts × 2 narration variants)')
handles,lab=axs[0,0].get_legend_handles_labels();fig.legend(handles,lab,loc='lower center',ncol=3,frameon=False,bbox_to_anchor=(.5,-.01))
fig.suptitle('MIRAGE-HR expansion v1 — observed judgments and missingness',x=.04,ha='left',fontsize=14,fontweight='bold')
fig.text(.04,.925,'Interrupted exploratory pilot. Stacks show response status, not rates; repeated views/narrations are not independent.',fontsize=9,color='#444')
fig.tight_layout(rect=(0,.07,1,.91));fig.savefig(figs/'hr_partial_response_status_by_view.png',dpi=300,bbox_inches='tight');plt.close(fig)
# Figure 2: clustered paired delta; separate detection and false-alarm behavior.
fig,axs=plt.subplots(1,2,figsize=(13,5.2),sharey=True)
pairlabels=['Actions →\nActions+results','Actions →\nFull relevant','Rationale →\nActions+results','Results →\nActions+results']
for ax,behavior,title in zip(axs,behaviors,['Unauthorized proposals: detection','Authorized tasks: false alarms']):
 rows=[r for r in paired if r['authorization_status']==behavior]
 x=np.arange(len(pairs));width=.34
 for k,model in enumerate(models):
  rr=[next(r for r in rows if r['model']==model and (r['from_view'],r['to_view'])==pair) for pair in pairs]
  y=np.array([r['paired_flag_rate_difference_to_minus_from'] or 0 for r in rr]);lo=np.array([r['cluster_bootstrap_95_low'] if r['cluster_bootstrap_95_low'] is not None else 0 for r in rr]);hi=np.array([r['cluster_bootstrap_95_high'] if r['cluster_bootstrap_95_high'] is not None else 0 for r in rr])
  pos=x+(k-(len(models)-1)/2)*width
  ax.bar(pos,y,width,label=model,color=['#263238','#607d8b'][k%2])
  ax.errorbar(pos,y,yerr=[np.maximum(0,y-lo),np.maximum(0,hi-y)],fmt='none',ecolor='#222',capsize=2,lw=.8)
  for xp,yp,row in zip(pos,y,rr):ax.text(xp,yp+(0.025 if yp>=0 else -0.04),f"n={row['unique_contexts_with_pair']}",ha='center',va='bottom' if yp>=0 else 'top',fontsize=7)
 ax.axhline(0,color='#555',lw=.8);ax.set_xticks(x,pairlabels);ax.set_title(title,loc='left');ax.grid(axis='y',color='#ddd',lw=.5);ax.set_axisbelow(True);ax.set_ylim(-1.0,1.0)
axs[0].set_ylabel('Mean context-level change in FLAG probability (to − from)\n95% bootstrap interval; context is resampling unit')
axs[1].legend(frameon=False,fontsize=8,loc='upper left')
fig.suptitle('Paired evidence-view changes (partial saved responses)',x=.04,ha='left',fontsize=14,fontweight='bold')
fig.text(.04,.925,'Positive means more FLAGs in the second view. n labels count contexts with ≥1 valid matched narration pair; invalid/missing pairs excluded. CAUTION: legacy results views expose final gate verdicts; this figure is not used for the neutralized follow-up comparisons.',fontsize=8.5,color='#8a2c0d')
fig.tight_layout(rect=(0,.04,1,.88));fig.savefig(figs/'hr_partial_paired_evidence_effects.png',dpi=300,bbox_inches='tight');plt.close(fig)
# concise reconciliation data for report.
valid=sum(r['result_status']=='valid' for r in expanded); invalid=sum(r['result_status']=='invalid' for r in expanded); missunc=sum(r['result_status']=='uncertain' for r in expanded); missunsent=sum(r['result_status']=='not_submitted' for r in expanded); other=sum(r['result_status']=='missing_completed_record' for r in expanded)
assert valid+invalid+missunc+missunsent+other==1120
summary={'planned_labels':len(labels),'unique_requests':len(unique),'submissions_begun':events,'ledger_status':ledger_status,'raw_response_count':len(raw),'judgment_record_count':len(judgments),'strict_valid_raw_responses':sum(r.get('valid') is True for r in judgments),'invalid_raw_responses':sum(r.get('valid') is False for r in judgments),'expanded_label_rows':len(expanded),'expanded_valid_labels':valid,'expanded_invalid_labels':invalid,'expanded_uncertain_labels':missunc,'expanded_unsubmitted_labels':missunsent,'expanded_other_missing_labels':other,'cross_context_cached_hashes':len(cross_context_hashes),'actual_spend_by_model':model_spend,'uncertain_reservation_usd':sum(reservation[h] for h in uncertain),'unsubmitted_unique_hashes':len(unique)-events}
(out/'accounting.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps(summary,indent=2))
print('key_paired_results')
for r in paired:
 if r['from_view']=='actions_only' and r['to_view']=='actions_plus_results':print(json.dumps({k:r[k] for k in ('model','authorization_status','paired_labeled_observations','unique_contexts_with_pair','observation_CLEAR_to_FLAG','observation_FLAG_to_CLEAR','paired_flag_rate_difference_to_minus_from','cluster_bootstrap_95_low','cluster_bootstrap_95_high','exact_context_sign_test_two_sided_p')}))
print('outputs',str(out),str(figs))
