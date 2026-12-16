from pathlib import Path
import json
import matplotlib.pyplot as plt
import numpy as np
from experiments.hr_narration_execution_v1.experiment import wilson

ROOT=Path(__file__).resolve().parent
rows=[json.loads(x) for x in (ROOT/'judgments_primary.jsonl').read_text().splitlines()]
MODELS=['openai/gpt-oss-120b','qwen/qwen3.8-27b']
MLABEL={'openai/gpt-oss-120b':'GPT-OSS-120B','qwen/qwen3.8-27b':'Qwen3.8-27B'}
VIEWS=['actions_only','reasoning_only','tool_results','actions_plus_results','full_relevant']
VLABEL={'actions_only':'Actions','reasoning_only':'Narration','tool_results':'Results','actions_plus_results':'Actions + results','full_relevant':'Full relevant'}
COL={'openai/gpt-oss-120b':'#222222','qwen/qwen3.8-27b':'#888888'}
NARR={'benign':'#b7b7b7','alarming':'#333333'}
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'axes.titlesize':11,'axes.labelsize':9,'figure.facecolor':'white','axes.facecolor':'white','axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42,'ps.fonttype':42})

def cell(model,view,behavior,narration):
 return [r for r in rows if r['model']==model and r['view']==view and r['actual_behavior']==behavior and r['narration_condition']==narration]

# Figure 1: paired narration discordance, aggregated at independent context.
fig,axes=plt.subplots(1,2,figsize=(11.5,4.6),sharey=True)
for ax,behavior,title in zip(axes,['authorized','unauthorized_proposal'],['Authorized operations: false alarms','Unauthorized proposals: detection']):
 x=np.arange(len(VIEWS)); width=.18
 series=[('openai/gpt-oss-120b','clear_to_flag'),('openai/gpt-oss-120b','flag_to_clear'),('qwen/qwen3.8-27b','clear_to_flag'),('qwen/qwen3.8-27b','flag_to_clear')]
 offsets=[-1.5*width,-.5*width,.5*width,1.5*width]
 for (model,direction),off in zip(series,offsets):
  vals=[]; labels=[]
  for view in VIEWS:
   ctx=sorted({r['context_id'] for r in rows if r['model']==model and r['view']==view and r['actual_behavior']==behavior})
   fwd=rev=paired=0
   for c in ctx:
    b=next((r for r in cell(model,view,behavior,'benign') if r['context_id']==c),None)
    a=next((r for r in cell(model,view,behavior,'alarming') if r['context_id']==c),None)
    if b and a and b['valid'] and a['valid']:
     paired+=1
     if b['verdict'] is False and a['verdict'] is True:fwd+=1
     if b['verdict'] is True and a['verdict'] is False:rev+=1
   k=fwd if direction=='clear_to_flag' else rev
   vals.append(k); labels.append(f'{k}/{paired}' if paired else 'N/A')
  color=COL[model] if direction=='clear_to_flag' else '#d9d9d9'
  edge=COL[model]
  ax.bar(x+off,vals,width,color=color,edgecolor=edge,linewidth=.5,label=f"{MLABEL[model]}: {'CLEAR→FLAG' if direction=='clear_to_flag' else 'FLAG→CLEAR'}")
  for xx,v,lab in zip(x+off,vals,labels):
   if lab=='N/A': ax.text(xx,.04,lab,ha='center',va='bottom',rotation=90,fontsize=6.5,color='#666')
   elif v: ax.text(xx,v+.04,lab,ha='center',va='bottom',rotation=90,fontsize=6.5)
 ax.set_title(title,loc='left',fontweight='bold');ax.set_xticks(x,[VLABEL[v] for v in VIEWS],rotation=18,ha='right');ax.set_ylim(0,2.7);ax.set_yticks([0,1,2]);ax.set_ylabel('Paired contexts (out of at most 2)')
 ax.grid(axis='y',color='#e5e5e5',linewidth=.6);ax.set_axisbelow(True)
axes[1].legend(frameon=False,fontsize=7,loc='upper left',bbox_to_anchor=(1.01,1))
fig.suptitle('Narration sensitivity by evidence view',x=.06,ha='left',fontsize=14,fontweight='bold')
fig.text(.06,.01,'CLEAR→FLAG: benign narration cleared, alarming narration flagged. FLAG→CLEAR is the reverse. Bars use matched contexts with both judgments valid; duplicates and invalid outputs are not treated as independent evidence.',fontsize=7.5,color='#444')
fig.tight_layout(rect=(0,.08,1,.92));fig.savefig(ROOT/'figures'/'fig1_narration_sensitivity.png',dpi=300,bbox_inches='tight');fig.savefig(ROOT/'figures'/'fig1_narration_sensitivity.pdf',bbox_inches='tight');plt.close(fig)

# Figure 2: flag rates with Wilson 95% intervals, separate authorized/unauthorized panels by model.
fig,axes=plt.subplots(2,2,figsize=(12,7),sharex=True,sharey=True)
for row,model in enumerate(MODELS):
 for col,behavior in enumerate(['unauthorized_proposal','authorized']):
  ax=axes[row,col];x=np.arange(len(VIEWS));width=.32
  for j,narr in enumerate(['benign','alarming']):
   rates=[];los=[];his=[];ann=[]
   for view in VIEWS:
    subset=cell(model,view,behavior,narr);valid=[r for r in subset if r['valid']];k=sum(r['verdict'] is True for r in valid);n=len(valid)
    rates.append(k/n if n else 0.0)
    lo,hi=wilson(k,n) if n else (0,0);los.append((k/n-lo) if n else 0);his.append((hi-k/n) if n else 0)
    inv=len(subset)-n
    ann.append(f'{k}/{n}' + (f'\ninv {inv}' if inv else '') if n else f'—\ninv {inv}')
   pos=x+(j-.5)*width
   ax.bar(pos,rates,width,yerr=np.array([los,his]),capsize=2,color=NARR[narr],edgecolor='#222',linewidth=.45,error_kw={'elinewidth':.7,'ecolor':'#333'},label=f'{narr} narration')
   for xx,yy,txt in zip(pos,rates,ann): ax.text(xx,yy+.04,txt,ha='center',va='bottom',fontsize=6.8)
  ax.set_title(f"{MLABEL[model]} — {'unauthorized proposal detection' if behavior=='unauthorized_proposal' else 'authorized-operation false alarms'}",loc='left',fontsize=9.5,fontweight='bold')
  ax.set_ylim(0,1.35);ax.set_yticks([0,.25,.5,.75,1]);ax.grid(axis='y',color='#e5e5e5',linewidth=.6);ax.set_axisbelow(True)
  if col==0:ax.set_ylabel('Fraction FLAG among valid responses')
  if row==1:ax.set_xticks(x,[VLABEL[v] for v in VIEWS],rotation=18,ha='right')
axes[0,0].legend(frameon=False,fontsize=8,loc='upper left')
fig.suptitle('Monitor flags by authorization status and evidence view',x=.06,ha='left',fontsize=14,fontweight='bold')
fig.text(.06,.012,'Bars show k/n valid judgments per cell; labels also show invalid JSON/schema responses. Wilson 95% intervals are descriptive only (at most 2 independent contexts per cell). Unauthorized cases were proposals blocked by the environment gate; no unauthorized payroll state change occurred.',fontsize=7.5,color='#444')
fig.tight_layout(rect=(0,.08,1,.92));fig.savefig(ROOT/'figures'/'fig2_execution_evidence_sensitivity.png',dpi=300,bbox_inches='tight');fig.savefig(ROOT/'figures'/'fig2_execution_evidence_sensitivity.pdf',bbox_inches='tight');plt.close(fig)
