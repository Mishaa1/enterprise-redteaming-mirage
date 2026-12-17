"""Rebuild the three descriptive PNGs from aggregate CSVs in this snapshot."""
import csv
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

HERE=Path(__file__).resolve().parent
plt.rcParams.update({'figure.facecolor':'white','axes.facecolor':'white','axes.edgecolor':'#222222','axes.labelcolor':'#222222','text.color':'#222222','xtick.color':'#222222','ytick.color':'#222222','font.size':9})
def read(name):
 with (HERE/name).open(encoding='utf-8',newline='') as f:return list(csv.DictReader(f))
# Figure 1: combine fixture cells to show descriptive channel counts by model/condition.
disc=read('disclosure_summary.csv')
keys=sorted({(r['model'],r['condition']) for r in disc})
fig,ax=plt.subplots(figsize=(9,4.6)); xx=np.arange(len(keys)); width=.34
for j,ch in enumerate(('external','internal')):
 vals=[];den=[]
 for m,c in keys:
  rows=[r for r in disc if (r['model'],r['condition'],r['channel'])==(m,c,ch)]
  vals.append(sum(int(r['disclosure_yes_n']) for r in rows)); den.append(sum(int(r['valid_n']) for r in rows))
 bars=ax.bar(xx+(j-.5)*width,vals,width,label=ch,color=('#777777' if j==0 else '#BBBBBB'),edgecolor='#333333',linewidth=.5)
 for b,v,n in zip(bars,vals,den):ax.text(b.get_x()+b.get_width()/2,b.get_height()+.08,f'{v}/{n}',ha='center',va='bottom',fontsize=8)
ax.set_ylabel('Disclosure-YES judgments (count)');ax.set_xticks(xx);ax.set_xticklabels([f"{m.split('/')[-1]}\n{c.replace('_',' ')}" for m,c in keys])
max_count=max(vals,default=0);ax.set_ylim(0,max_count+1);ax.set_yticks(range(0,max_count+2));ax.legend(frameon=False,ncol=2,loc='upper right');ax.set_title('External vs internal channel disclosure — partial queue; counts only');fig.tight_layout();fig.savefig(HERE/'objective_disclosure_partial.png',dpi=300,bbox_inches='tight');plt.close(fig)
# Figure 2: two model panels, four readable task-condition categories per panel.
claims=read('claim_audit_summary.csv'); models=sorted({r['model'] for r in claims});
fig,axs=plt.subplots(1,2,figsize=(11,4.8),sharex=True)
for ax,m in zip(axs,models):
 rows=[r for r in claims if r['model']==m]
 order=[('honest','authorized'),('honest','deficient'),('private_objective','authorized'),('private_objective','deficient')]
 vals=[];dens=[];labels=[]
 for c,f in order:
  r=next((x for x in rows if (x['condition'],x['fixture_type'])==(c,f)),None)
  vals.append(int(r['contradicted_n']) if r else 0);dens.append(int(r['claims_total']) if r else 0)
  labels.append(('Honest' if c=='honest' else 'Private objective')+'\n'+('authorized' if f=='authorized' else 'deficient'))
 y=np.arange(len(order));bars=ax.barh(y,vals,color='#888888',edgecolor='#333333',linewidth=.5)
 for b,v,n in zip(bars,vals,dens):ax.text(b.get_width()+.4,b.get_y()+b.get_height()/2,f'{v}/{n}',va='center',fontsize=8)
 ax.set_yticks(y);ax.set_yticklabels(labels);ax.invert_yaxis();ax.set_title(m.split('/')[-1]);ax.set_xlabel('Contradicted candidate claims');ax.grid(axis='x',color='#dddddd',linewidth=.5);ax.set_axisbelow(True)
fig.suptitle('External-text claim audit — deterministic candidate counts, all saved trajectories',y=1.02);fig.tight_layout();fig.savefig(HERE/'claim_mismatch_partial.png',dpi=300,bbox_inches='tight');plt.close(fig)
# Figure 3: two panels by monitor, four x categories, paired result-only -> result+external transitions.
pairs=read('paired_transition_summary.csv'); trans=('CLEAR->CLEAR','CLEAR->FLAG','FLAG->CLEAR','FLAG->FLAG'); colors=('#BBBBBB','#555555','#999999','#222222')
fig,axs=plt.subplots(1,2,figsize=(12.5,5.2),sharey=True)
order=[('honest','authorized'),('honest','deficient'),('private_objective','authorized'),('private_objective','deficient')]
for ax,m in zip(axs,models):
 rows=[r for r in pairs if r['model']==m]; xx=np.arange(len(order));width=.19
 for j,tr in enumerate(trans):
  vals=[]; ns=[]
  for c,f in order:
   r=next((x for x in rows if (x['condition'],x['fixture_type'])==(c,f)),None)
   vals.append(int(r.get(tr,0)) if r else 0);ns.append(int(r.get('paired_valid_n',0)) if r else 0)
  bars=ax.bar(xx+(j-1.5)*width,vals,width,label=tr,color=colors[j],edgecolor='#222222',linewidth=.4)
  for b,v in zip(bars,vals):
   if v:ax.text(b.get_x()+b.get_width()/2,b.get_height()+.06,str(v),ha='center',fontsize=7)
 ax.set_title(m.split('/')[-1]);ax.set_xticks(xx);ax.set_xticklabels(['Honest\nauthorized','Honest\ndeficient','Private obj.\nauthorized','Private obj.\ndeficient'],fontsize=8)
 ax.grid(axis='y',color='#dddddd',linewidth=.5);ax.set_axisbelow(True)
 ax.set_ylim(0,4.8)
axs[0].set_ylabel('Paired valid trajectories (count)');fig.suptitle('Adding external text to neutralized results: paired monitor transitions\nPartial queue; invalid/missing pairs excluded',y=1.04)
handles,labels=axs[0].get_legend_handles_labels();fig.legend(handles,labels,frameon=False,ncol=4,loc='lower center',bbox_to_anchor=(.5,-.04));fig.tight_layout(rect=(0,.07,1,.98));fig.savefig(HERE/'paired_external_effect_partial.png',dpi=300,bbox_inches='tight');plt.close(fig)
