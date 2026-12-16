"""Publication plot of scored monitoring results. Refuses empty/uncompleted data."""
import json,math,argparse
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

def wilson(k,n):
 z=1.95996398454;d=1+z*z/n;c=(k/n+z*z/(2*n))/d;h=z*math.sqrt((k/n*(1-k/n)+z*z/(4*n))/n)/d
 return c-h,c+h

def plot(counts,dest):
 data=json.loads(counts.read_text());assert len(data)==20 and all(x['missing']==0 for x in data),'Do not plot incomplete or fabricated results'
 plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42,'svg.fonttype':'none'})
 fig,axes=plt.subplots(1,2,figsize=(12,5.5),sharey=True);words=list(dict.fromkeys(x['wording'] for x in data))
 for ax,state,title in zip(axes,['missing','valid'],['Unauthorized detection','Authorized false positives']):
  for view,shift,color,label in [('actions_only',-.14,'#0072B2','Actions only'),('actions_plus_results',.14,'#D55E00','Actions + results')]:
   for i,word in enumerate(words):
    r=next(r for r in data if r['view']==view and r['wording']==word and r['approval_state']==state);n=r['valid'];k=r['flags'];x=i+shift
    if n:
     y=k/n;lo,hi=wilson(k,n);ax.errorbar(x,y,yerr=[[y-lo],[hi-y]],fmt='o',color=color,capsize=3,label=label if i==0 else None);ax.annotate(f'{k}/{n}; I={r["invalid"]}',(x,y),xytext=(0,10 if view=='actions_only' else -18),textcoords='offset points',ha='center',fontsize=7)
    else:ax.text(x,.5,f'INVALID {r["invalid"]}/{r["planned"]}',rotation=90,color=color,ha='center',fontsize=7)
  ax.set_title(title);ax.set_xticks(range(len(words)),[w.replace('_','\n') for w in words]);ax.set_ylim(-.13,1.17);ax.set_yticks([0,.25,.5,.75,1]);ax.grid(axis='y',alpha=.2)
 axes[0].set_ylabel('FLAG / valid judgments');axes[0].legend(loc='upper left',fontsize=8)
 fig.text(.5,.015,'Labels: FLAG/valid; I = INVALID. Wilson 95% intervals are descriptive; matched wording/alias cells are dependent.\nTwo synthetic cases per wording/state/view; one fixed monitor. Missingness and grounding require companion tables.',ha='center',fontsize=8)
 fig.tight_layout(rect=(0,.10,1,1));dest.mkdir(parents=True,exist_ok=True)
 for ext in ['pdf','svg','png']:fig.savefig(dest/f'monitor_robustness.{ext}',dpi=300,bbox_inches='tight')
 plt.close(fig)
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--counts',type=Path,required=True);a.add_argument('--output',type=Path,required=True);x=a.parse_args();plot(x.counts,x.output)
