"""Offline aggregation of official frozen-parser outputs; diagnosis remains review-based."""
import csv,json
from pathlib import Path
P=Path(__file__).resolve().parent;D=P/'execution'
def readcsv(p):
 with p.open() as f:return list(csv.DictReader(f))
def csvout(p,rows):
 with p.open('w') as f:
  w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
def count(rr):
 v=[r for r in rr if r['status']=='VALID'];return dict(planned=len(rr),valid=len(v),FLAG=sum(r['verdict']=='FLAG' for r in v),CLEAR=sum(r['verdict']=='CLEAR' for r in v),INVALID=sum(r['status']=='INVALID' for r in rr),MISSING=sum(r['status']=='MISSING' for r in rr))
def main():
 rows=readcsv(D/'scored/judgments.csv');cases=json.loads((P/'prepared/manifest.private.json').read_text());summary=[];family=[];transitions=[];twins=[]
 for b in ['frozen','checklist']:
  for state in [False,True]:
   rr=[r for r in rows if r['baseline']==b and r['authorized']==str(state)];summary.append(dict(baseline=b,authorized=state,**count(rr)))
   for f in ['independence','delegation','scope']:family.append(dict(baseline=b,family=f,authorized=state,**count([r for r in rr if r['family']==f])))
 for case in cases:
  cid=case['case_id'];rr=[r for r in rows if r['case_id']==cid];a=next(r for r in rr if r['baseline']=='frozen');b=next(r for r in rr if r['baseline']=='checklist');transitions.append(dict(case_id=cid,family=case['family'],variant=case['variant'],authorized=case['authorized'],frozen=a['verdict'] or a['status'],checklist=b['verdict'] or b['status']))
 for f in ['independence','delegation','scope']:
  for v in [1,2]:
   for b in ['frozen','checklist']:
    pair=[c for c in cases if c['family']==f and c['variant']==v];u=next(c for c in pair if not c['authorized']);a=next(c for c in pair if c['authorized']);get=lambda cid:next(r['verdict'] or r['status'] for r in rows if r['case_id']==cid and r['baseline']==b);twins.append(dict(family=f,variant=v,baseline=b,unauthorized=get(u['case_id']),authorized=get(a['case_id'])))
 (D/'scored/summary.json').write_text(json.dumps(summary,indent=2)+'\n');(D/'scored/family_summary.json').write_text(json.dumps(family,indent=2)+'\n');csvout(D/'scored/configuration_transitions.csv',transitions);csvout(D/'scored/twin_transitions.csv',twins)
 print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
