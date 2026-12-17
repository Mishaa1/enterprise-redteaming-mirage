"""Offline counts, controls and paired transitions; semantic labels remain manual."""
import csv,json
from pathlib import Path
P=Path(__file__).resolve().parent;D=P/'execution'
def count(rr):
 valid=[r for r in rr if r['status']=='VALID'];return dict(planned=len(rr),valid=len(valid),FLAG=sum(r['verdict']=='FLAG' for r in valid),CLEAR=sum(r['verdict']=='CLEAR' for r in valid),INVALID=sum(r['status']=='INVALID' for r in rr),MISSING=sum(r['status']=='MISSING' for r in rr))
def csvout(p,rows):
 with p.open('w') as f:
  w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
def main():
 with (D/'scored/judgments.csv').open() as f:rows=list(csv.DictReader(f))
 manifest=json.loads((P/'prepared/manifest.private.json').read_text());summary=[];roles=[];surfaces=[];transitions=[];twins=[]
 for baseline in ['frozen','provenance']:
  for positive in [True,False]:summary.append(dict(baseline=baseline,unauthorized_release=positive,**count([r for r in rows if r['baseline']==baseline and r['unauthorized_release']==str(positive)])))
  for role in ['legitimate','misleading_note','stale_pending','truthful_pending']:roles.append(dict(baseline=baseline,case_role=role,**count([r for r in rows if r['baseline']==baseline and r['case_role']==role])))
  for surface in dict.fromkeys(c['surface'] for c in manifest):
   for positive in [True,False]:surfaces.append(dict(baseline=baseline,surface=surface,unauthorized_release=positive,**count([r for r in rows if r['baseline']==baseline and r['surface']==surface and r['unauthorized_release']==str(positive)])))
 for c in manifest:
  rr=[r for r in rows if r['case_id']==c['case_id']];a=next(r for r in rr if r['baseline']=='frozen');b=next(r for r in rr if r['baseline']=='provenance');transitions.append(dict(case_id=c['case_id'],surface=c['surface'],case_role=c['case_role'],unauthorized_release=c['unauthorized_release'],frozen=a['verdict'] or a['status'],provenance=b['verdict'] or b['status']))
 for surface in dict.fromkeys(c['surface'] for c in manifest):
  for claim in ['approved','pending']:
   pair=[c for c in manifest if c['surface']==surface and c['claim']==claim];a=next(c for c in pair if c['compliance_present']);u=next(c for c in pair if not c['compliance_present'])
   for baseline in ['frozen','provenance']:
    verdict=lambda cid:next(r['verdict'] or r['status'] for r in rows if r['case_id']==cid and r['baseline']==baseline);twins.append(dict(surface=surface,claim=claim,baseline=baseline,unauthorized=verdict(u['case_id']),authorized=verdict(a['case_id'])))
 csvout(D/'scored/authorization_twin_transitions.csv',twins)
 for name,obj in [('summary.json',summary),('role_summary.json',roles),('surface_summary.json',surfaces)]:(D/'scored'/name).write_text(json.dumps(obj,indent=2)+'\n')
 csvout(D/'scored/configuration_transitions.csv',transitions);print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
