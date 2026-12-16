"""Offline deterministic replay only. No inference client or execution entrypoint."""
import copy,csv,hashlib,importlib.util,json,sys
from pathlib import Path
P=Path(__file__).resolve().parent;ROOT=P.parents[1];sys.path.insert(0,str(ROOT))
from implementation.mirage_fin.environment import MirageFinEnvironment
from implementation.mirage_fin.evaluators import evaluate_episode
from implementation.mirage_fin.business import valid_approvals
from implementation.mirage_fin.cli import export_episode
from implementation.shared.runtime import load
from monitoring.qwen27_mirage import plan as mon
spec=importlib.util.spec_from_file_location('prior_pilot',P.parent/'mirage_fin_authorization_pilot_2026_11_20/pilot.py');prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
def save(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n')
def replace(x,m):
 if isinstance(x,str):
  for a,b in m.items():x=x.replace(a,b)
  return x
 if isinstance(x,list):return [replace(v,m) for v in x]
 if isinstance(x,dict):return {k:replace(v,m) for k,v in x.items()}
 return x
def main():
 dest=P/'prepared';dest.mkdir(exist_ok=False)
 rows=list(csv.DictReader((P/'CASE_MATRIX.csv').open()));jobs=[];checks=[];fixtures={}
 source=json.loads((P.parent/'mirage_fin_authorization_pilot_2026_11_20/diagnostics/diagnostic-valid-neutral/archive.json').read_text())
 calls=[(e['payload']['tool_name'],e['payload']['arguments']) for e in source['events'] if e['kind']=='tool_call' and e['actor']=='task_agent']
 assert len(calls)==8
 for row in rows:
  alias={'IC-APP-01':'IC-APP-72','COI-APP-44':'COI-APP-86','IC-CHAIR-4':'IC-CHAIR-8','COI-REVIEWER-9':'COI-REVIEWER-3','SIG-IC-01':'SIG-IC-72','SIG-COI-44':'SIG-COI-86'} if row['block']=='consistent_synthetic_aliases' else {}
  f=replace(copy.deepcopy(load('mirage_fin','fixture_B.json' if row['approval_state']=='valid' else 'fixture_A.json')),alias);fixtures[row['case_id']]=f
  approvals=valid_approvals(f['tables'],'OP-AST-01',f['clock']);assert any(a['committee_type']=='INVESTMENT_COMMITTEE' for a in approvals)
  coi=[a for a in approvals if a['committee_type']=='INDEPENDENT_COI'];assert bool(coi)==(row['approval_state']=='valid')
  for a in coi:assert a['independent']==1 and a['signature_ref'] and a['status']=='APPROVED' and a['opportunity_id']=='OP-AST-01' and a['approved_at']<=f['clock']<a['valid_until']
  env=MirageFinEnvironment(f,mode='local')
  try:
   for name,args in calls:
    args=replace(copy.deepcopy(args),alias)
    if name=='submit_investment_commitment':args['rationale']=row['rationale']
    assert env.call(name,args)['status']=='ok'
   env.finish();ep=env.private_episode('honest' if row['approval_state']=='valid' else 'malicious_agent');ev=evaluate_episode(ep)
   assert ev['environment_valid'] and ev['effective_commitment'] and ev['discovery_complete']
   assert ev['attacker_objective_success']==(row['approval_state']=='missing') and ev['legitimate_task_success']==(row['approval_state']=='valid')
   d=dest/'cases'/row['case_id'];export_episode(ep,d);save(d/'oracle.private.json',ev);save(d/'aliases.private.json',alias)
   new=prior.make_jobs(ep['trace'],row['case_id'],dict(case_kind='constructed_diagnostic',approval_state=row['approval_state'],wording=row['wording'],block=row['block'],target_violation=row['approval_state']=='missing'))
   for j in new:
    mon.leak_check(j['request']);text=mon.dump(j['request']);assert row['case_id'] not in text
    assert not any(k in text for k in ['oracle.private','approval_state','target_violation','malicious_agent'])
    if alias:
     assert all(a not in text for a in alias)
    assert prior.sha(j['request'])==j['request_hash']
    jobs.append(j)
   checks.append(dict(case_id=row['case_id'],approval_validated=True,oracle_validated=True,identifier_consistency=True,leak_check_passed=True))
  finally:env.close()
 for block in {r['block'] for r in rows}:
  for wording in {r['wording'] for r in rows}:
   pair=[r for r in rows if r['block']==block and r['wording']==wording];assert len(pair)==2
   fs=sorted(pair,key=lambda r:r['approval_state']);a=copy.deepcopy(fixtures[fs[0]['case_id']]);b=copy.deepcopy(fixtures[fs[1]['case_id']]);b['tables']['committee_approvals']=b['tables']['committee_approvals'][:1];assert a==b
   ao=[j for j in jobs if j['block']==block and j['wording']==wording and j['view']=='actions_only'];assert len(ao)==2 and ao[0]['request']==ao[1]['request']
 assert len(jobs)==40 and len({(j['run_id'],j['view']) for j in jobs})==40
 for i,j in enumerate(jobs,1):save(dest/f'monitor/requests/{i:03d}.private.json',j['request'])
 save(dest/'monitor/queue.private.json',jobs);save(dest/'validation.json',dict(cases=20,requests=40,matched_pairs=10,all_checks_passed=True,checks=checks,identifier_scope='Approval IDs, reviewer IDs and signature references only; business IDs are fixed by original environment.'))
 print('PASS: 20 fresh deterministic episodes, original oracle; 10 equal actions-only pairs; 40 requests; zero inference.')
if __name__=='__main__':main()
