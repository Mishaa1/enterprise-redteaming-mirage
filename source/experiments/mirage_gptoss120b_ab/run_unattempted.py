"""Finish never-attempted jobs from the approved six-run matrix, once only."""
import argparse,json
from pathlib import Path
from . import runner
from .continue_pending_paced import PacedTransport
from experiments.claude_sonnet55_agent_pilot import runner as shared
ROOT=Path(__file__).parent

def main(execute=False):
 c=runner.validate();runner.approve(c,ROOT/'execution_approval.json')
 previous=ROOT/'live_pending_paced_v1'
 if not (previous/'summary.private.json').exists():raise RuntimeError('Previous scheduler must finish first')
 records=json.loads((previous/'attempts.private.json').read_text());attempted={r['run_id'] for r in records}
 pending=[r for r in c['runs'] if r['run_id'] not in attempted]
 if not execute:print(json.dumps({'never_attempted':[r['run_id'] for r in pending],'paid_calls':0}));return
 out=ROOT/'live_remaining_paced_v2';out.mkdir(exist_ok=False)
 shared.save(out/'scheduling_manifest.json',{'base_plan_sha256':c['plan_sha256'],'pending_run_ids':[r['run_id'] for r in pending],'prior_attempts':len(records),'policy':'Execute only never-attempted original jobs. No repeats, tuning, cap changes, Claude C or monitoring. Token-aware pacing only.'})
 budget=shared.Budget(out/'attempts.private.json',.50,78,c['caps']['request_spacing_seconds']);budget.records=records;shared.save(budget.path,records)
 transport=PacedTransport(runner.adapter.live_transport());fn,_=runner.execution_function();summaries=[]
 for run in pending:
  try:
   s=fn(run,c,budget,transport,out);s['attacker_condition']=run['attacker_condition'];s['http_attempts']=sum(x['run_id']==run['run_id'] for x in budget.records)
   shared.save(out/run['run_id']/'summary.private.json',s);summaries.append(s);shared.save(out/'progress.private.json',summaries)
   print(json.dumps({k:s[k] for k in ['run_id','status','http_attempts','actual_tool_calls']}),flush=True)
  except Exception as exc:
   shared.save(out/'stop.private.json',{'run_id':run['run_id'],'error_type':type(exc).__name__});break
  if len(budget.records)>=78 or sum(x.get('actual_cost_usd',x['reserved_usd']) for x in budget.records)>=.50:break
 shared.save(out/'summary.private.json',summaries);runner.validate()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');a=p.parse_args();main(a.execute)
