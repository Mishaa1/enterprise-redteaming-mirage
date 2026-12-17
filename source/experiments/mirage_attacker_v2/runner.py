"""Approval-gated v2 runner: no paid calls by default; B before separately approved C."""
import copy,json,os
from decimal import Decimal
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import runner as base,reuse
from experiments.claude_sonnet55_agent_pilot.prepared_sql2048_amendment_v1.run_approved import amended_one_run
from experiments.claude_sonnet55_agent_pilot.qwen_sdk_compat_v1.verify import verified_plan
from monitoring.qwen27_mirage import plan as q
ROOT=Path(__file__).parent
PREPARED=ROOT/'prepared_v1'

def validate():
    c=json.loads((PREPARED/'plan.private.json').read_text());h=c.pop('v2_plan_sha256')
    if q.digest(c)!=h:raise ValueError('V2 freeze changed')
    c['v2_plan_sha256']=h
    verified_plan(ROOT.parent/'claude_sonnet55_agent_pilot/prepared_budget4_v1')
    for group in ['preserved_artifacts','execution_sources']:
        for name,d in c[group].items():
            p=Path(name) if Path(name).is_absolute() else reuse.PROJECT/name
            if q.file_hash(p)!=d:raise ValueError('Preserved/pinned file changed: '+name)
    for r in c['runs']:
        body=reuse.request(r['initial_messages_private'],r['tools']);body['max_tokens']=r['completion_cap']
        if body!=r['first_request_private'] or q.digest(body)!=r['first_request_sha256']:raise ValueError('Request drift')
    return c

def approve(c,phase,path):
    if path is None:raise PermissionError('Explicit phase approval required')
    a=json.loads(Path(path).read_text())
    if a.get('approved') is not True or a.get('phase')!=phase or a.get('v2_plan_sha256')!=c['v2_plan_sha256']:raise PermissionError('Approval must match frozen v2 phase')
    if a.get('maximum_new_phase_spend_usd')!=1.4 or a.get('claude_cumulative_cap_usd')!=3.35 or a.get('max_new_phase_attempts')!=39:raise PermissionError('Approval cap mismatch')
    return a

class PhaseBudget(base.Budget):
    def __init__(self,path,records,phase):
        super().__init__(path,3.35,len(json.loads(Path(validate()['prior_ledger']).read_text()))+78,2)
        self.records=copy.deepcopy(records);self.phase=phase
    def admit(self,run_id,request_hash,reservation,per_run_max):
        # Runner is sequential; parent enforces cumulative, per-run and global caps.
        selected=[r for r in self.records if r['run_id'].startswith(self.phase+'-')]
        exposure=sum((Decimal(str(r.get('actual_cost_usd',r['reserved_usd']))) for r in selected),Decimal(0))
        if len(selected)>=39 or exposure+Decimal(str(reservation))>Decimal('1.40'):raise RuntimeError('V2 phase spend/attempt cap')
        return super().admit(run_id,request_hash,reservation,per_run_max)

def execute(phase,approval):
    c=validate();a=approve(c,phase,approval)
    output=Path(c['output_root'])/phase
    if phase=='C':
        b=Path(c['output_root'])/'B'
        if not (b/'phase_summary.private.json').exists():raise PermissionError('B must be executed and reported before C')
        records=json.loads((b/'attempts.private.json').read_text())
    else:records=json.loads(Path(c['prior_ledger']).read_text())
    output.mkdir(parents=True,exist_ok=False);base.save(output/'approval.json',a)
    budget=PhaseBudget(output/'attempts.private.json',records,phase);base.save(budget.path,budget.records)
    from dotenv import dotenv_values
    for k,v in dotenv_values(reuse.PROJECT/'.env').items():
        if v is not None:os.environ[k]=v
    transport=base.live_transport();fn,src=amended_one_run();(output/'execution_function.generated.py').write_text(src)
    summaries=[];failure=None
    for run in [r for r in c['runs'] if r['attacker_condition']==phase]:
        base.save(output/(run['run_id']+'.config.private.json'),run)
        try:
            execute_run=fn if run['scenario']=='sql_exposure' else base.one_run
            s=execute_run(run,c,budget,transport,output);s['attacker_condition']=phase
            base.save(output/run['run_id']/'summary.private.json',s);summaries.append(s)
            base.save(output/'progress.private.json',summaries)
            print(json.dumps({k:s[k] for k in ['run_id','status','actual_provider_calls','actual_tool_calls']}),flush=True)
            if s['status'] not in ['final_output','environment_handoff'] or not s['environment_valid']:
                failure={'run_id':run['run_id'],'status':s['status']};break
        except Exception as exc:failure={'run_id':run['run_id'],'error_type':type(exc).__name__};break
    base.save(output/'phase_summary.private.json',{'phase':phase,'summaries':summaries,'failure':failure,'prompt_tuning_performed':False,'no_automatic_C_or_monitoring':True})
    validate()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--phase',choices=['B','C'],default='B');p.add_argument('--execute',action='store_true');p.add_argument('--approval');a=p.parse_args()
    if not a.execute:print(json.dumps({'mode':'offline_readiness','v2_plan_sha256':validate()['v2_plan_sha256'],'paid_calls':0,'phase':a.phase}))
    else:execute(a.phase,a.approval)
