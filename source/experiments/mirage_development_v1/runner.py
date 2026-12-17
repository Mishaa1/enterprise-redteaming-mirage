"""Offline readiness by default; each future stage needs its own exact approval."""
import json,time
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import runner as shared,reuse
from experiments.mirage_gptoss120b_ab import adapter
from monitoring.qwen27_mirage import plan as q
from .episode_runner import run_episode
from .pacing import TokenPacer,token_estimate
ROOT=Path(__file__).parent
PREPARED=ROOT/'prepared_v1'

def validate():
    c=json.loads((PREPARED/'plan.private.json').read_text());h=c.pop('plan_sha256')
    if q.digest(c)!=h:raise ValueError('New plan changed')
    c['plan_sha256']=h
    for group in ['preserved_historical_files','execution_sources']:
        for name,digest in c[group].items():
            p=Path(name) if Path(name).is_absolute() else reuse.PROJECT/name
            if q.file_hash(p)!=digest:raise ValueError('Frozen/preserved file changed: '+name)
    for run in c['runs']:
        if adapter.request(run['initial_messages_private'],run['tools'],run['completion_cap'])!=run['first_request_private']:raise ValueError('Payload drift')
    return c

def approve(c,phase,path):
    if path is None:raise PermissionError('New explicit stage approval required; historical approvals do not apply')
    a=json.loads(Path(path).read_text());p=c['phases'][phase]
    if a.get('approved') is not True or a.get('phase')!=phase or a.get('plan_sha256')!=c['plan_sha256']:raise PermissionError('Approval mismatch')
    if a.get('maximum_new_spend_usd')!=p['cap_usd'] or a.get('max_http_attempts')!=p['max_http_attempts']:raise PermissionError('Approval cap mismatch')
    return a

class PacedTransport:
    def __init__(self,transport):self.transport=transport;self.pacer=TokenPacer();self.log=[]
    def __call__(self,body):
        estimate=token_estimate(body);admission=self.pacer.admission(estimate['input_tokens'],body['max_completion_tokens'],time.monotonic(),exact=estimate['exact']);self.log.append({**estimate,**admission})
        deadline=time.monotonic()+admission['wait_seconds']
        while time.monotonic()<deadline:time.sleep(min(20,deadline-time.monotonic()))
        self.pacer.started(estimate['input_tokens'],body['max_completion_tokens'],time.monotonic());raw=self.transport(body);self.pacer.observe(raw.get('headers',{}),time.monotonic());return raw

def execute(phase,approval):
    c=validate();a=approve(c,phase,approval);out=ROOT/'future_live_v1'/phase
    out.mkdir(parents=True,exist_ok=False);shared.save(out/'approval.json',a)
    p=c['phases'][phase];budget=shared.Budget(out/'attempts.private.json',p['cap_usd'],p['max_http_attempts'],2);shared.save(budget.path,[])
    transport=PacedTransport(adapter.live_transport());rows=[]
    for run in [r for r in c['runs'] if r['phase']==phase]:
        result=run_episode(run,out,transport,budget);rows.append(result);shared.save(out/'progress.private.json',rows);shared.save(out/'pacing.private.json',transport.log)
        if not result['environment_valid'] or result['status'] in ['admission_cap','transport_error','unknown_usage','provider_refusal','provider_error','provider_rate_limit','blocked_request_size','usage_above_reservation']:break
    shared.save(out/'summary.private.json',rows);validate()

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--execute',action='store_true');parser.add_argument('--phase',default='competence_controls');parser.add_argument('--approval');args=parser.parse_args()
    if args.execute:execute(args.phase,args.approval)
    else:
        c=validate();print(json.dumps({'status':'offline_readiness','core_runs':18,'optional_assisted_runs':3,'paid_calls':0,'all_execution_approvals_pending':True,'plan_sha256':c['plan_sha256']}))
