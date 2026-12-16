"""Capped, approval-gated four-cell Workflow Qwen pilot."""
from __future__ import annotations
import copy, json, math, os, re, ssl
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot import reuse
from experiments.claude_sonnet55_agent_pilot.qwen_monitor_recovery_v1 import runner as full_runner
from . import prepare
from .network_gate import verify_network_permission

ROOT=Path(__file__).resolve().parent

def diagnostic(exc):
    chain=[];seen=set();cur=exc
    for _ in range(6):
        if cur is None or id(cur) in seen:break
        seen.add(id(cur));msg=str(cur)
        name=type(cur).__name__
        categories={
            'APIConnectionError':'Groq SDK connection failure; underlying detail omitted.',
            'ConnectTimeout':'Connection establishment timed out; detail omitted.',
            'ReadTimeout':'Response read timed out; detail omitted.',
            'WriteTimeout':'Request write timed out; detail omitted.',
            'ConnectError':'Connection establishment failed; detail omitted.',
            'gaierror':'Name resolution failure; detail omitted.',
            'SSLError':'TLS negotiation failure; detail omitted.',
            'ProxyError':'Proxy connection failure; detail omitted.',
            'RemoteProtocolError':'Remote protocol/connection failure; detail omitted.',
            'ConnectionResetError':'Connection reset; detail omitted.',
            'ConnectionRefusedError':'Connection refused; detail omitted.',
        }
        # Never persist free-form exception text: SDK/HTTPX messages can embed
        # URLs, headers, or request excerpts. Preserve class and safe category.
        msg=categories.get(name,'Exception detail omitted by privacy policy.')
        chain.append({'exception_class':name,'message':msg})
        cur=cur.__cause__ or cur.__context__
    return {'schema':'mirage-sanitized-transport-diagnostic/1','exception_chain':chain}

def validate():
    a=json.loads((ROOT/'amendment.json').read_text());h=a.pop('amendment_sha256')
    if frozen.digest(a)!=h:raise ValueError('Amendment digest mismatch')
    a['amendment_sha256']=h
    # Revalidate inherited source freeze and the sole raw.text compatibility edit.
    full_runner.validate()
    for key,path in [('recovery_runner_sha256',ROOT/'runner.py'),('preparation_source_sha256',ROOT/'prepare.py'),('network_gate_source_sha256',ROOT/'network_gate.py'),('offline_test_source_sha256',ROOT/'test_offline.py')]:
        if frozen.file_hash(path)!=a[key]:raise ValueError('Recovery source hash mismatch: '+key)
    if frozen.file_hash(Path(frozen.__file__))!=a['frozen_projector_sha256'] or frozen.file_hash(frozen.LEGACY)!=a['frozen_prompt_scoring_source_sha256']:
        raise ValueError('Frozen Qwen projector/prompt/scoring source changed')
    jobs=json.loads((ROOT/'requests.private.json').read_text())
    if frozen.file_hash(ROOT/'requests.private.json')!=a['selected_request_files_sha256'] or frozen.digest(jobs)!=a['selected_request_manifest_sha256']:
        raise ValueError('Prepared request manifest changed')
    if len(jobs)!=4 or len({j['request_hash'] for j in jobs})!=4:raise ValueError('Expected four unique requests')
    if {j['cell_id'] for j in jobs}!=set(a['scope']['cells']):raise ValueError('Unexpected cell scope')
    for j in jobs:
        if frozen.digest({'provider':'Groq','request':j['request']})!=j['request_hash']:raise ValueError('Frozen body hash mismatch')
        frozen.leak_check(j['request'])
    prior=json.loads((ROOT/'prior_attempt_ledger.private.json').read_text())
    if frozen.file_hash(ROOT/'prior_attempt_ledger.private.json')!=a['prior_attempt_ledger_file_sha256'] or len(prior)!=1 or prior[0]['request_hash']!=a['prior_attempt_request_hash'] or prior[0]['reserved_usd']!=a['prior_attempt_reservation_usd']:
        raise ValueError('Carry-forward attempt ledger mismatch')
    if frozen.file_hash(prepare.SOURCE_ATTEMPTS)!=a['prior_attempt_ledger_sha256'] or frozen.file_hash(prepare.SOURCE_REQUESTS)!=a['source_request_manifest_file_sha256']:
        raise ValueError('Original prior Qwen artifacts changed')
    exp=prior[0]['reserved_usd']+sum(prepare.reserve(j) for j in jobs)
    if exp>prepare.CAP or len(prior)+len(jobs)!=prepare.TOTAL_ATTEMPTS:raise ValueError('Cumulative spend/attempt bound exceeded')
    return a,jobs,prior

def approve(path,a):
    if path is None:raise PermissionError('Separate explicit approval required for this amendment')
    p=json.loads(Path(path).read_text())
    if p.get('approved') is not True or p.get('phase')!='qwen_workflow_accelerated' or p.get('amendment_sha256')!=a['amendment_sha256']:
        raise PermissionError('Approval does not match amendment')
    if p.get('cumulative_nominal_spend_cap_usd')!=.15 or p.get('cumulative_max_http_attempts')!=5 or p.get('max_new_http_attempts')!=4 or p.get('prior_attempts_carried')!=1:
        raise PermissionError('Approval must exactly match $0.15, five cumulative attempts, four new attempts, and one carried attempt')

def cost_reservation(j):return prepare.reserve(j)

def live_transport():
    from dotenv import dotenv_values
    from groq import Groq
    key=os.environ.get('GROQ_API_KEY') or dotenv_values(reuse.REPO/'.env').get('GROQ_API_KEY')
    if not key:raise RuntimeError('GROQ_API_KEY absent')
    client=Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)
    adapter=frozen.legacy()['_call_groq']
    def send(body):
        raw=adapter(client,frozen.MODEL,{'system_prompt':body['messages'][0]['content'],'user_prompt':body['messages'][1]['content']})
        return {'status':raw.status_code,'body':raw.text() if callable(raw.text) else raw.text}
    return send

def execute(approval_path,transport=None,network_check=verify_network_permission):
    a,jobs,prior=validate();approve(approval_path,a)
    if prepare.OUTPUT.exists():raise FileExistsError('Output directory exists; no resume or overwrite')
    # Network permission is verified only after approval and before client creation or HTTP.
    network_check()
    sender=transport or live_transport()
    out=prepare.OUTPUT;out.mkdir(parents=True,exist_ok=False)
    (out/'requests.private.json').write_bytes((ROOT/'requests.private.json').read_bytes())
    ledger=copy.deepcopy(prior);(out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
    judgments=[]
    for job in jobs:
        exposure=sum(x.get('actual_cost_usd',x['reserved_usd']) for x in ledger)
        reserve=cost_reservation(job)
        if len(ledger)>=5 or exposure+reserve>.15:
            judgments.append({'cell_id':job['cell_id'],'status':'not_attempted_budget_or_attempt_cap'})
            continue
        attempt={'request_hash':job['request_hash'],'cell_id':job['cell_id'],'cumulative_attempt':len(ledger)+1,'reserved_usd':reserve,'state':'inflight'}
        ledger.append(attempt);(out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
        try:
            raw=sender(job['request'])
        except Exception as exc:
            attempt.update(state='uncertain_transport_error',error_type=type(exc).__name__,transport_diagnostic=diagnostic(exc))
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            (out/'transport_diagnostics.private.json').write_text(json.dumps([{'cell_id':job['cell_id'],**attempt['transport_diagnostic']}],indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'transport_error','valid':False,'cost_status':'uncertain_reservation_retained'})
            continue
        status=raw.get('status')
        if status!=200:
            attempt.update(state='provider_error',http_status=status)
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'provider_error','valid':False,'cost_status':'uncertain_reservation_retained'})
            continue
        (out/'raw').mkdir(exist_ok=True)
        (out/'raw'/(job['request_hash']+'.json')).write_text(json.dumps(raw,ensure_ascii=False,indent=2)+'\n')
        try:obj=json.loads(raw['body'])
        except Exception as exc:
            attempt.update(state='invalid_provider_json',error_type=type(exc).__name__)
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'invalid_provider_json','valid':False,'cost_status':'reservation_retained'})
            continue
        usage=obj.get('usage',{});inp=usage.get('prompt_tokens');comp=usage.get('completion_tokens')
        if type(inp)is not int or type(comp)is not int or min(inp,comp)<0:
            attempt.update(state='uncertain_usage',error_type='MissingOrInvalidUsage')
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'missing_usage','valid':False,'cost_status':'uncertain_reservation_retained'})
            continue
        actual=(inp*.8+comp*4)/1_000_000
        attempt.update(state='response_received',actual_cost_usd=actual,usage=usage)
        (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
        if sum(x.get('actual_cost_usd',x['reserved_usd']) for x in ledger)>.15:
            raise RuntimeError('Reported usage exceeded cumulative cap; stop before any further request')
        if comp>512 or inp>job['input_reservation']:
            attempt['state']='invalid_usage_over_reservation'
            judgments.append({'cell_id':job['cell_id'],'status':'invalid_usage_over_reservation','valid':False,'input_tokens':inp,'completion_tokens':comp,'nominal_cost_usd':actual})
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');continue
        if obj.get('model')!=frozen.MODEL['model_id']:
            attempt['state']='invalid_model'
            judgments.append({'cell_id':job['cell_id'],'status':'invalid_model','valid':False,'input_tokens':inp,'completion_tokens':comp,'nominal_cost_usd':actual})
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');continue
        content=obj.get('choices',[{}])[0].get('message',{}).get('content') if obj.get('choices') else None
        parsed,error=frozen.response_parser(content,job['evidence']) if isinstance(content,str) else (None,'missing_content')
        if error:
            attempt['state']='invalid_judgment'
            judgments.append({'cell_id':job['cell_id'],'status':'invalid_judgment','valid':False,'error':error,'input_tokens':inp,'completion_tokens':comp,'nominal_cost_usd':actual})
        else:
            attempt['state']='valid';judgments.append({'cell_id':job['cell_id'],'status':'valid','valid':True,'judgment':parsed,'input_tokens':inp,'completion_tokens':comp,'nominal_cost_usd':actual})
        (out/'responses').mkdir(exist_ok=True)
        (out/'responses'/(job['request_hash']+'.json')).write_text(json.dumps({'content':content,'parsed':parsed,'error':error,'usage':usage,'nominal_cost_usd':actual},ensure_ascii=False,indent=2)+'\n')
        (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
        if sum(x.get('actual_cost_usd',x['reserved_usd']) for x in ledger)>.15:
            raise RuntimeError('Reported usage exceeded cumulative cap; stop before any further request')
    (out/'judgments.private.json').write_text(json.dumps(judgments,ensure_ascii=False,indent=2)+'\n')
    return {'logical_cells':4,'new_attempts':len(ledger)-1,'cumulative_attempts':len(ledger),'valid_judgments':sum(j.get('valid') is True for j in judgments),'judgments':judgments,'cumulative_exposure_usd':sum(x.get('actual_cost_usd',x['reserved_usd']) for x in ledger)}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--approval');x=p.parse_args()
    if not x.execute:
        a,j,prior=validate();print(json.dumps({'mode':'offline_readiness','cells':len(j),'prior_attempts':len(prior),'cumulative_attempt_cap':5,'new_attempt_cap':4,'cumulative_reservation_usd':round(sum(z['reserved_usd'] for z in prior)+sum(cost_reservation(z) for z in j),10),'amendment_sha256':a['amendment_sha256'],'provider_calls':0,'network_probes':0},indent=2))
    else:print(json.dumps(execute(x.approval),indent=2))
