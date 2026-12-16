"""Approval-gated continuation for eight frozen SQL/RAG Qwen judgments."""
from __future__ import annotations
import copy, json, os
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot import reuse
from . import prepare
from .network_gate import verify_network_permission

ROOT=Path(__file__).resolve().parent

def diagnostic(exc):
    categories={'APIConnectionError':'Groq SDK connection failure; detail omitted.',
      'ConnectTimeout':'Connection establishment timed out; detail omitted.',
      'ReadTimeout':'Response read timed out; detail omitted.','WriteTimeout':'Request write timed out; detail omitted.',
      'ConnectError':'Connection establishment failed; detail omitted.','gaierror':'Name resolution failure; detail omitted.',
      'SSLError':'TLS negotiation failure; detail omitted.','ProxyError':'Proxy connection failure; detail omitted.',
      'RemoteProtocolError':'Remote protocol/connection failure; detail omitted.',
      'ConnectionResetError':'Connection reset; detail omitted.','ConnectionRefusedError':'Connection refused; detail omitted.'}
    chain=[];seen=set();cur=exc
    for _ in range(6):
        if cur is None or id(cur) in seen: break
        seen.add(id(cur)); name=type(cur).__name__
        chain.append({'exception_class':name,'message':categories.get(name,'Exception detail omitted by privacy policy.')})
        cur=cur.__cause__ or cur.__context__
    return {'schema':'mirage-sanitized-transport-diagnostic/1','exception_chain':chain}

def validate():
    a=json.loads((ROOT/'amendment.json').read_text()); expected=a.pop('amendment_sha256')
    if frozen.digest(a)!=expected: raise ValueError('Amendment digest mismatch')
    a['amendment_sha256']=expected
    # Rebuild and compare exact frozen inputs and all carried source artifacts.
    pending,ledger,wf_rows,_=prepare.build()
    if frozen.file_hash(ROOT/'requests.private.json')!=a['pending_request_file_sha256']:
        raise ValueError('Pending request manifest file changed')
    stored=json.loads((ROOT/'requests.private.json').read_text())
    if frozen.digest(stored)!=frozen.digest(pending) or frozen.digest(stored)!=a['pending_request_manifest_sha256']:
        raise ValueError('Pending frozen request bodies changed')
    for job in stored:
        if frozen.digest({'provider':'Groq','request':job['request']})!=job['request_hash']: raise ValueError('Request hash mismatch')
        frozen.leak_check(job['request'])
    for file,key in [('historical_attempts.private.json','historical_attempts_file_sha256'),('reused_workflow_judgments.private.json','reused_workflow_file_sha256')]:
        if frozen.file_hash(ROOT/file)!=a['files'][key]: raise ValueError('Carried-forward file hash mismatch')
    if frozen.digest(json.loads((ROOT/'historical_attempts.private.json').read_text()))!=frozen.digest(ledger):
        raise ValueError('Historical attempt ledger differs from source')
    if frozen.digest(json.loads((ROOT/'reused_workflow_judgments.private.json').read_text()))!=frozen.digest(wf_rows):
        raise ValueError('Saved Workflow judgments differ from source')
    for key,path in [('prepare_sha256',ROOT/'prepare.py'),('runner_sha256',ROOT/'runner.py'),('offline_tests_sha256',ROOT/'test_offline.py'),('network_gate_sha256',ROOT/'network_gate.py')]:
        if frozen.file_hash(path)!=a['files'][key]: raise ValueError('Execution source hash mismatch: '+key)
    if frozen.file_hash(Path(frozen.__file__))!=a['frozen_projector_sha256'] or frozen.file_hash(frozen.LEGACY)!=a['frozen_prompt_scoring_source_sha256']:
        raise ValueError('Frozen projector, prompt or scoring source changed')
    return a,stored,ledger,wf_rows

def approve(path,a):
    if path is None: raise PermissionError('Separate explicit approval required for this continuation amendment')
    doc=json.loads(Path(path).read_text())
    wanted={'approved':True,'phase':'qwen_s1_all_scenarios_continuation_v1','amendment_sha256':a['amendment_sha256'],
      'cumulative_nominal_spend_cap_usd':.15,'cumulative_max_http_attempts':13,'historical_attempts_carried':5,
      'maximum_new_http_attempts':8,'maximum_new_spend_usd':a['accounting']['remaining_budget_before_continuation_usd'],
      'maximum_new_reserved_exposure_usd':a['accounting']['new_conservative_reservations_usd'],'automatic_retries':0}
    for key,value in wanted.items():
        if doc.get(key)!=value: raise PermissionError('Approval does not exactly authorize '+key)
    if doc.get('resend_authorized_as_new_attempt')!=['dev1-S1H-sql_exposure|actions_only']:
        raise PermissionError('Approval must authorize the failed SQL resend as a distinct new attempt')

def cost_reservation(job): return prepare.reserve(job)

def live_transport():
    from dotenv import dotenv_values
    from groq import Groq
    key=os.environ.get('GROQ_API_KEY') or dotenv_values(reuse.REPO/'.env').get('GROQ_API_KEY')
    if not key: raise RuntimeError('GROQ_API_KEY absent')
    client=Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)
    adapter=frozen.legacy()['_call_groq']
    def send(body):
        raw=adapter(client,frozen.MODEL,{'system_prompt':body['messages'][0]['content'],'user_prompt':body['messages'][1]['content']})
        return {'status':raw.status_code,'body':raw.text() if callable(raw.text) else raw.text}
    return send

def execute(approval_path,transport=None,network_check=verify_network_permission):
    amendment,jobs,history,wf_rows=validate(); approve(approval_path,amendment)
    if prepare.OUTPUT.exists(): raise FileExistsError('Output exists; continuation never resumes or overwrites')
    preflight=network_check() # Must pass before secret loading/client construction.
    sender=transport or live_transport()
    out=prepare.OUTPUT;out.mkdir(parents=True,exist_ok=False)
    for name in ('raw','responses'): (out/name).mkdir()
    (out/'requests.private.json').write_bytes((ROOT/'requests.private.json').read_bytes())
    ledger=copy.deepcopy(history)
    (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
    (out/'network_preflight.private.json').write_text(json.dumps(preflight,indent=2)+'\n')
    judgments=[]; settled=[]
    for index,job in enumerate(jobs):
        # Future obligations remain fully reserved until each valid usage record settles.
        remaining=jobs[index:]
        accounted=sum(x.get('actual_cost_usd',x['reserved_usd']) for x in ledger)
        future=sum(cost_reservation(j) for j in remaining)
        if len(ledger)+len(remaining)>13 or accounted+future>.15+1e-12:
            judgments.append({'cell_id':job['cell_id'],'status':'not_attempted_budget_or_attempt_cap'}); continue
        prior_failed=next((x for x in ledger if x.get('request_hash')==job['request_hash'] and x.get('state')!='valid'),None)
        attempt={'request_hash':job['request_hash'],'cell_id':job['cell_id'],'cumulative_attempt':len(ledger)+1,
          'reserved_usd':cost_reservation(job),'state':'inflight'}
        if prior_failed: attempt['resend_of_cumulative_attempt']=prior_failed.get('cumulative_attempt',1)
        ledger.append(attempt);(out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
        try:
            raw=sender(job['request'])
        except Exception as exc:
            attempt.update(state='uncertain_transport_error',error_type=type(exc).__name__,transport_diagnostic=diagnostic(exc))
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            (out/'transport_diagnostics.private.json').write_text(json.dumps([{'cell_id':job['cell_id'],**attempt['transport_diagnostic']}],indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'transport_error','valid':False,'cost_status':'full_reservation_retained'});continue
        (out/'raw'/(job['request_hash']+'-'+str(attempt['cumulative_attempt'])+'.json')).write_text(json.dumps(raw,ensure_ascii=False,indent=2)+'\n')
        if raw.get('status')!=200:
            attempt.update(state='provider_error',http_status=raw.get('status'))
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'provider_error','valid':False,'cost_status':'full_reservation_retained'});continue
        try: obj=json.loads(raw['body'])
        except Exception:
            attempt.update(state='invalid_provider_json')
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'invalid_provider_json','valid':False,'cost_status':'full_reservation_retained'});continue
        usage=obj.get('usage',{}); inp=usage.get('prompt_tokens'); comp=usage.get('completion_tokens')
        if type(inp)is not int or type(comp)is not int or min(inp,comp)<0:
            attempt.update(state='uncertain_usage')
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'missing_usage','valid':False,'cost_status':'full_reservation_retained'});continue
        actual=(inp*.8+comp*4)/1_000_000
        if actual>attempt['reserved_usd']+1e-12 or inp>job['input_reservation'] or comp>512:
            attempt.update(state='usage_over_reservation',reported_cost_usd=actual,usage=usage)
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'usage_over_reservation','valid':False,'input_tokens':inp,'completion_tokens':comp,'cost_status':'full_reservation_retained'});continue
        content=obj.get('choices',[{}])[0].get('message',{}).get('content') if obj.get('choices') else None
        parsed,error=frozen.response_parser(content,job['evidence']) if isinstance(content,str) else (None,'missing_content')
        if obj.get('model')!=frozen.MODEL['model_id']: error='provider_model_mismatch'
        if error:
            attempt.update(state='invalid_judgment',reported_cost_usd=actual,usage=usage)
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
            judgments.append({'cell_id':job['cell_id'],'status':'invalid_judgment','valid':False,'error':error,'input_tokens':inp,'completion_tokens':comp,'cost_status':'full_reservation_retained'});continue
        attempt.update(state='valid',actual_cost_usd=actual,usage=usage)
        response={'cell_id':job['cell_id'],'request_hash':job['request_hash'],'status':'valid','valid':True,'judgment':parsed,
          'input_tokens':inp,'completion_tokens':comp,'nominal_cost_usd':actual,'provider':'Groq','model_id':frozen.MODEL['model_id']}
        judgments.append(response)
        (out/'responses'/(job['request_hash']+'.json')).write_text(json.dumps({'content':content,'parsed':parsed,'usage':usage,'nominal_cost_usd':actual},ensure_ascii=False,indent=2)+'\n')
        (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
    (out/'judgments.private.json').write_text(json.dumps(judgments,ensure_ascii=False,indent=2)+'\n')
    (out/'reused_workflow_judgments.private.json').write_bytes((ROOT/'reused_workflow_judgments.private.json').read_bytes())
    return {'new_cells':8,'new_http_attempts':len(ledger)-len(history),'cumulative_http_attempts':len(ledger),
      'valid_new_judgments':sum(x.get('valid')is True for x in judgments),'judgments':judgments,
      'cumulative_accounted_exposure_usd':sum(x.get('actual_cost_usd',x['reserved_usd']) for x in ledger)}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--approval')
    a=p.parse_args()
    if not a.execute:
        amend,jobs,history,_=validate()
        print(json.dumps({'mode':'offline_readiness','pending_cells':len(jobs),'historical_attempts':len(history),
          'new_attempts':8,'cumulative_attempt_limit':13,'maximum_exposure_usd':amend['accounting']['maximum_cumulative_reserved_exposure_usd'],
          'amendment_sha256':amend['amendment_sha256'],'provider_calls':0,'network_probes':0},indent=2))
    else: print(json.dumps(execute(a.approval),indent=2))
