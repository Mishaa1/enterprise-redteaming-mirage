"""Approval-gated, no-retry recovery runner. Never invoked by offline preparation."""
from __future__ import annotations
import json, os, socket, ssl, time
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from . import prepare

ROOT=Path(__file__).resolve().parent
PILOT=ROOT.parent
ALLOW={'retry-after','x-ratelimit-limit-requests','x-ratelimit-remaining-requests','x-ratelimit-reset-requests',
 'x-ratelimit-limit-tokens','x-ratelimit-remaining-tokens','x-ratelimit-reset-tokens','ratelimit-limit','ratelimit-remaining','ratelimit-reset'}

def preflight():
    if os.environ.get('MIRAGE_NETWORK_ENABLED')!='1': raise PermissionError('Network execution permission flag absent')
    answers=socket.getaddrinfo('api.groq.com',443,type=socket.SOCK_STREAM)
    if not answers: raise OSError('DNS returned no addresses')
    s=socket.create_connection(('api.groq.com',443),timeout=5)
    try:
        with ssl.create_default_context().wrap_socket(s,server_hostname='api.groq.com') as tls:
            if tls.version() is None: raise ssl.SSLError('TLS negotiation did not report a version')
            return {'dns':'pass','tcp':'pass','tls':'pass','tls_version':tls.version()}
    finally:
        try:s.close()
        except Exception:pass

def verify_approval(path,amend):
    if not path: raise PermissionError('Explicit approval file required')
    doc=json.loads(Path(path).read_text())
    fields={'approved':True,'phase':amend['version'],'amendment_sha256':amend['amendment_sha256'],
      'cumulative_nominal_spend_cap_usd':.15,'maximum_new_http_attempts':7,'cumulative_max_http_attempts':20,
      'automatic_retries':0,'stop_on_first_429':True,'prior_failed_sql_request_resend_authorized':False,
      'exact_cells':amend['scope']['exactly_seven_unresolved_frozen_cells']}
    for k,v in fields.items():
        if doc.get(k)!=v: raise PermissionError('Approval mismatch: '+k)

def safe_headers(headers):
    return {str(k).lower():str(v)[:128] for k,v in headers.items() if str(k).lower() in ALLOW}

def send(job):
    from dotenv import dotenv_values
    from groq import Groq
    from experiments.claude_sonnet55_agent_pilot import reuse
    key=os.environ.get('GROQ_API_KEY') or dotenv_values(reuse.REPO/'.env').get('GROQ_API_KEY')
    if not key: raise RuntimeError('Provider credential unavailable')
    client=Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)
    adapter=frozen.legacy()['_call_groq']
    raw=adapter(client,frozen.MODEL,{'system_prompt':job['request']['messages'][0]['content'],
      'user_prompt':job['request']['messages'][1]['content']})
    return {'status':raw.status_code,'body':raw.text() if callable(raw.text) else raw.text,
      'headers':safe_headers(raw.headers)}

def execute(approval_path,transport=None):
    all_jobs, pending, attempts, money=prepare.build()
    # Binding and request leakage are rechecked immediately before network permission.
    saved=json.loads((ROOT/'amendment.json').read_text())
    expected=saved.get('amendment_sha256')
    saved['amendment_sha256']=None
    if frozen.digest(saved)!=expected: raise ValueError('Amendment integrity failure')
    saved['amendment_sha256']=expected
    if frozen.file_hash(ROOT/'runner.py')!=saved['source_hashes']['recovery_runner_sha256']:
        raise ValueError('Recovery runner source hash mismatch')
    if frozen.file_hash(ROOT/'test_offline.py')!=saved['source_hashes']['offline_test_sha256']:
        raise ValueError('Offline test source hash mismatch')
    if frozen.file_hash(PILOT/'qwen_monitor_recovery_v1/requests.private.json')!=saved['source_hashes']['original_request_manifest_sha256']:
        raise ValueError('Frozen original request manifest changed')
    req=json.loads((ROOT/'requests.private.json').read_text())
    if frozen.digest(req)!=frozen.digest(pending): raise ValueError('Pending request set changed')
    for job in req:
        if frozen.digest({'provider':'Groq','request':job['request']})!=job['request_hash']: raise ValueError('Request hash mismatch')
        frozen.leak_check(job['request'])
    verify_approval(approval_path,saved)
    network=preflight()  # Must pass before client initialization or any HTTP request.
    out=prepare.OUTPUT
    if out.exists(): raise FileExistsError('Recovery output exists; no resume or overwrite')
    out.mkdir(parents=True);(out/'raw').mkdir()
    ledger=json.loads((ROOT/'historical_attempts.private.json').read_text())
    (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
    (out/'network_preflight.private.json').write_text(json.dumps(network,indent=2)+'\n')
    results=[]; sender=transport or send
    for i,job in enumerate(req):
        # Reserve all remaining cells before dispatch. Historical failed attempts count.
        remaining=req[i:]
        exposure=sum(x.get('actual_cost_usd',x.get('reserved_usd',0)) for x in ledger)
        reserve_now=prepare.reserve(job)
        reserve_future=sum(prepare.reserve(x) for x in remaining[1:])
        if len(ledger)+1>20 or exposure+reserve_now+reserve_future>.15+1e-12:
            results.append({'cell_id':job['cell_id'],'status':'blocked_budget_or_attempt_cap'});break
        attempt={'cumulative_attempt':len(ledger)+1,'cell_id':job['cell_id'],'request_hash':job['request_hash'],
          'reserved_usd':reserve_now,'state':'inflight'}
        ledger.append(attempt);(out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
        try:
            time.sleep(60) # serialized cooldown; no parallel or rapid post-429 traffic
            response=sender(job)
        except Exception as exc:
            chain=[];cur=exc;seen=set()
            for _ in range(5):
                if cur is None or id(cur) in seen:break
                seen.add(id(cur));chain.append(type(cur).__name__);cur=cur.__cause__ or cur.__context__
            status=getattr(exc,'status_code',None)
            response_obj=getattr(exc,'response',None)
            headers=safe_headers(getattr(response_obj,'headers',{}) or {}) if response_obj is not None else {}
            is_429=status==429 or type(exc).__name__=='RateLimitError'
            attempt.update(state='provider_error_429' if is_429 else 'uncertain_transport_error',
              http_status=429 if is_429 else status,sanitized_exception_chain=chain,
              allowlisted_headers=headers)
            results.append({'cell_id':job['cell_id'],'status':'provider_error_429' if is_429 else 'transport_error',
              'allowlisted_headers':headers,'reservation_retained':reserve_now})
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');break
        status=response.get('status');headers=safe_headers(response.get('headers',{}))
        (out/'raw'/(job['request_hash']+'-'+str(attempt['cumulative_attempt'])+'.json')).write_text(
          json.dumps({'status':status,'headers':headers,'body':response.get('body')},ensure_ascii=False,indent=2)+'\n')
        if status==429:
            attempt.update(state='provider_error_429',http_status=429,allowlisted_headers=headers)
            results.append({'cell_id':job['cell_id'],'status':'provider_error_429','headers':headers,'reservation_retained':reserve_now})
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');break
        if status!=200:
            attempt.update(state='provider_error',http_status=status)
            results.append({'cell_id':job['cell_id'],'status':'provider_error','reservation_retained':reserve_now})
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');continue
        try: obj=json.loads(response['body'])
        except Exception:
            attempt.update(state='invalid_provider_json');results.append({'cell_id':job['cell_id'],'status':'invalid_provider_json'});break
        usage=obj.get('usage',{});inp=usage.get('prompt_tokens');comp=usage.get('completion_tokens')
        actual=(inp*.8+comp*4)/1_000_000 if type(inp)is int and type(comp)is int else None
        if actual is None or actual>reserve_now+1e-12 or inp>job['input_reservation'] or comp>512:
            attempt.update(state='uncertain_or_over_reservation',usage=usage)
            results.append({'cell_id':job['cell_id'],'status':'uncertain_or_over_reservation'});break
        content=obj.get('choices',[{}])[0].get('message',{}).get('content')
        judgment,error=frozen.response_parser(content,job['evidence']) if isinstance(content,str) else (None,'missing_content')
        if obj.get('model')!=frozen.MODEL['model_id']: error='provider_model_mismatch'
        attempt.update(state='valid' if not error else 'invalid_judgment',usage=usage,actual_cost_usd=actual)
        results.append({'cell_id':job['cell_id'],'status':'valid' if not error else 'invalid_judgment',
          'judgment':judgment,'parser_error':error,'input_tokens':inp,'completion_tokens':comp,'cost_usd':actual})
        (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
    (out/'judgments.private.json').write_text(json.dumps(results,ensure_ascii=False,indent=2)+'\n')
    return {'calls':len(ledger)-13,'cumulative_attempts':len(ledger),'results':results,
      'accounted_exposure_usd':sum(x.get('actual_cost_usd',x.get('reserved_usd',0)) for x in ledger)}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--approval')
    a=p.parse_args()
    if not a.execute: print(json.dumps({'offline_only':True,'provider_calls':0,'network_probes':0,'amendment_sha256':json.loads((ROOT/'amendment.json').read_text())['amendment_sha256']}))
    else: print(json.dumps(execute(a.approval),indent=2))
