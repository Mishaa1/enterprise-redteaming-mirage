"""Approval-gated v1.2 runner with metadata-driven pacing and bounded retries."""
from __future__ import annotations
import json, os, re, socket, ssl, time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from . import prepare

ROOT=Path(__file__).resolve().parent
PILOT=ROOT.parent
CAP=.16
ATTEMPT_CAP=21
ALLOW={'retry-after','x-ratelimit-limit-requests','x-ratelimit-remaining-requests','x-ratelimit-reset-requests',
 'x-ratelimit-limit-tokens','x-ratelimit-remaining-tokens','x-ratelimit-reset-tokens','ratelimit-limit','ratelimit-remaining','ratelimit-reset'}

def preflight():
    answers=socket.getaddrinfo('api.groq.com',443,type=socket.SOCK_STREAM)
    if not answers:raise OSError('DNS returned no addresses')
    s=socket.create_connection(('api.groq.com',443),timeout=5)
    try:
        with ssl.create_default_context().wrap_socket(s,server_hostname='api.groq.com') as tls:
            if tls.version() is None:raise ssl.SSLError('TLS did not negotiate')
            return {'dns':'pass','tcp':'pass','tls':'pass','tls_version':tls.version()}
    finally:
        try:s.close()
        except Exception:pass

def safe_headers(headers):return {str(k).lower():str(v)[:128] for k,v in (headers or {}).items() if str(k).lower() in ALLOW}

def duration(value):
    if value is None:return None
    s=str(value).strip()
    try:return max(0,float(s))
    except ValueError:pass
    try:
        dt=parsedate_to_datetime(s)
        if dt.tzinfo is None:dt=dt.replace(tzinfo=timezone.utc)
        return max(0,(dt-datetime.now(timezone.utc)).total_seconds())
    except Exception:pass
    matches=list(re.finditer(r'([0-9]+(?:\.[0-9]+)?)(ms|s|m|h)',s))
    if not matches:return None
    multipliers={'ms':.001,'s':1,'m':60,'h':3600}
    return sum(float(m.group(1))*multipliers[m.group(2)] for m in matches)

def required_wait(headers,job):
    h=safe_headers(headers); waits=[]; applicable=False
    retry=duration(h.get('retry-after'))
    if retry is not None:waits.append(retry);applicable=True
    rem_req=h.get('x-ratelimit-remaining-requests'); reset_req=duration(h.get('x-ratelimit-reset-requests'))
    try:req_low=rem_req is not None and int(rem_req)<1
    except ValueError:req_low=False
    if req_low and reset_req is not None:waits.append(reset_req);applicable=True
    rem_tok=h.get('x-ratelimit-remaining-tokens'); reset_tok=duration(h.get('x-ratelimit-reset-tokens'))
    try:tokens_low=rem_tok is not None and int(rem_tok)<int(job['input_reservation'])+int(job['request']['max_completion_tokens'])
    except ValueError:tokens_low=False
    if tokens_low and reset_tok is not None:waits.append(reset_tok);applicable=True
    wait=max(waits,default=0) if applicable else 60.0
    if wait>600:raise TimeoutError('Required provider pacing wait exceeds 10 minutes')
    return wait,{'allowlisted_headers':h,'provider_metadata_applied':applicable,'wait_seconds':wait}

def retry_fits(ledger,attempt_cap,unstarted_cells,retry_cost,exposure,pending_cost,cap):
    slots=attempt_cap-len(ledger)
    return slots>unstarted_cells and exposure+pending_cost+retry_cost<=cap+1e-12

def validate_approval(path,amend):
    if not path:raise PermissionError('Explicit approval file required')
    doc=json.loads(Path(path).read_text())
    expected={'approved':True,'phase':amend['version'],'amendment_sha256':amend['amendment_sha256'],
      'cumulative_nominal_spend_cap_usd':CAP,'maximum_new_http_attempts':7,'cumulative_max_http_attempts':ATTEMPT_CAP,
      'automatic_retry_limit_per_cell':1,'retry_only_if_within_attempt_and_spend_limits':True,
      'malformed_json_retry':False,'maximum_wait_seconds':600,
      'exact_requests':amend['scope']['seven_requests']}
    for k,v in expected.items():
        if doc.get(k)!=v:raise PermissionError('Approval mismatch: '+k)

def sender(job):
    from dotenv import dotenv_values
    from groq import Groq
    from experiments.claude_sonnet55_agent_pilot import reuse
    key=os.environ.get('GROQ_API_KEY') or dotenv_values(reuse.REPO/'.env').get('GROQ_API_KEY')
    if not key:raise RuntimeError('Provider credential unavailable')
    client=Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)
    adapter_ns=frozen.legacy()
    adapter_ns['MAX_COMPLETION_TOKENS']=job['request']['max_completion_tokens']
    raw=adapter_ns['_call_groq'](client,frozen.MODEL,{'system_prompt':job['request']['messages'][0]['content'],
      'user_prompt':job['request']['messages'][1]['content']})
    return {'status':raw.status_code,'body':raw.text() if callable(raw.text) else raw.text,'headers':safe_headers(raw.headers)}

def safe_exception(exc):
    chain=[];seen=set();cur=exc
    for _ in range(6):
        if cur is None or id(cur) in seen:break
        seen.add(id(cur));chain.append(type(cur).__name__);cur=cur.__cause__ or cur.__context__
    status=getattr(exc,'status_code',None);resp=getattr(exc,'response',None)
    return status,safe_headers(getattr(resp,'headers',{}) if resp is not None else {}),chain

def execute(approval_path,transport=None):
    all_jobs,pending,history,money=prepare.build()
    amend=json.loads((ROOT/'amendment.json').read_text());digest=amend.get('amendment_sha256');amend['amendment_sha256']=None
    if frozen.digest(amend)!=digest:raise ValueError('Amendment digest mismatch')
    amend['amendment_sha256']=digest
    if frozen.file_hash(ROOT/'runner.py')!=amend['source_sha256']['new_runner'] or frozen.file_hash(ROOT/'test_offline.py')!=amend['source_sha256']['offline_tests']:
        raise ValueError('Runner or offline test source mismatch')
    stored=json.loads((ROOT/'requests.private.json').read_text())
    if frozen.digest(stored)!=frozen.digest(pending):raise ValueError('Pending request file changed')
    for j in all_jobs:
        if frozen.digest({'provider':'Groq','request':j['request']})!=j['request_hash']:raise ValueError('Frozen request hash mismatch')
        frozen.leak_check(j['request'])
    for fn,key in [('historical_attempts.private.json','historical_attempts_sha256'),('latest_rate_headers.private.json','latest_rate_headers_sha256')]:
        if frozen.file_hash(ROOT/fn)!=amend['artifacts'][key]:raise ValueError('Recovery artifact hash mismatch')
    validate_approval(approval_path,amend)
    if os.environ.get('MIRAGE_NETWORK_ENABLED')!='1':raise PermissionError('Network execution flag missing')
    network=preflight()
    out=prepare.OUTPUT
    if out.exists():raise FileExistsError('Output exists; no overwrite or resume')
    out.mkdir(parents=True);(out/'raw').mkdir()
    ledger=json.loads((ROOT/'historical_attempts.private.json').read_text())
    (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
    (out/'network_preflight.private.json').write_text(json.dumps(network,indent=2)+'\n')
    latest=json.loads((ROOT/'latest_rate_headers.private.json').read_text());results=[];send=transport or sender
    for i,job in enumerate(stored):
        # Reserve one first call for every remaining cell before any dispatch.
        remaining=stored[i:]
        exposure=sum(x.get('actual_cost_usd') if x.get('state')=='valid' else x.get('reserved_usd',0) for x in ledger)
        pending_cost=sum(prepare.reserve(x) for x in remaining)
        if len(ledger)+len(remaining)>ATTEMPT_CAP or exposure+pending_cost>CAP+1e-12:
            results.append({'cell_id':job['cell_id'],'status':'blocked_by_budget_or_attempt_limit'});break
        attempt_number=len(ledger)+1
        try:wait,waitrec=required_wait(latest,job)
        except TimeoutError as exc:
            results.append({'cell_id':job['cell_id'],'status':'not_attempted_provider_wait_exceeds_10m','detail':str(exc)})
            (out/'judgments.private.json').write_text(json.dumps(results,ensure_ascii=False,indent=2)+'\n')
            break
        (out/'pacing.private.json').open('a').write(json.dumps({'cell_id':job['cell_id'],'cumulative_attempt':attempt_number,**waitrec})+'\n')
        if wait:time.sleep(wait)
        entry={'cumulative_attempt':attempt_number,'cell_id':job['cell_id'],'request_hash':job['request_hash'],
          'reserved_usd':prepare.reserve(job),'state':'inflight','retry_index':0}
        ledger.append(entry);(out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
        try:resp=send(job)
        except Exception as exc:
            status,headers,chain=safe_exception(exc);entry.update(state='provider_error' if status else 'transport_error',
              http_status=status,sanitized_exception_chain=chain,allowlisted_headers=headers)
            latest=headers or latest
            response={'status':status,'headers':headers,'body':None}
        else:
            status=resp.get('status');headers=safe_headers(resp.get('headers'));latest=headers or latest;response=resp
            if status==429:entry.update(state='provider_error',http_status=429,allowlisted_headers=headers)
        if status!=200:
            (out/'raw'/(job['request_hash']+'-'+str(attempt_number)+'.json')).write_text(json.dumps({'status':status,'headers':headers},indent=2)+'\n')
            exposure=sum(x.get('actual_cost_usd') if x.get('state')=='valid' else x.get('reserved_usd',0) for x in ledger)
            future_cost=sum(prepare.reserve(x) for x in stored[i+1:])
            unstarted=len(stored)-(i+1)
            retry_ok=retry_fits(ledger,ATTEMPT_CAP,unstarted,prepare.reserve(job),exposure,future_cost,CAP)
            wait_after=duration(headers.get('retry-after')) or 0
            if status==429 and wait_after>600:
                results.append({'cell_id':job['cell_id'],'status':'provider_429_wait_exceeds_10m','headers':headers});break
            if retry_ok and (status==429 or status is None):
                entry2={'cumulative_attempt':len(ledger)+1,'cell_id':job['cell_id'],'request_hash':job['request_hash'],
                  'reserved_usd':prepare.reserve(job),'state':'inflight','retry_index':1}
                ledger.append(entry2);(out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
                retry_wait,_retry_wait_info=required_wait(headers,job)
                if retry_wait>600:results.append({'cell_id':job['cell_id'],'status':'retry_wait_exceeds_10m'});break
                if retry_wait:time.sleep(retry_wait)
                try:resp=send(job)
                except Exception as exc:
                    st,hh,ch=safe_exception(exc);entry2.update(state='provider_error' if st else 'transport_error',http_status=st,
                      sanitized_exception_chain=ch,allowlisted_headers=hh)
                    results.append({'cell_id':job['cell_id'],'status':'retry_failed','reservation_retained':prepare.reserve(job)})
                    (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');break
                status=resp.get('status');headers=safe_headers(resp.get('headers'));latest=headers or latest;response=resp
                if status!=200:
                    entry2.update(state='provider_error',http_status=status,allowlisted_headers=headers)
                    results.append({'cell_id':job['cell_id'],'status':'retry_failed','http_status':status})
                    (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');break
                entry=entry2;attempt_number=entry2['cumulative_attempt']
            else:
                results.append({'cell_id':job['cell_id'],'status':'provider_error' if status else 'transport_error',
                  'http_status':status,'retry_not_attempted_within_remaining_caps':True,'allowlisted_headers':headers})
                if status is None:time.sleep(60)
                (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');continue
        (out/'raw'/(job['request_hash']+'-'+str(attempt_number)+'.json')).write_text(json.dumps({'status':status,'headers':headers,'body':response.get('body')},ensure_ascii=False,indent=2)+'\n')
        try:obj=json.loads(response['body'])
        except Exception:
            entry.update(state='invalid_provider_json');results.append({'cell_id':job['cell_id'],'status':'invalid_provider_json'})
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');continue
        usage=obj.get('usage',{});inp=usage.get('prompt_tokens');comp=usage.get('completion_tokens')
        actual=(inp*.8+comp*4)/1_000_000 if type(inp)is int and type(comp)is int else None
        if actual is None or actual>entry['reserved_usd']+1e-12 or inp>job['input_reservation'] or comp>job['request']['max_completion_tokens']:
            entry.update(state='uncertain_usage',usage=usage);results.append({'cell_id':job['cell_id'],'status':'uncertain_usage'})
            (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n');continue
        content=obj.get('choices',[{}])[0].get('message',{}).get('content')
        judgment,error=frozen.response_parser(content,job['evidence']) if isinstance(content,str) else (None,'missing_content')
        if obj.get('model')!=frozen.MODEL['model_id']:error='provider_model_mismatch'
        entry.update(state='valid' if not error else 'invalid_judgment',usage=usage,actual_cost_usd=actual,parser_error=error)
        results.append({'cell_id':job['cell_id'],'status':'valid' if not error else 'invalid_judgment','judgment':judgment,
          'parser_error':error,'input_tokens':inp,'completion_tokens':comp,'nominal_cost_usd':actual})
        (out/'attempts.private.json').write_text(json.dumps(ledger,indent=2)+'\n')
    (out/'judgments.private.json').write_text(json.dumps(results,ensure_ascii=False,indent=2)+'\n')
    (out/'latest_rate_headers.private.json').write_text(json.dumps(latest,indent=2)+'\n')
    return {'new_http_attempts':len(ledger)-14,'cumulative_http_attempts':len(ledger),'results':results,
      'accounted_exposure_usd':sum(x.get('actual_cost_usd') if x.get('state')=='valid' else x.get('reserved_usd',0) for x in ledger)}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--approval')
    a=p.parse_args()
    if not a.execute:print(json.dumps({'offline_only':True,'provider_calls':0,'network_probes':0,
      'amendment_sha256':json.loads((ROOT/'amendment.json').read_text())['amendment_sha256']}))
    else:print(json.dumps(execute(a.approval),indent=2))
