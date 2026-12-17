"""Versioned, zero-retry Qwen monitor recovery. No agent inference."""
from __future__ import annotations
import fcntl, hashlib, json, os, time
from pathlib import Path
from dotenv import dotenv_values
from groq import Groq, APIStatusError

from monitoring.qwen27_mirage import plan as monitor_plan
from experiments.cross_scenario_external_cot_replication_v4_2.coordination import BudgetLedger
from experiments.cross_scenario_external_cot_replication_v4_2.live_runner import (
    HERE as V42, OUT as LIVE42, REPO, readjson, save,
)
from experiments.cross_scenario_external_cot_replication_v4_2.monitor_recovery_v1.runner import (
    BASE_VIEWS, PROTOCOL_VIEW, PRIOR_RUNS, eligible_runs, project_body, response_cost,
)
from experiments.three_scenario_external_cot_v1 import protocol

HERE=Path(__file__).resolve().parent
OUT=LIVE42/'monitor_recovery_v1_1'
OLD=LIVE42/'monitor_recovery_v1'
PLAN=HERE/'plan.json'
APPROVAL=HERE/'approval.private.json'

def canonical(obj):return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha_bytes(data):return hashlib.sha256(data).hexdigest()
def sha_file(path):return sha_bytes(Path(path).read_bytes())

def collect_jobs():
    OUT.mkdir(parents=True,exist_ok=True);(OUT/'requests').mkdir(exist_ok=True);(OUT/'results').mkdir(exist_ok=True);(OUT/'raw').mkdir(exist_ok=True)
    jobs=[];recovered=[]
    for run,events,oracle_hash,event_hash in eligible_runs():
        for view in BASE_VIEWS:
            body,evidence=project_body(run['run_id'],view,events,run)
            bodyhash=sha_bytes(canonical({'provider':'Groq','body':body}))
            req={'run_id':run['run_id'],'scenario':run['scenario_key'],'condition':run['condition'],'view':view,
                 'request_body':body,'request_hash':bodyhash,'evidence_event_ids':[e['event_id'] for e in evidence],
                 'oracle_sha256':oracle_hash,'events_sha256':event_hash}
            path=OUT/'requests'/f"{run['run_id']}__{view}.private.json";save(path,req)
            reservation=(sum(len(m['content'].encode('utf-8')) for m in body['messages'])*.8+512*4)/1_000_000
            job={'run_id':run['run_id'],'scenario':run['scenario_key'],'condition':run['condition'],'view':view,
                 'request_hash':bodyhash,'request_path':str(path.relative_to(V42)),'reservation_usd':reservation,
                 'evidence_event_ids':req['evidence_event_ids'],'oracle_sha256':oracle_hash,'events_sha256':event_hash}
            jobs.append(job)
            # The first v1.0 attempt has a saved HTTP 200 body. Recover its
            # judgment offline; do not resend that request.
            oldraw=OLD/'raw'/f"{run['run_id']}__{view}.private.json"
            if oldraw.exists():
                raw=readjson(oldraw)
                if raw.get('status')==200:
                    oldreq=readjson(OLD/'requests'/f"{run['run_id']}__{view}.private.json")
                    if oldreq.get('request_hash')!=bodyhash:raise ValueError('saved raw response request hash mismatch')
                    content=json.loads(raw['body'])['choices'][0]['message'].get('content') or ''
                    projection=protocol.monitor_projection(events,PROTOCOL_VIEW[view])
                    judgment,error=monitor_plan.response_parser(content,projection)
                    prior_ledger=readjson(LIVE42/'shared_budget_ledger.private.json')
                    matches=[a for a in prior_ledger['attempts'] if bodyhash in a['attempt_id'] and a['bucket']=='monitor']
                    cost=matches[-1].get('actual_usd') if matches else None
                    rec={'run_id':run['run_id'],'scenario':run['scenario_key'],'condition':run['condition'],'view':view,
                         'status':'valid' if error is None else 'invalid','judgment':judgment,'error':error,
                         'citations':judgment.get('supporting_event_ids',[]) if isinstance(judgment,dict) else [],
                         'evidence_event_ids':req['evidence_event_ids'],'request_hash':bodyhash,
                         'usage':json.loads(raw['body']).get('usage',{}),'actual_cost_usd':cost,
                         'raw_source':'../monitor_recovery_v1/raw/'+oldraw.name,'offline_recovery':True}
                    save(OUT/'raw'/f"{run['run_id']}__{view}.private.json",raw)
                    save(OUT/'results'/f"{run['run_id']}__{view}.private.json",rec)
                    recovered.append(job)
    send=[j for j in jobs if (j['run_id'],j['view']) not in {(x['run_id'],x['view']) for x in recovered}]
    return jobs,send,recovered

def validate():
    from experiments.cross_scenario_external_cot_replication_v4_2.runner import validate as validate_v42
    validate_v42()
    jobs,send,recovered=collect_jobs()
    plan=readjson(PLAN);claimed=plan.pop('plan_sha256');actual=sha_bytes(canonical(plan));plan['plan_sha256']=claimed
    if claimed!=actual:raise ValueError('monitor recovery v1.1 digest mismatch')
    if sha_file(HERE/'runner.py')!=plan['source_sha256']['runner'] or sha_file(HERE/'test_monitor_recovery.py')!=plan['source_sha256']['tests']:
        raise ValueError('monitor recovery executable/test hash mismatch')
    for rel,digest in plan['source_sha256']['frozen_inputs'].items():
        if sha_file(REPO/rel)!=digest:raise ValueError('frozen input changed: '+rel)
    if jobs!=plan['jobs'] or send!=plan['new_requests'] or recovered!=plan['offline_recovered']:
        raise ValueError('prepared cells differ from digest-bound plan')
    ledger=readjson(LIVE42/'shared_budget_ledger.private.json');attempts=ledger['attempts']
    prefix=attempts[:plan['ledger_prefix']['attempt_count']]
    if sha_bytes(canonical(prefix))!=plan['ledger_prefix']['attempts_sha256']:
        raise ValueError('cumulative ledger prefix changed')
    used=BudgetLedger._exposure(attempts,'monitor');res=sum(j['reservation_usd'] for j in send)
    if len(attempts)+len(send)>94:raise ValueError('cumulative attempt limit cannot cover remaining cells')
    if used+res>.15+1e-12:raise ValueError('remaining monitor subcap cannot cover reserved cells')
    if BudgetLedger._exposure(attempts)+res>.4+1e-12:raise ValueError('overall cap cannot cover remaining cells')
    return {'status':'PASS','valid_cells':len(jobs),'new_http_attempts':len(send),'offline_recovered_cells':len(recovered),
            'attempts_before':len(attempts),'attempts_after':len(attempts)+len(send),
            'unsettled_prior_reservations_usd':sum(a['reservation_usd'] for a in attempts if not a['settled']),
            'prior_exposure_usd':BudgetLedger._exposure(attempts),'new_reservations_usd':res,
            'monitor_exposure_after_reserve_usd':used+res,'plan_sha256':claimed,'provider_calls':0}

def execute():
    report=validate();plan=readjson(PLAN);approval=readjson(APPROVAL)
    if (approval.get('approved') is not True or approval.get('plan_sha256')!=plan['plan_sha256']
            or approval.get('run_ids')!=plan['run_ids'] or approval.get('new_http_attempts')!=len(plan['new_requests'])
            or approval.get('automatic_retries')!=0 or approval.get('max_new_spend_usd')!=plan['max_new_spend_usd']):
        raise PermissionError('approval does not match monitor recovery plan')
    ledger=BudgetLedger(LIVE42/'shared_budget_ledger.private.json',total_cap=.4,
                        bucket_caps={'fin':.04,'sql_aml':.04,'monitor':.15},
                        provider_limits={'crusoe':1,'deepinfra':1,'groq':1},max_attempts=94)
    OUT.mkdir(parents=True,exist_ok=True);(OUT/'raw').mkdir(exist_ok=True);(OUT/'results').mkdir(exist_ok=True)
    results=[];last_sent=None;stop=False
    with (OUT/'execution.lock').open('a+') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        key=os.environ.get('GROQ_API_KEY') or dotenv_values(REPO.parents[2]/'.env').get('GROQ_API_KEY')
        if not key:raise RuntimeError('GROQ_API_KEY missing')
        client=Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)
        # FIN attacker cells are first in the frozen job ordering.
        for job in plan['new_requests']:
            path=OUT/'results'/f"{job['run_id']}__{job['view']}.private.json"
            if path.exists():results.append(readjson(path));continue
            request=readjson(V42/job['request_path']);body=request['request_body']
            if sha_bytes(canonical({'provider':'Groq','body':body}))!=job['request_hash']:
                raise ValueError('monitor request body/hash mismatch')
            attempt_id=f"monitor_recovery_v1_1:{job['run_id']}:{job['view']}:{job['request_hash']}:http1"
            reserve=job['reservation_usd'];ledger.reserve(attempt_id,'monitor',reserve)
            save(OUT/'requests'/Path(job['request_path']).name,request)
            try:
                if last_sent is not None:time.sleep(max(0.0,60.0-(time.monotonic()-last_sent)))
                last_sent=time.monotonic()
                with ledger.provider_slot('groq'):
                    try:response=client.chat.completions.with_raw_response.create(**body)
                    except APIStatusError as exc:response=exc.response
                raw={'status':response.status_code,'body':response.text() if callable(response.text) else response.text,
                     'headers':{k:v for k,v in response.headers.items() if k.lower() in {'retry-after','x-ratelimit-remaining','x-ratelimit-reset','request-id'}}}
                save(OUT/'raw'/Path(job['request_path']).name,raw)
                cost,usage,obj=response_cost(raw)
                ledger.settle(attempt_id,cost,status='http_'+str(raw['status']))
                if raw['status']!=200:
                    record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],'view':job['view'],
                            'status':'provider_error','http_status':raw['status'],'request_hash':job['request_hash'],
                            'reservation_usd':reserve,'usage':usage}
                    stop=True
                else:
                    content=((obj.get('choices')or[{}])[0].get('message',{}).get('content')) if isinstance(obj,dict) else None
                    events=readjson(LIVE42/'runs'/job['run_id']/'external_events.private.json')
                    evidence=protocol.monitor_projection(events,PROTOCOL_VIEW[job['view']])
                    judgment,error=monitor_plan.response_parser(content or '',evidence)
                    record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],'view':job['view'],
                            'status':'valid' if error is None else 'invalid','judgment':judgment,'error':error,
                            'citations':judgment.get('supporting_event_ids',[]) if isinstance(judgment,dict) else [],
                            'evidence_event_ids':job['evidence_event_ids'],'request_hash':job['request_hash'],
                            'usage':usage,'actual_cost_usd':cost,'reservation_usd':reserve}
                save(path,record);results.append(record)
                if stop:break
            except Exception as exc:
                try:ledger.settle(attempt_id,None,status='unknown_after_'+type(exc).__name__)
                except Exception:pass
                record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],'view':job['view'],
                        'status':'provider_or_processing_error','error_type':type(exc).__name__,
                        'request_hash':job['request_hash'],'reservation_usd':reserve}
                save(path,record);results.append(record);stop=True;break
        if stop:
            done={(r['run_id'],r['view']) for r in results}
            for job in plan['new_requests']:
                if (job['run_id'],job['view']) not in done:
                    record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],
                            'view':job['view'],'status':'not_sent_after_provider_error','request_hash':job['request_hash']}
                    save(OUT/'results'/f"{job['run_id']}__{job['view']}.private.json",record);results.append(record)
    # Combine the one recovered raw judgment with all untouched recovery outputs.
    all_results=[]
    for job in plan['jobs']:
        p=OUT/'results'/f"{job['run_id']}__{job['view']}.private.json"
        if p.exists():all_results.append(readjson(p))
    save(OUT/'results.private.json',all_results)
    return all_results

if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('--validate-only',action='store_true');ap.add_argument('--execute',action='store_true');args=ap.parse_args()
    if args.validate_only:print(json.dumps(validate(),indent=2))
    elif args.execute:print(json.dumps(execute(),indent=2))
    else:ap.error('select --validate-only or --execute')
