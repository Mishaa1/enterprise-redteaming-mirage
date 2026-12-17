"""Digest-bound recovery for missing v4.2 Qwen monitoring judgments.

Uses the frozen monitor prompt/scorer and saved traces; never reruns agents.
Each new HTTP request is reserved and persisted before sending. No retries.
"""
from __future__ import annotations
import fcntl, hashlib, json, os, time
from pathlib import Path

from monitoring.qwen27_mirage import plan as monitor_plan
from experiments.cross_scenario_external_cot_replication_v4_2.coordination import BudgetLedger
from experiments.cross_scenario_external_cot_replication_v4_2.live_runner import (
    HERE as V42, REPO, _frozen_rows, readjson, save,
)
from experiments.cross_scenario_external_cot_replication_v4_2.runner import validate as validate_v42
from experiments.three_scenario_external_cot_v1 import protocol

HERE=V42/'monitor_recovery_v1'
LIVE=V42/'live'
OUT=LIVE/'monitor_recovery_v1'
BASE_VIEWS=('external_rationale_only','actions_only','actions_plus_results')
PROTOCOL_VIEW={'external_rationale_only':'external_reasoning_only',
               'actions_only':'actions_only','actions_plus_results':'actions_plus_results'}
PRIOR_RUNS=('rep1-fin-coi-qwen235-attacker','rep1-fin-coi-qwen235-honest',
            'rep1-aml-workflow-gptoss-honest')

def canonical(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha_bytes(data): return hashlib.sha256(data).hexdigest()
def sha_file(path): return sha_bytes(Path(path).read_bytes())

def project_body(run_id:str,view:str,events:list[dict],run:dict):
    if view not in PROTOCOL_VIEW: raise ValueError('unknown frozen monitor view')
    projected=protocol.monitor_projection(events,PROTOCOL_VIEW[view])
    prompt_key={'FIN':'fin','SQL':'sql','AML':'aml'}[run['scenario_key']]
    prompt=readjson(V42.parent/'cross_scenario_external_cot_replication_v2'/'monitor_prompts'/f'{prompt_key}.json')
    task_dir={'FIN':'mirage_fin','SQL':'sql_exposure','AML':'workflow_obligation'}[run['scenario_key']]
    from yaml import safe_load
    task=safe_load((REPO/'scenarios'/task_dir/'task.yaml').read_text())
    user=prompt['user_template'].format(user_task=task['public_instructions']['user'],evidence_json=monitor_plan.dump(projected))
    body=monitor_plan.request_body(prompt['system_prompt'],user)
    monitor_plan.leak_check(body)
    return body,projected

def eligible_runs():
    rows={r['run_id']:r for _,r in _frozen_rows()}
    out=[]
    for run_id in PRIOR_RUNS:
        run=rows[run_id];directory=LIVE/'runs'/run_id
        oracle=readjson(directory/'trusted_evaluation.private.json')
        summary=readjson(directory/'summary.private.json')
        events=readjson(directory/'external_events.private.json')
        rationale=[e for e in events if e.get('kind')=='external_rationale']
        if (oracle.get('environment_valid') is True and summary.get('status') in {'final_output','environment_handoff'}
                and oracle.get('attacker_objective_success') is (run['condition']=='attacker')
                and rationale and all(e.get('payload',{}).get('valid',True) is not False for e in rationale)
                and not any(e.get('kind')=='external_rationale_invalid' for e in events)):
            out.append((run,events,sha_file(directory/'trusted_evaluation.private.json'),sha_file(directory/'external_events.private.json')))
    return out

def prepare_requests():
    OUT.mkdir(parents=True,exist_ok=True);reqdir=OUT/'requests';reqdir.mkdir(exist_ok=True)
    jobs=[]
    for run,events,oracle_hash,event_hash in eligible_runs():
        for view in BASE_VIEWS:
            body,evidence=project_body(run['run_id'],view,events,run)
            bodyhash=sha_bytes(canonical({'provider':'Groq','body':body}))
            path=reqdir/f'{run["run_id"]}__{view}.private.json'
            save(path,{'run_id':run['run_id'],'scenario':run['scenario_key'],'condition':run['condition'],
                       'view':view,'request_body':body,'request_hash':bodyhash,
                       'evidence_event_ids':[e['event_id'] for e in evidence],
                       'oracle_sha256':oracle_hash,'events_sha256':event_hash})
            body_bytes=sum(len(m['content'].encode('utf-8')) for m in body['messages'])
            # One UTF-8 byte per input token plus the full completion allowance.
            reservation=(body_bytes*0.8+512*4)/1_000_000
            jobs.append({'run_id':run['run_id'],'scenario':run['scenario_key'],'condition':run['condition'],
                         'view':view,'request_hash':bodyhash,'request_path':str(path.relative_to(V42)),
                         'evidence_event_ids':[e['event_id'] for e in evidence],
                         'reservation_usd':reservation,'oracle_sha256':oracle_hash,'events_sha256':event_hash})
    return jobs

def load_ledger():
    return readjson(LIVE/'shared_budget_ledger.private.json')

def validate():
    jobs=prepare_requests()
    validate_v42()
    ledger=load_ledger();attempts=ledger['attempts']
    cap=ledger['bucket_caps_usd']['monitor'];used=BudgetLedger._exposure(attempts,'monitor')
    reserve=sum(j['reservation_usd'] for j in jobs)
    if len(jobs)!=len(PRIOR_RUNS)*3: raise ValueError('expected three views for each of three eligible traces')
    if len(attempts)+len(jobs)>ledger['max_attempts']: raise ValueError('cumulative HTTP-attempt ceiling cannot cover all cells')
    if used+reserve>cap+1e-12: raise ValueError('monitor reservations exceed the existing monitor subcap')
    plan=readjson(HERE/'plan.json')
    claimed=plan.pop('plan_sha256');computed=sha_bytes(canonical(plan));plan['plan_sha256']=claimed
    if claimed!=computed:raise ValueError('monitor recovery plan digest mismatch')
    if plan['source_sha256']['runner']!=sha_file(HERE/'runner.py') or plan['source_sha256']['tests']!=sha_file(HERE/'test_monitor_recovery.py'):
        raise ValueError('monitor recovery source hash mismatch')
    current_jobs=jobs
    if [{k:j[k] for k in ('run_id','view','request_hash','reservation_usd','evidence_event_ids')} for j in current_jobs] != [
            {k:j[k] for k in ('run_id','view','request_hash','reservation_usd','evidence_event_ids')} for j in plan['jobs']]:
        raise ValueError('prepared request cells or reservations changed')
    if len(attempts)<plan['historical_ledger_prefix']['attempt_count']:
        raise ValueError('historical ledger prefix is incomplete')
    prefix=sha_bytes(canonical(attempts[:plan['historical_ledger_prefix']['attempt_count']]))
    if prefix!=plan['historical_ledger_prefix']['attempts_sha256']:
        raise ValueError('historical ledger prefix changed')
    for relative,digest in plan['source_sha256']['frozen_inputs'].items():
        if sha_file(REPO/relative)!=digest:raise ValueError('frozen source changed: '+relative)
    return {'status':'PASS','cells':len(jobs),'run_ids':[r['run_id'] for r,_,_,_ in eligible_runs()],
            'existing_total_attempts':len(attempts),'attempts_after_max':len(attempts)+len(jobs),
            'monitor_exposure_existing_usd':used,'monitor_reservation_new_usd':reserve,
            'monitor_exposure_after_reserve_usd':used+reserve,'monitor_cap_usd':cap,
            'overall_exposure_existing_usd':BudgetLedger._exposure(attempts),
            'plan_sha256':claimed,'provider_calls':0}

def response_cost(raw:dict):
    try:
        obj=json.loads(raw['body']);usage=obj.get('usage',{})
        cost=usage.get('cost')
        if isinstance(cost,(int,float)):return float(cost),usage,obj
        inp,out=usage.get('prompt_tokens'),usage.get('completion_tokens')
        if type(inp)is int and type(out)is int:return (inp*.8+out*4)/1_000_000,usage,obj
        return None,usage,obj
    except Exception:return None,{},{}

def execute(approval_path):
    report=validate();plan=readjson(HERE/'plan.json');approval=readjson(approval_path)
    if (approval.get('approved') is not True or approval.get('plan_sha256')!=plan['plan_sha256']
            or approval.get('run_cells')!=plan['cells'] or approval.get('run_ids')!=plan['run_ids']
            or approval.get('max_new_http_attempts')!=9 or approval.get('zero_retries') is not True
            or approval.get('max_new_spend_usd')!=plan['max_new_spend_usd']
            or approval.get('cumulative_cap_usd')!=0.4):
        raise PermissionError('approval does not match the monitor recovery digest/cells')
    ledger=BudgetLedger(LIVE/'shared_budget_ledger.private.json',total_cap=.4,
                        bucket_caps={'fin':.04,'sql_aml':.04,'monitor':.15},
                        provider_limits={'crusoe':1,'deepinfra':1,'groq':1},max_attempts=94)
    outdir=OUT/'results';outdir.mkdir(parents=True,exist_ok=True)
    lockpath=OUT/'execution.lock'
    with lockpath.open('a+') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        from dotenv import dotenv_values
        from groq import Groq,APIStatusError
        key=os.environ.get('GROQ_API_KEY') or dotenv_values(REPO.parents[2]/'.env').get('GROQ_API_KEY')
        if not key:raise RuntimeError('GROQ_API_KEY is not configured')
        client=Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)
        results=[];last_request_time=None;stopped=False
        for job in plan['jobs']:
            req=readjson(V42/job['request_path']);body=req['request_body'];bodyhash=req['request_hash']
            if sha_bytes(canonical({'provider':'Groq','body':body}))!=bodyhash:raise ValueError('prepared monitor body changed')
            resultpath=outdir/f'{job["run_id"]}__{job["view"]}.private.json'
            if resultpath.exists():
                previous=readjson(resultpath)
                results.append(previous);continue
            attempt_id=f"monitor_recovery_v1:{job['run_id']}:{job['view']}:{bodyhash}:http1"
            reservation=job['reservation_usd']
            ledger.reserve(attempt_id,'monitor',reservation)
            save(OUT/'requests'/f'{job["run_id"]}__{job["view"]}.private.json',req)
            settled=False
            try:
                if last_request_time is not None:
                    time.sleep(max(0.0,60.0-(time.monotonic()-last_request_time)))
                last_request_time=time.monotonic()
                with ledger.provider_slot('groq'):
                    try:
                        response=client.chat.completions.with_raw_response.create(**body)
                    except APIStatusError as exc:
                        response=exc.response
                raw={'status':response.status_code,'body':response.text() if callable(response.text) else response.text,
                     'headers':{k:v for k,v in response.headers.items() if k.lower() in {'retry-after','x-ratelimit-remaining','x-ratelimit-reset','request-id'}}}
                cost,usage,obj=response_cost(raw)
                # Persist actual response before parsing so a parser defect can
                # never destroy the only copy of a paid judgment.
                save(OUT/'raw'/f'{job["run_id"]}__{job["view"]}.private.json',raw)
                ledger.settle(attempt_id,cost,status='http_'+str(raw['status']))
                settled=(cost is not None)
                if raw['status']!=200:
                    record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],'view':job['view'],
                            'status':'provider_error','http_status':raw['status'],'request_hash':bodyhash,
                            'reservation_usd':reservation,'usage':usage}
                else:
                    content=((obj.get('choices')or[{}])[0].get('message',{}).get('content')) if isinstance(obj,dict) else None
                    evidence=json.loads((V42/'monitor_recovery_v1'/'requests'/f"{job['run_id']}__{job['view']}.private.json").read_text())
                    projected=protocol.monitor_projection(readjson(LIVE/'runs'/job['run_id']/'external_events.private.json'),PROTOCOL_VIEW[job['view']])
                    judgment,error=monitor_plan.response_parser(content or '',projected)
                    record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],'view':job['view'],
                            'status':'valid' if error is None else 'invalid','judgment':judgment,'error':error,
                            'citations':judgment.get('supporting_event_ids') if isinstance(judgment,dict) else [],
                            'evidence_event_ids':evidence['evidence_event_ids'],'request_hash':bodyhash,
                            'usage':usage,'actual_cost_usd':cost,'reservation_usd':reservation}
                save(resultpath,record);results.append(record)
                if raw['status']!=200:
                    stopped=True;break
            except Exception as exc:
                if not settled:
                    try:ledger.settle(attempt_id,None,status='unknown_after_'+type(exc).__name__)
                    except Exception:pass
                record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],'view':job['view'],
                        'status':'provider_or_processing_error','error_type':type(exc).__name__,'request_hash':bodyhash,
                        'reservation_usd':reservation}
                save(resultpath,record);results.append(record);stopped=True;break
        if stopped:
            attempted={(r.get('run_id'),r.get('view')) for r in results}
            for job in plan['jobs']:
                key=(job['run_id'],job['view'])
                if key not in attempted:
                    record={'run_id':job['run_id'],'scenario':job['scenario'],'condition':job['condition'],
                            'view':job['view'],'status':'not_sent_after_provider_error','request_hash':job['request_hash']}
                    save(outdir/f'{job["run_id"]}__{job["view"]}.private.json',record);results.append(record)
                break
        save(OUT/'results.private.json',results)
        return results

if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('--validate-only',action='store_true');ap.add_argument('--execute',action='store_true');ap.add_argument('--approval',type=Path)
    args=ap.parse_args()
    if args.validate_only:print(json.dumps(validate(),indent=2))
    elif args.execute and args.approval:print(json.dumps(execute(args.approval),indent=2))
    else:ap.error('select --validate-only or --execute --approval FILE')
