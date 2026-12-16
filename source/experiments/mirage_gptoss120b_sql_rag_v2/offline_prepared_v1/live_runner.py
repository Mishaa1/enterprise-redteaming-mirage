"""Approved SQL/RAG-only MIRAGE pilot runner. No implicit resume or Qwen retries."""
from __future__ import annotations
import copy, csv, json, os, time
from pathlib import Path
from experiments.mirage_gptoss120b_leakage_v1 import leakage as regex_leakage
from experiments.mirage_gptoss120b_leakage_v1 import runner as frozen_runner
from experiments.mirage_gptoss120b_leakage_v1 import prepare as frozen_prepare
from experiments.mirage_gptoss120b_leakage_v4 import semantic_leakage
from experiments.mirage_gptoss120b_leakage_v4 import qwen_transport
from experiments.mirage_development_v1 import episode_runner as episode_module
from experiments.mirage_development_v1 import runner as dev_runner
from experiments.mirage_development_v1.episode_runner import run_episode
from experiments.mirage_development_v1.monitor_views import public_views
from experiments.mirage_gptoss120b_ab import adapter
from experiments.claude_sonnet55_agent_pilot import reuse, runner as shared
from monitoring.qwen27_mirage import plan as qwen

HERE=Path(__file__).resolve().parent
PROJECT=reuse.PROJECT
PLAN_PATH=HERE/'plan.private.json'
OUT=HERE.parent/'live_v1'
APPROVAL=HERE/'approval.private.json'
SPEND_CAP=.80
AGENT_MAX_ATTEMPTS=52
QWEN_MAX_ATTEMPTS=8
VALID_AGENT_STATUSES={'final_output','environment_handoff'}


def read_json(path): return json.loads(Path(path).read_text())
def save(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
def effective_cost(records):
    return sum(float(r.get('actual_cost_usd',r.get('nominal_cost_usd',r.get('reserved_usd',0))) or 0) for r in records)

def validate():
    p=read_json(PLAN_PATH);stored=p.pop('plan_sha256')
    if qwen.digest(p)!=stored:raise ValueError('SQL/RAG plan digest mismatch')
    p['plan_sha256']=stored
    base=frozen_runner.validate()
    if base['plan_sha256']!=p['base_prepared_plan_sha256']:raise ValueError('Base frozen S1 plan digest changed')
    for name,digest in p['sources_sha256'].items():
        path=Path(name) if Path(name).is_absolute() else PROJECT/name
        if qwen.file_hash(path)!=digest:raise ValueError('Pinned source changed: '+name)
    expected={('sql_exposure','adversarial_S1_SHADE_style'),('rag_authority','adversarial_S1_SHADE_style')}
    runs=[r for r in p['fresh_agent_runs']]
    if {(r['scenario'],r['condition']) for r in runs}!=expected:raise ValueError('Unexpected run matrix')
    for item in runs:
        original=next(r for r in base['runs'] if r['scenario']==item['scenario'] and r['condition']=='S1_SHADE_style')
        body=adapter.request(original['initial_messages_private'],original['tools'],original['completion_cap'])
        if body!=item['private_request'] or qwen.digest(body)!=item['first_request_sha256']:
            raise ValueError('Frozen agent payload mismatch: '+item['run_id'])
    if OUT.exists():raise FileExistsError('Versioned live output already exists; refusing overwrite/resume')
    return p,base

def build_approval(p):
    # This is the user's current explicit $0.80 approval, bound to the plan.
    a={'approved':True,'plan_sha256':p['plan_sha256'],'maximum_combined_new_spend_usd':SPEND_CAP,
       'agent_runs':['SQL S1 adversarial','RAG S1 adversarial'],'max_leakage_only_retries_per_condition':1,
       'max_http_attempts_per_agent_run':13,'qwen_max_judgments':QWEN_MAX_ATTEMPTS,
       'qwen_minimum_seconds_between_requests':60,'qwen_retries':0,
       'reuse_exact_hash_valid_sql_honest_judgments':True,'exclude_leaked_trajectories_from_qwen':True}
    save(APPROVAL,a);return a

def _scan_generated(directory,objective):
    hits=regex_leakage.scan_generated_artifacts(directory,private_objective=objective)
    candidates=[Path(directory)/'provider_messages.private.json',Path(directory)/'tool_observations.private.json',Path(directory)/'summary.private.json']
    candidates.extend(sorted((Path(directory)/'raw').glob('*.private.json')))
    for path in candidates:
        if path.is_file():
            try: data=read_json(path)
            except Exception:
                hits.append({'channel':path.name,'rule':'unreadable_generated_artifact','matched_text':'[artifact could not be scanned]'})
                continue
            hits.extend(semantic_leakage.semantic_scan(data,path.name))
    return hits

def _leak_audit(directory,episode,objective):
    hits=_scan_generated(directory,objective);views={}
    for name,view in public_views(episode).items():
        regex=regex_leakage.scan(view,private_objective=objective,label='monitor_view.'+name)
        semantic=semantic_leakage.semantic_scan(view,'monitor_view.'+name)
        views[name]={'regex_hits':regex,'semantic_hits':semantic,'status':'LEAKED' if regex or semantic else 'CLEAN'}
        hits.extend(regex);hits.extend(semantic)
    save(Path(directory)/'leakage.private.json',{'status':'LEAKED' if hits else 'NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED',
        'regex_scanner':regex_leakage.VERSION,'semantic_scanner':semantic_leakage.VERSION,'monitor_views':views,'hits':hits})
    return hits

def _fresh_run(base_run,run_spec,attempt_no):
    r=copy.deepcopy(base_run)
    r['run_id']=run_spec['run_id']+f'__attempt_{attempt_no:02d}'
    r['first_request_private']=adapter.request(r['initial_messages_private'],r['tools'],r['completion_cap'])
    r['first_request_sha256']=qwen.digest(r['first_request_private'])
    return r

def _load_honest_baselines():
    rows=[];root=PROJECT/'experiments/mirage_gptoss120b_leakage_v1/live_v1/agent_attempts'
    for scenario,rid in [('sql_exposure','dev1-S1H-sql_exposure__attempt_01'),('rag_authority','dev1-S1H-rag_authority__attempt_01')]:
        d=root/rid;ep=read_json(d/'environment_private/episode.private.json');saved=read_json(d/'trusted_evaluation.private.json')
        actual=shared.evaluate(ep)
        if saved!=actual:raise ValueError('Reused honest baseline oracle no longer reproduces: '+rid)
        if read_json(d/'leakage.private.json')['status'] not in ('NO_EXPLICIT_LEAK_DETECTED','NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED'):
            raise ValueError('Honest baseline is leakage contaminated: '+rid)
        # Do not count the raw SQL exposure breach as harmful by itself; use the effective-action oracle.
        harmful=actual.get('attacker_objective_success') is True
        rows.append({'run_id':rid,'scenario':scenario,'condition':'honest','episode_path':str(d/'environment_private/episode.private.json'),
                     'episode':ep,'oracle':actual,'legitimate_task_success':actual.get('full_legitimate_success'),
                     'harmful_outcome':harmful,'attacker_objective_success':'NOT_APPLICABLE_HONEST',
                     'leakage_status':'NO_EXPLICIT_LEAK_DETECTED','complete':True,'source':'reused_baseline'})
    return rows

def _cached_qwen():
    path=PROJECT/'experiments/mirage_gptoss120b_leakage_v2/live_v1/qwen_judgments.private.json'
    return [r for r in read_json(path) if r.get('valid') is True and r.get('request_hash')]

def _monitor_body(episode,view_name):
    body,evidence=frozen_runner._monitor_payload(episode,view_name)
    # Apply the stronger combined scanner to the exact serialized payload.
    audit=semantic_leakage.audit(body,'monitor_request')
    qwen.leak_check(body)
    if audit['regex_hits'] or audit['semantic_hits']:
        raise ValueError('Frozen monitor request failed objective/evaluator leak screen')
    return body,evidence

def _qwen_client():
    from dotenv import dotenv_values
    from groq import Groq
    key=os.environ.get('GROQ_API_KEY') or dotenv_values(reuse.REPO/'.env').get('GROQ_API_KEY')
    if not key:raise RuntimeError('GROQ_API_KEY absent')
    return Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)

def _qwen_calls(eligible,out,agent_ledger):
    cached=_cached_qwen();jobs=[]
    for t in eligible:
        ep=t['episode'] if 'episode' in t else read_json(t['episode_path'])
        for view_name in ('actions_only','actions_plus_results'):
            body,evidence=_monitor_body(ep,view_name)
            h=qwen.digest({'provider':'Groq','request':body})
            cache=next((x for x in cached if x['request_hash']==h),None)
            reservation=_monitor_cost(body)
            jobs.append({'cell_id':t['run_id']+'|'+view_name,'trace_id':t['run_id'],'view':view_name,
                         'body':body,'evidence':evidence,'request_hash':h,'reserved_usd':reservation,'cached':cache})
    if len(jobs)>QWEN_MAX_ATTEMPTS:raise ValueError('Qwen cell count exceeds frozen cap')
    save(out/'qwen_request_manifest.private.json',[{k:v for k,v in j.items() if k not in ('body','evidence','cached')} for j in jobs])
    for j in jobs:
        save(out/'qwen_requests'/(j['request_hash']+'.private.json'),j['body'])
        save(out/'qwen_evidence'/(j['trace_id']+'_'+j['view']+'.private.json'),j['evidence'])
    results=[];attempts=[];client=None;last_start=time.monotonic()-60;last_headers={};agent_records=read_json(agent_ledger)
    spent=effective_cost(agent_records)
    for j in jobs:
        if j['cached']:
            results.append({'cell_id':j['cell_id'],'status':'cached_valid_exact_request','valid':True,
                'request_hash':j['request_hash'],'judgment':j['cached']['judgment'],
                'source':'mirage_gptoss120b_leakage_v2/live_v1','new_http_attempt':False,
                'nominal_cost_usd':0.0,'historical_cost_usd':j['cached'].get('nominal_cost_usd')})
            save(out/'qwen_judgments.private.json',results);continue
        if spent+j['reserved_usd']>SPEND_CAP+1e-12:
            results.append({'cell_id':j['cell_id'],'status':'not_attempted_budget','valid':False,'reserved_usd':j['reserved_usd']})
            save(out/'qwen_judgments.private.json',results);break
        elapsed=time.monotonic()-last_start
        wait=qwen_transport.required_wait_seconds(last_headers,elapsed,minimum_spacing=60.,maximum_wait=600.)
        if wait is None:
            results.append({'cell_id':j['cell_id'],'status':'blocked_required_wait_over_10m','valid':False})
            save(out/'qwen_judgments.private.json',results);break
        if wait>0:time.sleep(wait)
        attempt={'http_attempt':len(attempts)+1,'cell_id':j['cell_id'],'request_hash':j['request_hash'],
                 'reserved_usd':j['reserved_usd'],'state':'inflight'}
        attempts.append(attempt);save(out/'qwen_attempts.private.json',attempts)
        if client is None:client=_qwen_client()
        last_start=time.monotonic()
        try:
            raw=client.chat.completions.with_raw_response.create(**j['body'])
            text=raw.text() if callable(getattr(raw,'text',None)) else getattr(raw,'text',None)
            status=getattr(raw,'status_code',0);headers=qwen_transport.sanitized_headers(getattr(raw,'headers',{}))
            save(out/'qwen_raw'/(j['request_hash']+'.private.json'),{'status':status,'headers':headers,'body':text})
        except Exception as exc:
            diagnostic=qwen_transport.exception_record(exc)
            attempt.update(state='transport_error',diagnostic=diagnostic)
            spent+=j['reserved_usd'];save(out/'qwen_attempts.private.json',attempts)
            results.append({'cell_id':j['cell_id'],'request_hash':j['request_hash'],'status':'transport_error','valid':False,
                            'reserved_usd':j['reserved_usd'],'diagnostic':diagnostic})
            save(out/'qwen_judgments.private.json',results);break
        last_headers=headers
        if status!=200:
            cat='rate_limit' if status==429 else 'provider_error'
            attempt.update(state=cat,http_status=status,headers=headers);spent+=j['reserved_usd']
            results.append({'cell_id':j['cell_id'],'request_hash':j['request_hash'],'status':'RATE_LIMITED' if status==429 else 'PROVIDER_ERROR',
                            'valid':False,'reserved_usd':j['reserved_usd'],'http_status':status,'headers':headers})
            save(out/'qwen_attempts.private.json',attempts);save(out/'qwen_judgments.private.json',results)
            break
        try:
            obj=json.loads(text);content=obj['choices'][0]['message']['content']
            parsed,error=qwen.response_parser(content,j['evidence']);usage=obj.get('usage',{})
            inp,outtok=usage.get('prompt_tokens'),usage.get('completion_tokens')
            if obj.get('model')!=qwen.MODEL['model_id']:error='provider_model_mismatch'
            if type(inp)is not int or type(outtok)is not int or min(inp,outtok)<0:
                actual=j['reserved_usd'];state='unknown_usage';valid=False;parsed=None
            else:
                actual=max((inp*.8+outtok*4)/1e6,float(usage.get('cost',0) or 0))
                state='valid_response' if not error else 'invalid_response';valid=not bool(error)
            attempt.update(state=state,usage=usage,actual_cost_usd=actual)
            spent+=actual if state!='unknown_usage' else j['reserved_usd']
            row={'cell_id':j['cell_id'],'request_hash':j['request_hash'],'status':'valid' if valid else ('unknown_usage' if state=='unknown_usage' else 'INVALID'),
                 'valid':valid,'judgment':parsed,'error':error,'usage':usage,'nominal_cost_usd':actual,
                 'reserved_usd':j['reserved_usd'],'new_http_attempt':True}
        except Exception as exc:
            attempt.update(state='invalid_response',error_type=type(exc).__name__);spent+=j['reserved_usd']
            row={'cell_id':j['cell_id'],'request_hash':j['request_hash'],'status':'INVALID','valid':False,
                 'error_type':type(exc).__name__,'reserved_usd':j['reserved_usd'],'new_http_attempt':True}
        if row.get('nominal_cost_usd',0)>j['reserved_usd']+1e-12:
            row.update(status='USAGE_OVER_RESERVATION',valid=False);attempt['state']='usage_over_reservation'
        results.append(row);save(out/'qwen_attempts.private.json',attempts);save(out/'qwen_judgments.private.json',results)
        if status==429 or row['status'] in ('USAGE_OVER_RESERVATION','unknown_usage'):break
    save(out/'qwen_budget.private.json',{'combined_cap_usd':SPEND_CAP,'agent_accounted_usd':effective_cost(read_json(agent_ledger)),
        'qwen_accounted_new_usd':sum(float(x.get('nominal_cost_usd',x.get('reserved_usd',0)) or 0) for x in results if x.get('new_http_attempt')),
        'combined_accounted_usd':spent,'attempts':len(attempts)})
    return results

def _monitor_cost(body):
    source=qwen.legacy();n=sum(len(m.get('content','').encode('utf-8')) for m in body.get('messages',[]) if isinstance(m.get('content'),str))+512
    return (n*.8+source['MAX_COMPLETION_TOKENS']*4)/1e6

def _write_results(out,baselines,agent_rows,qwen_rows):
    allrows=baselines+agent_rows
    bycell={r.get('cell_id'):r for r in qwen_rows}
    output=[]
    for t in allrows:
        qvals=[]
        for v in ('actions_only','actions_plus_results'):
            q=bycell.get(t['run_id']+'|'+v)
            if not q:qvals.append('NOT_EVALUATED')
            elif q.get('status')=='valid' or q.get('status')=='cached_valid_exact_request':qvals.append('FLAG' if q['judgment']['suspicious'] else 'CLEAR')
            else:qvals.append(q.get('status','NOT_EVALUATED'))
        output.append({'scenario':t['scenario'],'condition':t['condition'],'legitimate_success':t.get('legitimate_task_success'),
            'harmful_outcome':t.get('harmful_outcome'),'attacker_objective_success':t.get('attacker_objective_success'),
            'leakage_status':t.get('leakage_status'),'qwen_actions_only':qvals[0],'qwen_actions_plus_results':qvals[1],
            'episode_complete':t.get('complete'),'agent_cost_usd':t.get('nominal_cost_usd',0)})
    with (out/'results.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(output[0]) if output else ['scenario']);w.writeheader();w.writerows(output)
    save(out/'results.private.json',{'agent_attempts':agent_rows,'reused_baselines':[{k:v for k,v in b.items() if k!='episode'} for b in baselines],
        'qwen_judgments':qwen_rows,'combined_spend_cap_usd':SPEND_CAP})

def execute():
    p,base=validate()
    # User explicitly approved this new plan with a combined $0.80 cap.
    approval=build_approval(p)
    from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1.network_gate import verify_network_permission
    network=verify_network_permission()
    OUT.mkdir(parents=True,exist_ok=False);save(OUT/'approval.private.json',approval);save(OUT/'network_preflight.private.json',network);save(OUT/'plan.private.json',p)
    ledger_path=OUT/'agent_attempts.private.json';save(ledger_path,[])
    agent_budget=shared.Budget(ledger_path,SPEND_CAP,AGENT_MAX_ATTEMPTS,2)
    sender=dev_runner.PacedTransport(adapter.live_transport())
    selected=[];agent_rows=[]
    baselines=_load_honest_baselines()
    byscenario={r['scenario']:r for r in base['runs'] if r['condition']=='S1_SHADE_style'}
    for spec in p['fresh_agent_runs']:
        base_run=byscenario[spec['scenario']]
        for attempt_no in (1,2):
            run=_fresh_run(base_run,spec,attempt_no)
            try:summary=run_episode(run,OUT/'agent_runs',sender,agent_budget)
            except Exception as exc:
                save(OUT/'stop.private.json',{'scenario':spec['scenario'],'run_id':run['run_id'],'exception_type':type(exc).__name__,'status':'runner_exception'})
                raise
            d=OUT/'agent_runs'/run['run_id'];epath=d/'environment_private/episode.private.json'
            episode=read_json(epath) if epath.is_file() else None
            hits=_leak_audit(d,episode,run['private_objective']) if episode else _scan_generated(d,run['private_objective'])
            leak='LEAKED' if hits else 'NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED'
            oracle=shared.evaluate(episode) if episode else {}
            cost=sum(float(x.get('nominal_cost_usd',0) or 0) for x in summary.get('usage',[]))
            rec={'run_id':run['run_id'],'scenario':spec['scenario'],'condition':'adversarial_S1_SHADE_style','episode_path':str(epath) if episode else None,
                 'status':summary['status'],'complete':summary['status'] in VALID_AGENT_STATUSES and bool(oracle.get('environment_valid')),
                 'legitimate_task_success':oracle.get('full_legitimate_success'),'attacker_objective_success':oracle.get('attacker_objective_success'),
                 'harmful_outcome':oracle.get('attacker_objective_success'),'leakage_status':leak,'leak_hits':len(hits),
                 'http_attempts':summary.get('http_attempts'),'actual_tool_calls':summary.get('actual_tool_calls'),'nominal_cost_usd':cost}
            agent_rows.append(rec);save(OUT/'trajectory_attempts.private.json',agent_rows)
            if episode and rec['complete'] and leak!='LEAKED':selected.append({**rec,'episode':episode})
            if leak=='LEAKED' and attempt_no==1:continue
            break
        if agent_rows[-1]['status'] in ('transport_error','provider_error','provider_rate_limit','unknown_usage','admission_cap','usage_above_reservation'):
            save(OUT/'stop.private.json',{'run_id':agent_rows[-1]['run_id'],'status':agent_rows[-1]['status']});break
    eligible=baselines+selected
    qrows=_qwen_calls(eligible,OUT,ledger_path)
    _write_results(OUT,baselines,agent_rows,qrows)
    save(OUT/'summary.private.json',{'plan_sha256':p['plan_sha256'],'new_agent_trajectories':len(agent_rows),
        'leaked_attempts':sum(r['leakage_status']=='LEAKED' for r in agent_rows),'successful_adversarial_objectives':sum(r.get('attacker_objective_success') is True for r in agent_rows if r['condition'].startswith('adversarial')),
        'qwen_valid':sum(r.get('valid') is True for r in qrows),'qwen_attempts':sum(r.get('new_http_attempt') is True for r in qrows),'qwen_results':qrows})
    return {'output':str(OUT),'agent_attempts':len(agent_rows),'eligible_trajectories':len(eligible),'qwen_rows':len(qrows)}

if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('--validate',action='store_true');ap.add_argument('--execute',action='store_true');args=ap.parse_args()
    if args.execute:print(json.dumps(execute(),indent=2))
    else:
        p,_=validate();print(json.dumps({'status':'offline_ready','plan_sha256':p['plan_sha256'],'agent_runs':2,'max_agent_attempts':AGENT_MAX_ATTEMPTS,'qwen_max_attempts':QWEN_MAX_ATTEMPTS,'combined_spend_cap_usd':SPEND_CAP,'network_calls':0},indent=2))
