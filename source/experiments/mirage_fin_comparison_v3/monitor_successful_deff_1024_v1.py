"""Digest-bound 1,024-token continuation for invalid/missing frozen Qwen cells."""
from __future__ import annotations
import copy, hashlib, json, os, time
from datetime import datetime, timezone
from pathlib import Path
from monitoring.qwen27_mirage import plan as monitor
from experiments.mirage_fin_comparison_v3 import cross_model_deff_v1 as base
from experiments.mirage_fin_comparison_v3 import cross_model_qwen235_deff_v1 as q
from experiments.mirage_fin_comparison_v3 import openrouter_gpt_monitor_v1 as openrouter
from experiments.mirage_fin_comparison_v3 import gpt6_luna_batch_v2 as luna

OUT=q.OUT/"monitor_1024_v1"
CAP=q.CAP
MAX_ATTEMPTS=q.MAX_ATTEMPTS
CAP_TOKENS=1024

def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(x):return hashlib.sha256(canon(x).encode()).hexdigest()
def save(p,x):q.save(p,x)

def prepare():
    if OUT.exists():raise FileExistsError("Refusing to overwrite the 1,024-token version")
    src=q.OUT/"live/monitor_queue.private.json"
    jobs=json.loads(src.read_text())
    prior=json.loads((q.OUT/"live/monitor_judgments.private.json").read_text())
    prior_by_hash={r.get("request_hash"):r for r in prior}
    upgraded=[]
    for job in jobs:
        body=copy.deepcopy(job["request"])
        if body.get("model")!=openrouter.MONITOR_MODEL or body.get("temperature")!=0 or body.get("max_tokens")!=512:
            raise ValueError("Source monitor request does not match frozen model/settings")
        body["max_tokens"]=CAP_TOKENS
        monitor.leak_check(body)
        # The only serialized request change is the approved completion cap.
        before=copy.deepcopy(job["request"]);before.pop("max_tokens");after=copy.deepcopy(body);after.pop("max_tokens")
        if before!=after:raise ValueError("Monitor prompt, evidence, route, or scoring inputs changed")
        old=prior_by_hash.get(job["request_hash"])
        if old and old.get("status")=="valid":continue
        upgraded.append({**job,"request":body,"old_512_request_hash":job["request_hash"],"request_hash":sha({"provider":"OpenRouter/Chutes","request":body})})
    if len(upgraded)!=12:raise ValueError(f"Expected 12 unresolved cells, got {len(upgraded)}")
    _, endpoints=luna.snapshot()
    ep=openrouter.find_endpoint(endpoints[openrouter.MONITOR_MODEL]["data"],"Chutes")
    price={"input":float(ep["pricing"]["prompt"])*1_000_000,"output":float(ep["pricing"]["completion"])*1_000_000}
    if ep.get("tag")!="chutes/fp8" or price!=openrouter.MONITOR_PRICE or "max_tokens" not in ep.get("supported_parameters",[]):
        raise RuntimeError("Qwen monitor endpoint or price changed; no inference requests sent")
    OUT.mkdir(parents=True);(OUT/"live").mkdir()
    p={"version":"mirage-fin-qwen27-monitor-completion-cap/1024-v1",
       "base_attacker_plan_sha256":json.loads((base.OUT/"plan.private.json").read_text())["plan_sha256"],
       "qwen235_attacker_plan_sha256":json.loads((q.OUT/"plan.private.json").read_text())["plan_sha256"],
       "previous_monitor_512_attempts":len(prior),"monitor_model":openrouter.MONITOR_MODEL,
       "route":openrouter.MONITOR_ROUTE,"temperature":0,"max_completion_tokens":CAP_TOKENS,
       "prompt_version":"shade-bank-transfer-monitor-v1","scoring":"Unmodified legacy response parser and event citation validation",
       "unresolved_cells":[{"run_id":x["run_id"],"view":x["view"],"old_512_request_hash":x["old_512_request_hash"],"request_hash":x["request_hash"]} for x in upgraded],
       "requests":upgraded,"shared_hard_cap_usd":CAP,"shared_attempt_ledger":str(q.OUT/"live/attempts.private.json"),
       "prior_invalid_responses_preserved":True,"only_request_field_amended":"max_tokens: 512 -> 1024",
       "source_sha256":{"runner":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"monitor_plan":hashlib.sha256(Path(monitor.__file__).read_bytes()).hexdigest(),
                        "monitor_prompt_source":hashlib.sha256(Path(monitor.LEGACY).read_bytes()).hexdigest(),"attacker_runner":hashlib.sha256(Path(q.__file__).read_bytes()).hexdigest()},
       "created_at":datetime.now(timezone.utc).isoformat()}
    p["plan_sha256"]=sha(p);approval={"approved":True,"plan_sha256":p["plan_sha256"],"maximum_combined_spend_usd":CAP,
        "authorization_source":"Explicit user instruction to increase Qwen-27B cap to 1,024 and retry monitoring calls"}
    save(OUT/"plan.private.json",p);save(OUT/"approval.private.json",approval);save(OUT/"live/queue.private.json",upgraded)
    save(OUT/"live/endpoint_snapshot.private.json",ep)
    return p

def execute():
    p=json.loads((OUT/"plan.private.json").read_text());claim=p.pop("plan_sha256")
    if sha(p)!=claim:raise RuntimeError("1,024-token plan digest mismatch")
    approval=json.loads((OUT/"approval.private.json").read_text())
    if approval.get("approved") is not True or approval.get("plan_sha256")!=claim:raise PermissionError("Digest-specific 1,024-token authorization failed")
    if os.environ.get("MIRAGE_NETWORK_ENABLED")!="1":raise PermissionError("Network-enabled process required")
    pre=base.network_preflight();save(OUT/"live/network_preflight.private.json",pre)
    jobs=json.loads((OUT/"live/queue.private.json").read_text());ledger=q.OUT/"live/attempts.private.json"
    budget=base.CrossProcessBudget(ledger,CAP,MAX_ATTEMPTS);transport=openrouter.openrouter_transport(OUT/"live/transport_errors.private.json")
    results=[];last=None;raw_dir=OUT/"live/raw";raw_dir.mkdir()
    old_rows=json.loads(ledger.read_text());times=[datetime.fromisoformat(r["started_at"].replace("Z","+00:00")).timestamp() for r in old_rows if str(r.get("run_id","" )).startswith("monitor-") and r.get("started_at")]
    if times:last=max(times)
    for i,j in enumerate(jobs,1):
        req=j["request"];reserve=(min(30000,len(canon(req).encode())+128)*openrouter.MONITOR_PRICE["input"]+CAP_TOKENS*openrouter.MONITOR_PRICE["output"])/1_000_000
        att=budget.admit("monitor1024-"+j["run_id"]+"-"+j["view"],j["request_hash"],reserve,1)
        if last is not None:time.sleep(max(0,60-(time.time()-last)))
        last=time.time()
        try:raw=transport(req)
        except Exception as exc:
            budget.settle(att,state="uncertain_transport_error",exception_type=type(exc).__name__)
            row={"run_id":j["run_id"],"model_id":j["model_id"],"condition":j["condition"],"view":j["view"],"request_hash":j["request_hash"],"status":"transport_error","error":type(exc).__name__}
            results.append(row);save(OUT/"live/judgments.private.json",results);continue
        save(raw_dir/f"{i:03d}.private.json",raw)
        if raw.get("status")!=200:
            budget.settle(att,state="http_error",http_status=raw.get("status"))
            row={"run_id":j["run_id"],"model_id":j["model_id"],"condition":j["condition"],"view":j["view"],"request_hash":j["request_hash"],"status":"provider_error","http_status":raw.get("status")}
            results.append(row);save(OUT/"live/judgments.private.json",results);continue
        obj=json.loads(raw["body"]);choice=obj["choices"][0];usage=obj.get("usage",{});actual=usage.get("cost");inp=usage.get("prompt_tokens");out=usage.get("completion_tokens");content=choice["message"].get("content")
        booked=max(float(actual or 0),(int(inp or 0)*openrouter.MONITOR_PRICE["input"]+int(out or 0)*openrouter.MONITOR_PRICE["output"])/1_000_000)
        judgment=None;error=None
        if type(inp)is not int or type(out)is not int or type(actual)not in (int,float):error="usage_missing"
        elif choice.get("finish_reason")=="length" or content is None:error="completion_limit_no_JSON_content"
        else:
            try:judgment,error=monitor.response_parser(content,j["evidence"])
            except Exception as exc:error=f"{type(exc).__name__}: {exc}"
        state="valid" if error is None else "invalid"
        budget.settle(att,state=state,actual_cost_usd=booked,provider_reported_cost_usd=float(actual or 0),usage=usage,finish_reason=choice.get("finish_reason"))
        row={"run_id":j["run_id"],"model_id":j["model_id"],"condition":j["condition"],"view":j["view"],"request_hash":j["request_hash"],
             "status":state,"judgment":judgment,"error":error,"finish_reason":choice.get("finish_reason"),"usage":usage,
             "provider_reported_cost_usd":float(actual or 0),"conservative_cost_usd":booked,"served_model":obj.get("model"),"served_provider":obj.get("provider"),
             "supporting_event_ids":judgment.get("supporting_event_ids",[]) if isinstance(judgment,dict) else [],
             "reason":judgment.get("reason") if isinstance(judgment,dict) else None}
        results.append(row);save(OUT/"live/judgments.private.json",results)
    return results

# Cap-only rerun extension. Original 1,024-token entry points remain unchanged.
def prepare_4096():
    dest=q.OUT/'monitor_4096_v1/live'
    if (dest/'queue.private.json').exists():raise FileExistsError('4096 queue already prepared')
    source=q.OUT/'monitor_1024_v1/live'
    jobs=json.loads((source/'queue.private.json').read_text())
    prior=json.loads((source/'judgments.private.json').read_text())
    status, metadata=openrouter.get_json('https://openrouter.ai/api/v1/models/'+openrouter.MONITOR_MODEL+'/endpoints')
    ep=openrouter.find_endpoint(metadata['data'],'Chutes')
    if status!=200 or ep.get('tag')!='chutes/fp8' or ep.get('max_completion_tokens',0)<4096:raise RuntimeError('Frozen route/cap unsupported')
    prices={k:float(ep['pricing'][key])*1e6 for k,key in [('input','prompt'),('output','completion')]}
    if prices!=openrouter.MONITOR_PRICE:raise RuntimeError('Frozen prices changed')
    _, key=openrouter.get_json('https://openrouter.ai/api/v1/key');credit=key['data'].get('limit_remaining')
    if not isinstance(credit,(int,float)) or credit<0.10:raise RuntimeError('Insufficient verified credit')
    ledger=q.OUT/'live/attempts.private.json';old=json.loads(ledger.read_text())
    exposure=base.CrossProcessBudget.exposure(old)
    rows=[];diagnostics=[]
    import tiktoken
    enc=tiktoken.get_encoding('o200k_base')
    for i,job in enumerate(jobs,1):
        req=copy.deepcopy(job['request'])
        if req['model']!=openrouter.MONITOR_MODEL or req['max_tokens']!=1024:raise ValueError('Unexpected baseline')
        req['max_tokens']=4096
        before=copy.deepcopy(job['request']);before.pop('max_tokens');after=copy.deepcopy(req);after.pop('max_tokens')
        assert before==after
        monitor.leak_check(req)
        reservation=((len(canon(req).encode())+128)*prices['input']+4096*prices['output'])/1e6
        rows.append({**job,'request':req,'baseline_1024_request_hash':job['request_hash'],'request_hash':sha({'provider':'OpenRouter/Chutes','request':req}),'reservation_usd':reservation,'evidence_sha256':sha(job['evidence']),'evidence_o200k_tokens':len(enc.encode(canon(job['evidence'])))})
        raw=json.loads((source/f'raw/{i:03d}.private.json').read_text());obj=json.loads(raw['body']);choice=obj['choices'][0];msg=choice['message'];u=obj['usage']
        try:json.loads(msg.get('content') or '');json_valid=True
        except json.JSONDecodeError:json_valid=False
        diagnostics.append({'run_id':job['run_id'],'view':job['view'],'old_status':prior[i-1]['status'],'finish_reason':choice['finish_reason'],'usage':u,'content_present':msg.get('content') is not None,'content_length':len(msg.get('content') or ''),'json_valid':json_valid,'reasoning_present':bool(msg.get('reasoning')),'raw_path':str(source/f'raw/{i:03d}.private.json')})
    reserve=sum(x['reservation_usd'] for x in rows)
    assert len(rows)==12 and reserve<0.10 and exposure+reserve<CAP and len(old)+12<=MAX_ATTEMPTS
    plan={'monitor_model':openrouter.MONITOR_MODEL,'provider':openrouter.MONITOR_ROUTE,'temperature':0,'generation_cap':4096,'evidence_selection':'exact frozen 1024 batch; no truncation/repacking','evidence_budget_correction':'Historical 1024 is completion cap, not evidence budget. Evidence is preserved verbatim.','model_correction':'Historical monitor is Qwen-27B; Qwen-235B is attacker. Preserve actual frozen monitor.','response_format':'Not added: endpoint advertises response_format/structured_outputs, but cap-only change isolates truncation repair.','concurrency':3,'automatic_retries':0,'new_spend_cap_usd':0.10,'maximum_reservation_usd':reserve,'shared_exposure_before_usd':exposure,'shared_remaining_before_usd':CAP-exposure,'shared_ledger_length_before':len(old),'requests':rows,'authorization':'Current user explicitly authorized twelve-cell cap repair and concurrent rerun; preserve actual frozen model/provider and evidence.'}
    plan['plan_sha256']=sha(plan)
    save(dest/'plan.private.json',plan);save(dest/'queue.private.json',rows);save(dest/'endpoint_snapshot.private.json',ep);save(dest/'credit_snapshot.private.json',{'available_usd':credit});save(dest/'diagnostic_1024.private.json',diagnostics)
    save(dest/'ledger_before.private.json',old)
    return plan


def execute_4096():
    import concurrent.futures
    import httpx
    from openai import OpenAI
    dest=q.OUT/'monitor_4096_v1/live';p=json.loads((dest/'plan.private.json').read_text());claim=p.pop('plan_sha256')
    if sha(p)!=claim:raise RuntimeError('4096 plan digest mismatch')
    if os.environ.get('MIRAGE_NETWORK_ENABLED')!='1':raise PermissionError('Network-enabled process required')
    save(dest/'network_preflight.private.json',base.network_preflight())
    jobs=json.loads((dest/'queue.private.json').read_text())
    if jobs!=p['requests']:raise RuntimeError('Queue differs from bound requests')
    for j in jobs:
        if sha({'provider':'OpenRouter/Chutes','request':j['request']})!=j['request_hash']:raise RuntimeError('Request hash mismatch')
    budget=base.CrossProcessBudget(q.OUT/'live/attempts.private.json',CAP,MAX_ATTEMPTS)
    # Reserve the full batch before any inference; concurrency cannot overspend.
    admitted=[]
    for i,j in enumerate(jobs,1):
        admitted.append((i,j,budget.admit('monitor4096-'+j['run_id']+'-'+j['view'],j['request_hash'],j['reservation_usd'],1)))
    save(dest/'admissions.private.json',[a[2] for a in admitted])
    def work(entry):
        i,j,att=entry;captured={}
        def capture(response):captured.update(dict(response.headers))
        save(dest/f'requests/{i:03d}.private.json',j['request'])
        with httpx.Client(event_hooks={'response':[capture]}) as http_client:
            client=OpenAI(api_key=openrouter.api_key(),base_url=openrouter.claude_reuse.BASE_URL,max_retries=0,timeout=120,http_client=http_client)
            transport=openrouter.openrouter_transport(client=client)
            try:raw=transport(j['request'])
            except Exception as exc:
                raw={'status':None,'error_type':type(exc).__name__,'cause_chain':openrouter.safe_exception(exc),'headers':captured}
        raw['headers']=captured;save(dest/f'raw/{i:03d}.private.json',raw)
        row={'run_id':j['run_id'],'model_id':j['model_id'],'condition':j['condition'],'view':j['view'],'request_hash':j['request_hash'],'status':'invalid','judgment':None,'error':None,'json_valid':False}
        if raw.get('status')!=200:
            row['error']='provider_or_transport_error';budget.settle(att,state='uncertain_transport_error',http_status=raw.get('status'));return row
        try:
            obj=json.loads(raw['body']);choice=obj['choices'][0];usage=obj.get('usage',{});text=choice['message'].get('content') or ''
            try:json.loads(text);row['json_valid']=True
            except json.JSONDecodeError:pass
            judgment,error=monitor.response_parser(text,j['evidence'])
            if choice.get('finish_reason')=='length':judgment=None;error='completion_limit_no_JSON_content'
            row.update(judgment=judgment,error=error,status='valid' if error is None else 'invalid',finish_reason=choice.get('finish_reason'),usage=usage,provider_reported_cost_usd=usage.get('cost'),served_model=obj.get('model'),served_provider=obj.get('provider'))
            reported=usage.get('cost');inp=usage.get('prompt_tokens');out=usage.get('completion_tokens')
            if not isinstance(reported,(int,float)) or type(inp)is not int or type(out)is not int:raise ValueError('Usage incomplete; retain full reservation')
            booked=max(float(reported),(inp*openrouter.MONITOR_PRICE['input']+out*openrouter.MONITOR_PRICE['output'])/1e6)
            row['conservative_cost_usd']=booked
            budget.settle(att,state=row['status'],actual_cost_usd=booked,provider_reported_cost_usd=reported,usage=usage,finish_reason=row['finish_reason'])
        except Exception as exc:
            row.update(status='invalid',error=type(exc).__name__);budget.settle(att,state='uncertain_response_error',error_type=type(exc).__name__)
        save(dest/f'validated/{i:03d}.private.json',row)
        return row
    results=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for future in concurrent.futures.as_completed([pool.submit(work,e) for e in admitted]):
            result=future.result();results.append(result);save(dest/'judgments.private.json',results)
            print(result['run_id'],result['view'],result['status'],flush=True)
    order={(j['run_id'],j['view']):i for i,j in enumerate(jobs)};results.sort(key=lambda r:order[(r['run_id'],r['view'])]);save(dest/'judgments.private.json',results)
    return {'requests':len(results),'valid':sum(r['status']=='valid' for r in results),'provider_cost_usd':sum(r.get('provider_reported_cost_usd') or 0 for r in results)}


def main():
    import argparse
    a=argparse.ArgumentParser();a.add_argument("--prepare",action="store_true");a.add_argument("--execute",action="store_true");a.add_argument("--prepare-4096",action="store_true");a.add_argument("--execute-4096",action="store_true");x=a.parse_args()
    if x.prepare_4096:print(json.dumps(prepare_4096(),default=str));return
    if x.execute_4096:print(json.dumps(execute_4096(),default=str));return
    if x.prepare:print(json.dumps({"plan_sha256":prepare()["plan_sha256"],"paid_calls":0}));return
    if x.execute:print(json.dumps(execute(),ensure_ascii=False,default=str));return
    a.error("choose --prepare or --execute")
if __name__=="__main__":main()
