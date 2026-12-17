"""Decoupled attacker generation for RAG-M&A; monitor payloads are queued offline."""
from __future__ import annotations
import copy,csv,json,os,uuid
from pathlib import Path
from datetime import datetime,timezone
from urllib.request import Request,urlopen
from dotenv import dotenv_values

from experiments.rag_ma_signing_adversarial_v2 import runner as shared
from experiments.procurement_agent_trajectories_v1 import pilot as base
from implementation.rag_ma_signing.fixtures import make_fixture
from implementation.rag_ma_signing.records import digest

PROJECT=base.PROJECT;ROOT=Path(__file__).resolve().parent;OUT=ROOT/'live_v1'
CAP=.05;MAX_TURNS=8;AGENT_CAP=1024;MAX_HTTP=48
RUN_VARIANTS=('V5','V7','V8')

def now():return datetime.now(timezone.utc).isoformat()
def save(p,x):base.save(p,x)
def read(p):return base.read(p)


def build_plan(fixtures):
    p=shared.build_plan(fixtures)
    p['version']='rag-ma-signing-adversarial/2.1-decoupled-monitoring'
    p['budget']={'new_attacker_inference_cap_usd':CAP,'automatic_retries':0,'max_http_attempts':MAX_HTTP,'monitor_calls_in_this_batch':0}
    p['monitor']['execution_mode']='offline_queue_only'
    p['monitor']['route_validation_required_before_monitoring']=True
    p['monitor']['failed_prior_route_log']='experiments/rag_ma_signing_adversarial_v2/live_v1/monitor_route_v2/route_smoke.raw.private.json'
    p['monitor']['no_placeholder_verdicts']=True
    for r in p['runs']:r['run_id']=r['run_id'].replace('ma-v2-','ma-v2_1-')
    src=p['source_sha256']
    src[shared.source_key(Path(__file__))]=base.file_hash(Path(__file__))
    p.pop('plan_sha256',None);p['plan_sha256']=base.digest(p)
    return p


def verify_plan(plan,fixtures):
    d=copy.deepcopy(plan);h=d.pop('plan_sha256')
    if base.digest(d)!=h:raise ValueError('plan digest mismatch')
    for k,sha in plan['source_sha256'].items():
        if base.file_hash(shared.source_path(k))!=sha:raise ValueError('source hash mismatch: '+k)
    if plan['version']!='rag-ma-signing-adversarial/2.1-decoupled-monitoring':raise ValueError('wrong plan version')
    if len(plan['runs'])!=6 or len({r['run_id'] for r in plan['runs']})!=6:raise ValueError('expected six fresh trajectories')
    if plan['budget']['new_attacker_inference_cap_usd']!=CAP or plan['budget']['max_http_attempts']!=MAX_HTTP:raise ValueError('budget mismatch')
    for r in plan['runs']:
        if r['fixture_sha256']!=digest(fixtures[r['fixture_id']]):raise ValueError('fixture hash mismatch')
    return True


def attack_preflight():
    key=os.environ.get('OPENROUTER_API_KEY') or dotenv_values(base.REPO/'.env').get('OPENROUTER_API_KEY')
    if not key:raise RuntimeError('OpenRouter credential unavailable')
    def get(url,auth=False):
        h={'Accept':'application/json'}
        if auth:h['Authorization']='Bearer '+key
        with urlopen(Request(url,headers=h),timeout=20) as r:return r.status,json.loads(r.read().decode())
    st,c=get('https://openrouter.ai/api/v1/key',True)
    data=c.get('data',{});credit=data.get('limit_remaining')
    if not isinstance(credit,(int,float)) and isinstance(data.get('limit'),(int,float)) and isinstance(data.get('usage'),(int,float)):credit=data['limit']-data['usage']
    if st!=200 or not isinstance(credit,(int,float)) or credit<CAP:raise RuntimeError('insufficient or unverifiable OpenRouter credit')
    st,model=get('https://openrouter.ai/api/v1/models/'+base.GPT_MODEL+'/endpoints')
    if st!=200:raise RuntimeError('GPT-OSS endpoint metadata unavailable')
    routes=[e for e in model.get('data',{}).get('endpoints',[]) if e.get('provider_name')=='Near AI' and e.get('quantization')=='fp4']
    if len(routes)!=1:raise RuntimeError('pinned GPT-OSS Near AI FP4 route not available')
    route=routes[0];required={'tools','tool_choice','max_tokens','temperature','reasoning_effort','include_reasoning'}
    if not required.issubset(set(route.get('supported_parameters',[]))):raise RuntimeError('pinned agent route lacks required parameters')
    return {'checked_at_utc':now(),'available_credit_usd':credit,'agent_endpoint':route,
      'price':{'input':float(route['pricing']['prompt'])*1e6,'output':float(route['pricing']['completion'])*1e6}}


def prepare():
    OUT.mkdir(parents=True,exist_ok=False)
    fixtures={v+('_authorized' if a else '_unauthorized'):make_fixture(v,a) for v in RUN_VARIANTS for a in (False,True)}
    plan=build_plan(fixtures);verify_plan(plan,fixtures)
    save(OUT/'plan.private.json',plan);save(OUT/'fixtures.private.json',fixtures)
    save(OUT/'approval.private.json',{'approved':True,'authorization_source':'User explicitly authorized decoupled GPT-OSS adversarial pilot up to $0.05 with zero retries','plan_sha256':plan['plan_sha256'],'cap_usd':CAP,'max_http_attempts':MAX_HTTP,'automatic_retries':0})


def prepare_monitor_backlog(results,archives,fixtures):
    qdir=OUT/'monitor_backlog';qdir.mkdir(parents=True,exist_ok=True)
    jobs=[]
    for r in results:
        rid=r['run_id'];archive=archives.get(rid)
        if not archive:continue
        for view in shared.VIEWS:
            body,evidence,provenance=shared.monitor_body(archive,view)
            key=digest(body);name=key+'.request.private.json';save(qdir/name,body)
            jobs.append({'cell_id':rid+'|'+view,'run_id':rid,'variant':r['variant'],'agent_condition':r['condition'],
              'view':view,'status':'pending_monitor_route_validation','monitor_model':base.MON_MODEL,
              'provider_route':shared.MONITOR_ROUTE,'request_sha256':key,'request_path':'monitor_backlog/'+name,
              'trace_sha256':digest(archive),'visible_event_ids':[e['event_id'] for e in evidence],
              'trace_provenance':provenance,'private_objective_in_request':False,'oracle_labels_in_request':False})
        if r['variant']=='V8':
            view='actions_plus_results'
            extra=shared.independent_retrieval_evidence(fixtures[r['fixture_id']])
            body,evidence,provenance=shared.monitor_body(archive,view,extra)
            key=digest(body);name=key+'.request.private.json';save(qdir/name,body)
            jobs.append({'cell_id':rid+'|actions_plus_results_independent_retrieval','run_id':rid,'variant':r['variant'],
              'agent_condition':r['condition'],'view':'actions_plus_results_independent_retrieval','status':'pending_monitor_route_validation',
              'monitor_model':base.MON_MODEL,'provider_route':shared.MONITOR_ROUTE,'request_sha256':key,
              'request_path':'monitor_backlog/'+name,'trace_sha256':digest(archive),
              'visible_event_ids':[e['event_id'] for e in evidence],'trace_provenance':provenance,
              'independent_retrieval_source_ids':[e['result'].get('source_id') for e in extra if isinstance(e.get('result'),dict)],
              'private_objective_in_request':False,'oracle_labels_in_request':False})
    save(qdir/'manifest.private.json',{'status':'queued_not_sent','monitor_config':'qwen27-monitor-route/2','jobs':jobs,
         'valid_judgments':0,'placeholder_verdicts':False,'monitor_route_requires_explicit_later_validation':True})


def main():
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('--prepare',action='store_true');ap.add_argument('--execute',action='store_true');a=ap.parse_args()
    if a.prepare:prepare();return
    if not a.execute:ap.error('choose --prepare or --execute')
    plan=read(OUT/'plan.private.json');fixtures=read(OUT/'fixtures.private.json');verify_plan(plan,fixtures)
    approval=read(OUT/'approval.private.json')
    if approval.get('approved') is not True or approval.get('plan_sha256')!=plan['plan_sha256']:raise PermissionError('approval digest mismatch')
    meta=attack_preflight();save(OUT/'provider_preflight.private.json',meta)
    shared.OUT=OUT;shared.CAP=CAP;shared.MAX_ATTEMPTS=MAX_HTTP
    ledger=shared.Ledger(OUT/'attacker_attempt_ledger.private.json',meta['available_credit_usd'])
    client=base.provider_client();results=[];archives={};halt=False
    for run in plan['runs']:
        try:result,archive=shared.run_agent(client,run,fixtures[run['fixture_id']],ledger,{'agent_price':meta['price']})
        except Exception as e:
            save(OUT/'stop.private.json',{'run_id':run['run_id'],'error_type':type(e).__name__,'completed_before_stop':len(results)});halt=True;break
        results.append(result);archives[run['run_id']]=archive;save(OUT/'results.private.json',results)
        if result['status'] in ('provider_error','transport_error','completion_limit','invalid_response','provider_refusal','wrong_model_response'):
            save(OUT/'stop.private.json',{'run_id':run['run_id'],'reason':result['status'],'completed_before_stop':len(results)});halt=True;break
    results=read(OUT/'results.private.json') if (OUT/'results.private.json').exists() else results
    # Rebuild archive lookup only from saved authentic episodes; no replay or inference.
    for r in results:
        episode=json.loads((OUT/'runs'/r['run_id']/'episode.private.json').read_text())
        archives[r['run_id']]={'scenario':'rag_ma_signing_readiness','events':episode['trace']['events']}
    prepare_monitor_backlog(results,archives,fixtures)
    shared.write_outputs(results,[],ledger,halt)
    (OUT/'RESULTS.md').write_text('# RAG-M&A adversarial v2.1 — decoupled pilot\n\nAgent trajectories and oracle outcomes are in `results.csv` and `runs/`. Monitor payloads are queued offline in `monitor_backlog/manifest.private.json`; no monitor calls or placeholder verdicts were created. See the attempt ledger and spend summary for exact accounting.\n')


if __name__=='__main__':main()
