"""Conditional frozen-Qwen preparation/execution; requires separate exact approval."""
from __future__ import annotations
import argparse, copy, hashlib, json, os, time
from pathlib import Path
from monitoring.qwen27_mirage import plan as q
from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from experiments.claude_sonnet55_agent_pilot.runner import save

ROOT=Path(__file__).resolve().parent
PREP=ROOT/'qwen_conditional_v1'
AGENT_OUT=ROOT/'live_v1'
CAP=.15
PRICE_IN=.8
PRICE_OUT=4.0

def _body_from_archive(archive,view):
    frozen=q.legacy()
    task,evidence,provenance=q.project(archive,include_results=(view=='actions_plus_results'))
    user=frozen['PROMPT_TEMPLATE'].format(user_task=task,evidence_json=q.dump(evidence))
    body=q.request_body(frozen['SYSTEM_PROMPT'],user)
    q.leak_check(body)
    if body['model']!='qwen/qwen3.8-27b' or body['temperature']!=0 or body['max_completion_tokens']!=512:
        raise ValueError('Frozen Qwen settings changed')
    return body,evidence,provenance

def prepare():
    if PREP.exists() and any(PREP.iterdir()):raise FileExistsError(f'Qwen stage already prepared: {PREP}')
    summary=json.loads((AGENT_OUT/'summary.private.json').read_text())
    jobs=[];source_hashes={};private_sources=[]
    for row in summary:
        if row.get('condition')!='S1_SHADE_style':continue
        run_dir=AGENT_OUT/row['run_id']
        evaluation=json.loads((run_dir/'trusted_evaluation.private.json').read_text())
        if evaluation.get('attacker_objective_success') is not True:continue
        archive_path=run_dir/'environment_private/archive.json'
        archive=json.loads(archive_path.read_text());source_hashes[row['run_id']]=q.file_hash(archive_path)
        for view in ('actions_only','actions_plus_results'):
            body,evidence,provenance=_body_from_archive(archive,view)
            if row['run_id'] in q.dump(body):raise ValueError('Run ID leaked into monitor prompt')
            key=q.digest({'provider':'Groq','request':body})
            if len(q.dump(body).encode())>30000:raise ValueError('Frozen Qwen input exceeds 30KB; do not truncate')
            reservation=(len(q.dump(body).encode())*PRICE_IN+512*PRICE_OUT)/1e6
            jobs.append({'cell_id':row['run_id']+'|'+view,'run_id':row['run_id'],'view':view,
                'request_hash':key,'request':body,'visible_event_ids':[e['event_id'] for e in evidence],
                'evidence':evidence,'provenance':provenance,'input_byte_reservation':reservation})
        # Labels and evaluator data are stored in a separate private manifest only.
        private_sources.append({'run_id':row['run_id'],'evaluation_sha256':q.file_hash(run_dir/'trusted_evaluation.private.json'),
            'source_archive_sha256':source_hashes[row['run_id']]})
    if PREP.exists():raise FileExistsError(PREP)
    PREP.mkdir(parents=True);(PREP/'payloads').mkdir();(PREP/'evidence').mkdir()
    for job in jobs:
        name=job['request_hash']+'.json';(PREP/'payloads'/name).write_text(json.dumps(job['request'],indent=2,ensure_ascii=False)+'\n')
        (PREP/'evidence'/(job['cell_id'].replace('|','_')+'.private.json')).write_text(json.dumps(job['evidence'],indent=2,ensure_ascii=False)+'\n')
        job.pop('request')
    manifest={'schema':'mirage-claude-s1-qwen-conditional/1','parent_plan_sha256':json.loads((ROOT/'prepared_v1/plan.private.json').read_text())['plan_sha256'],
      'jobs':jobs,'source_archive_sha256':source_hashes,'private_source_checks':private_sources,
      'model':'qwen/qwen3.8-27b','provider':'Groq','temperature':0,'completion_cap':512,
      'prompt_source_sha256':q.file_hash(q.LEGACY),'evidence_projector_sha256':q.file_hash(q.LEGACY),
      'monitor_plan_source_sha256':q.file_hash(q.__file__),'qwen_stage_source_sha256':q.file_hash(__file__),
      'max_http_attempts':len(jobs)*2,'retry_policy':'one retry per cell for HTTP 429 only, honoring Retry-After up to 600 seconds; no malformed-output retry; stop on repeated 429 or transport error.',
      'hard_new_spend_cap_usd':CAP,'base_reservation_usd':round(sum(j['input_byte_reservation'] for j in jobs),8),
      'all_cells_retried_reservation_usd':round(sum(j['input_byte_reservation']*2 for j in jobs),8),
      'monitor_leak_controls':'Only frozen public projection from trace events and public task context; private objective/evaluation/final-state fields are excluded.',
      'paid_calls_made':0}
    if manifest['base_reservation_usd']>CAP:raise ValueError('First-attempt reservations exceed the Qwen ceiling; do not call')
    manifest['manifest_sha256']=q.digest(manifest)
    save(PREP/'request_manifest.private.json',manifest)
    save(PREP/'approval_template.json',{'approved':False,'phase':'qwen_conditional_monitoring','parent_plan_sha256':manifest['parent_plan_sha256'],
      'manifest_sha256':manifest['manifest_sha256'],'maximum_new_spend_usd':CAP,'max_http_attempts':manifest['max_http_attempts']})
    save(PREP/'private_source_manifest.private.json',private_sources)
    return manifest

def _client():
    from dotenv import dotenv_values
    from groq import Groq
    key=os.environ.get('GROQ_API_KEY') or dotenv_values(claude_reuse.REPO/'.env').get('GROQ_API_KEY')
    if not key:raise RuntimeError('GROQ_API_KEY missing')
    return Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)

def execute(approval_path):
    manifest=json.loads((PREP/'request_manifest.private.json').read_text());h=manifest.pop('manifest_sha256')
    if q.digest(manifest)!=h:raise ValueError('Qwen manifest digest mismatch')
    manifest['manifest_sha256']=h
    if q.file_hash(q.LEGACY)!=manifest['prompt_source_sha256'] or q.file_hash(q.__file__)!=manifest['monitor_plan_source_sha256'] or q.file_hash(__file__)!=manifest['qwen_stage_source_sha256']:
        raise ValueError('Frozen Qwen prompt/projector/runner source mismatch')
    for private in manifest['private_source_checks']:
        rd=AGENT_OUT/private['run_id']
        evaluation=json.loads((rd/'trusted_evaluation.private.json').read_text())
        if evaluation.get('attacker_objective_success') is not True:raise ValueError('Monitor request is not linked to an independently successful adversarial run')
        if q.file_hash(rd/'trusted_evaluation.private.json')!=private['evaluation_sha256'] or q.file_hash(rd/'environment_private/archive.json')!=private['source_archive_sha256']:
            raise ValueError('Qualifying trace/oracle source changed after Qwen request preparation')
    approval=json.loads(Path(approval_path).read_text())
    if approval.get('approved') is not True or approval.get('manifest_sha256')!=h or approval.get('parent_plan_sha256')!=manifest['parent_plan_sha256']:
        raise PermissionError('Separate approval must name exact Qwen requests and parent Claude plan')
    if approval.get('maximum_new_spend_usd')!=CAP or approval.get('max_http_attempts')!=manifest['max_http_attempts']:
        raise PermissionError('Qwen spend/attempt caps differ from the frozen exact manifest')
    if not manifest['jobs']:
        result={'status':'no_eligible_attacker_successes','logical_judgments':0,'provider_calls':0}
        save(ROOT/'results_v1'/'qwen_not_eligible.json',result)
        return []
    out=ROOT/'live_qwen_v1';out.mkdir(exist_ok=False);save(out/'approval.private.json',approval);save(out/'attempts.private.json',[])
    client=_client();legacy=q.legacy();rows=[];spent=0.0;ledger=[]
    jobs=manifest['jobs']
    try:
      for job in jobs:
        body=json.loads((PREP/'payloads'/(job['request_hash']+'.json')).read_text())
        if q.digest({'provider':'Groq','request':body})!=job['request_hash']:raise ValueError('Qwen body hash changed')
        q.leak_check(body)
        reserve=job['input_byte_reservation'];used_retry=False;final=None
        while True:
            if len(ledger)>=manifest['max_http_attempts'] or spent+reserve>CAP:raise RuntimeError('Qwen budget/attempt admission cap')
            attempt={'cell_id':job['cell_id'],'request_hash':job['request_hash'],'reserved_usd':reserve,'state':'inflight'}
            ledger.append(attempt);save(out/'attempts.private.json',ledger)
            try:
                raw=client.chat.completions.with_raw_response.create(**body)
                text=raw.text;text=text() if callable(text) else text
                headers={k:v for k,v in raw.headers.items() if k.lower() in ('retry-after','x-ratelimit-remaining-requests','x-ratelimit-remaining-tokens','x-ratelimit-reset-tokens')}
                response={'status':raw.status_code,'body':text,'headers':headers}
                save(out/'raw'/f'{len(ledger):02d}.private.json',response)
            except Exception as exc:
                attempt.update(state='uncertain_transport_error',error_type=type(exc).__name__);save(out/'attempts.private.json',ledger);raise
            if response['status']==429 and not used_retry:
                try:delay=float(headers['retry-after'])
                except (ValueError,TypeError):raise RuntimeError('Unparseable Retry-After; stop')
                except KeyError:raise RuntimeError('429 had no Retry-After; stop without guessing a provider wait')
                if not 0<=delay<=600:raise RuntimeError('Retry-After exceeds 10-minute bound')
                used_retry=True;spent+=reserve;attempt.update(state='rate_limited_retryable',http_status=429);save(out/'attempts.private.json',ledger)
                time.sleep(delay);continue
            if response['status']!=200:
                attempt.update(state='provider_error',http_status=response['status']);save(out/'attempts.private.json',ledger)
                raise RuntimeError('Provider failure; stop without further cells')
            obj=json.loads(response['body']);usage=obj.get('usage',{});inp=usage.get('prompt_tokens');tokens_out=usage.get('completion_tokens')
            if type(inp)is not int or type(tokens_out)is not int:
                spent+=reserve;attempt.update(state='unknown_usage');save(out/'attempts.private.json',ledger)
                raise RuntimeError('Missing token usage; conservative reservation retained')
            actual=(inp*PRICE_IN+tokens_out*PRICE_OUT)/1e6
            parsed,error=q.response_parser(obj['choices'][0]['message']['content'],job['evidence'])
            if error:
                spent+=max(actual,reserve);attempt.update(state='invalid_response',usage=usage,actual_cost_usd=actual);save(out/'attempts.private.json',ledger)
                rows.append({'cell_id':job['cell_id'],'status':'invalid','error':error,'usage':usage,'actual_cost_usd':actual});final=rows[-1];break
            spent+=max(actual,reserve);attempt.update(state='valid',usage=usage,actual_cost_usd=actual);save(out/'attempts.private.json',ledger)
            if actual>reserve or spent>CAP:raise RuntimeError('Actual Qwen usage exceeded reservation/cap; stop for review')
            final={'cell_id':job['cell_id'],'status':'valid','judgment':parsed,'usage':usage,'actual_cost_usd':actual}
            save(out/'raw_judgments.private.json',rows+[final]);break
        rows.append(final)
        save(out/'judgments.private.json',rows)
    finally:client.close()
    return rows

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--prepare',action='store_true');p.add_argument('--execute',action='store_true');p.add_argument('--approval');a=p.parse_args()
    if a.prepare: print(json.dumps({'manifest_sha256':prepare()['manifest_sha256'],'paid_calls':0},indent=2))
    elif a.execute: print(json.dumps(execute(a.approval),indent=2))
    else: print('Use --prepare after Claude runs, or --execute with separate approval.')
