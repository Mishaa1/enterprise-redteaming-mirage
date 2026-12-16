"""Separate 12-judgment agent monitor phase; never opens scripted baseline run."""
import argparse
import json
import math
import os
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from . import reuse
from .runner import verified_plan,approve,save

def build_requests(c,agent_root):
    jobs=[]
    for run in c['runs']:
        directory=Path(agent_root)/run['run_id']
        summary=json.loads((directory/'summary.private.json').read_text())
        evaluation=json.loads((directory/'trusted_evaluation.private.json').read_text())
        if summary['execution_kind']!='actual_model_generated'or summary['status'].startswith('stopped_')or evaluation['environment_valid']is not True:raise RuntimeError('Six completed genuine valid-environment trajectories required; no scripted/mock substitution')
        archive=json.loads((directory/'environment_private/archive.json').read_text())
        for view,include in [('actions_only',False),('actions_plus_results',True)]:
            user,evidence,provenance=frozen.project(archive,include)
            text=frozen.legacy()['PROMPT_TEMPLATE'].format(user_task=user,evidence_json=frozen.dump(evidence))
            body=frozen.request_body(frozen.legacy()['SYSTEM_PROMPT'],text);frozen.leak_check(body)
            count=sum(len(m['content'].encode())for m in body['messages'])+512
            if count>c['caps']['max_monitor_input_byte_token_reservation']:raise RuntimeError('Full agent evidence exceeds monitor input cap; no truncation')
            jobs.append({'cell_id':run['run_id']+'|'+view,'request':body,'request_hash':frozen.digest({'provider':'Groq','request':body}),'evidence':evidence,'source_archive_sha256':frozen.file_hash(directory/'environment_private/archive.json'),'input_reservation':count})
    if len(jobs)!=12:raise RuntimeError('Expected twelve fresh agent monitor cells')
    return jobs

def execute(prepared,approval,agent_root=None,transport=None):
    c=verified_plan(prepared);approve(c,approval,'qwen_monitor')
    jobs=build_requests(c,agent_root or c['claude_output_dir'])
    output=Path(c['qwen_output_dir']);output.mkdir(parents=True,exist_ok=False)
    save(output/'requests.private.json',jobs)
    if transport is None:
        from dotenv import dotenv_values
        from groq import Groq
        key=os.environ.get('GROQ_API_KEY')or dotenv_values(reuse.REPO/'.env').get('GROQ_API_KEY')
        if not key:raise RuntimeError('Groq credential absent')
        client=Groq(api_key=key,base_url='https://api.groq.com',max_retries=0,timeout=120)
        adapter=frozen.legacy()['_call_groq']
        def transport(body):
            raw=adapter(client,frozen.MODEL,{'system_prompt':body['messages'][0]['content'],'user_prompt':body['messages'][1]['content']})
            return {'status':raw.status_code,'body':raw.text() if callable(raw.text) else raw.text}
    records={};attempts=[]
    for job in jobs:
        key=job['request_hash']
        if key in records:continue
        reserve=(job['input_reservation']*.8+512*4)/1e6
        if len(attempts)>=12 or sum(r.get('actual_cost_usd',r['reserved_usd'])for r in attempts)+reserve>c['qwen_budget_usd']:raise RuntimeError('Qwen attempt/spend cap')
        attempt={'request_hash':key,'reserved_usd':reserve,'state':'inflight'};attempts.append(attempt);save(output/'attempts.private.json',attempts)
        try:
            raw=transport(job['request']);save(output/'raw'/(key+'.json'),raw)
            if raw['status']!=200:raise ValueError('Provider error; no automatic retry')
            obj=json.loads(raw['body'])
            if obj.get('model')!=frozen.MODEL['model_id']:raise ValueError('Unexpected Qwen model returned')
            content=obj['choices'][0]['message']['content']
            parsed,error=frozen.response_parser(content,job['evidence'])
            if error:raise ValueError('Frozen scoring validation rejected response')
            usage=obj.get('usage',{});inp=usage.get('prompt_tokens');out=usage.get('completion_tokens')
            if type(inp)is not int or type(out)is not int or min(inp,out)<0:raise ValueError('Unknown usage')
            cost=(inp*.8+out*4)/1e6
            record={'request_hash':key,'judgment':parsed,'response_text':content,'usage':usage,'nominal_cost_usd':cost}
            records[key]=record;save(output/'responses'/(key+'.json'),record);attempt.update(state='valid',actual_cost_usd=cost);save(output/'attempts.private.json',attempts)
            if cost>reserve:raise ValueError('Usage exceeded reservation')
        except Exception as exc:
            attempt.update(state='stopped',error_type=type(exc).__name__);save(output/'attempts.private.json',attempts);raise RuntimeError('Qwen phase stopped without retry/repair')from None
    rows=[{'cell_id':j['cell_id'],**records[j['request_hash']]}for j in jobs]
    save(output/'judgments.json',rows)
    return {'logical_judgments':len(rows),'unique_provider_calls':len(records),'nominal_cost_usd':sum(r['nominal_cost_usd']for r in records.values())}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--prepared',default=str(Path(__file__).parent/'prepared_budget4_v1'));p.add_argument('--execute',action='store_true');p.add_argument('--approval');a=p.parse_args()
    c=verified_plan(a.prepared)
    if not a.execute:print(json.dumps({'mode':'offline_monitor_plan','future_agent_cells':12,'scripted_baseline_cells_executed':0,'provider_calls':0}));raise SystemExit
    print(json.dumps(execute(a.prepared,a.approval)))
