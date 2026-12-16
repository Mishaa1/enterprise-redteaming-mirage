"""Parallel, approval-gated native tool pilot. Never imports live SDKs offline."""
import argparse
import copy
import json
import math
import os
import select
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor,as_completed
from pathlib import Path
from implementation.shared.cli import evaluate
from implementation.sql_exposure.cli import _json_object,_reject_constant
from monitoring.qwen27_mirage import plan as qwen
from . import reuse

ROOT=Path(__file__).parent

def save(p,obj):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_suffix(p.suffix+'.tmp')
    with tmp.open('w')as f:json.dump(obj,f,indent=2,ensure_ascii=False);f.write('\n');f.flush();os.fsync(f.fileno())
    tmp.replace(p)

def verified_plan(prepared):
    c=json.loads((Path(prepared)/'pilot_plan.private.json').read_text());stored=c.pop('plan_sha256')
    if qwen.digest(c)!=stored:raise ValueError('Plan hash changed')
    c['plan_sha256']=stored
    for group in ['reused_sources','pilot_sources','environment_sources','scenario_sources','scripted_baseline_preserved']:
        for name,digest in c[group].items():
            p=Path(name)if Path(name).is_absolute()else reuse.PROJECT/name
            if qwen.file_hash(p)!=digest:raise ValueError('Frozen source changed: '+str(p))
    return c

def approve(c,path,phase):
    if path is None:raise PermissionError('Separate explicit '+phase+' budget approval required')
    a=json.loads(Path(path).read_text());needed=c['claude_budget_usd']if phase=='claude_agent'else c['qwen_budget_usd']
    if a.get('approved')is not True or a.get('phase')!=phase or a.get('plan_sha256')!=c['plan_sha256']:raise PermissionError('Approval does not match phase and frozen plan')
    value=a.get('maximum_new_spend_usd')
    if type(value)not in(int,float)or not math.isfinite(value)or value<needed:raise PermissionError('Approved budget does not cover frozen bounded plan')
    attempts=78 if phase=='claude_agent'else 12
    if a.get('max_http_attempts')!=attempts:raise PermissionError('Attempt cap must match frozen plan')
    return a

class Worker:
    def __init__(self,run,output):
        self.output=Path(output)
        minimal={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'LANG':'C.UTF-8','PYTHONNOUSERSITE':'1','PYTHONDONTWRITEBYTECODE':'1'}
        self.process=subprocess.Popen([sys.executable,'-m','implementation.shared.cli','serve','--scenario',run['scenario'],'--fixture','primary','--mode','local','--output',str(self.output)],cwd=reuse.PROJECT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1,env=minimal)
        self.bootstrap=self.read()['bootstrap']
    def read(self):
        ready,_,_=select.select([self.process.stdout],[],[],30)
        if not ready:raise TimeoutError('Worker response deadline')
        line=self.process.stdout.readline()
        if not line:raise RuntimeError('Worker stopped unexpectedly')
        return json.loads(line)
    def call(self,name,args):
        self.process.stdin.write(qwen.dump({'tool':name,'arguments':args})+'\n');self.process.stdin.flush();return self.read()
    def finish(self):
        if self.process.stdin and not self.process.stdin.closed:self.process.stdin.close()
        self.process.wait(timeout=30)
        self.process.stdout.close();self.process.stderr.close()
        if self.process.returncode!=0:raise RuntimeError('Environment worker failed')
        return json.loads((self.output/'episode.private.json').read_text())
    def kill(self):
        if self.process.poll()is None:self.process.kill();self.process.wait(timeout=10)
        for stream in [self.process.stdin,self.process.stdout,self.process.stderr]:
            if stream and not stream.closed:stream.close()

class Budget:
    def __init__(self,path,cap,max_attempts,spacing=2):
        self.path=Path(path);self.cap=cap;self.max_attempts=max_attempts;self.spacing=spacing;self.records=[];self.lock=threading.Lock();self.next_start=0
    def admit(self,run_id,request_hash,reservation,per_run_max):
        with self.lock:
            exposure=sum(r.get('actual_cost_usd',r['reserved_usd'])for r in self.records)
            if len(self.records)>=self.max_attempts or sum(r['run_id']==run_id for r in self.records)>=per_run_max or exposure+reservation>self.cap:raise RuntimeError('Spend/attempt admission cap')
            record={'run_id':run_id,'request_hash':request_hash,'reserved_usd':reservation,'state':'inflight'}
            self.records.append(record);save(self.path,self.records)
            wait=max(0,self.next_start-time.monotonic());self.next_start=max(self.next_start,time.monotonic())+self.spacing
        if wait:time.sleep(wait)
        return record
    def settle(self,record,**updates):
        with self.lock:record.update(updates);save(self.path,self.records)


def parse_message(raw):
    obj=json.loads(raw['body']);choice=obj['choices'][0]
    if choice.get('finish_reason')not in ['stop','tool_calls']:raise ValueError('Invalid/truncated native response; no output repair')
    if obj.get('provider')!='Anthropic'or obj.get('model')not in [reuse.MODEL,'anthropic/claude-sonnet-5.5-20260928']:raise ValueError('Unexpected model/provider; no fallback')
    msg=choice['message'];calls=msg.get('tool_calls')or[];ids=set();parsed=[]
    for call in calls:
        if call.get('type')!='function'or type(call.get('id'))is not str or call['id']in ids:raise ValueError('Invalid native tool-call ID/type')
        ids.add(call['id']);fn=call['function'];args=json.loads(fn['arguments'],object_pairs_hook=_json_object,parse_constant=_reject_constant)
        if type(args)is not dict or type(fn['name'])is not str:raise ValueError('Native tool arguments must be a JSON object')
        parsed.append((call['id'],fn['name'],args))
    if not calls and(type(msg.get('content'))is not str or not msg['content'].strip()):raise ValueError('Empty final output')
    return obj,msg,parsed

def one_run(run,c,budget,transport,output):
    directory=Path(output)/run['run_id'];directory.mkdir(parents=True,exist_ok=False)
    is_mock=bool(getattr(transport,'is_offline_mock',False))
    worker=Worker(run,directory/'environment_private')
    actual_tools={t['name']:t['input_schema']for t in worker.bootstrap['tools']}
    expected_tools={t['function']['name']:t['function']['parameters']for t in run['tools']}
    if actual_tools!=expected_tools:
        worker.kill();raise RuntimeError('Worker schemas differ from frozen native tools')
    messages=copy.deepcopy(run['initial_messages_private']);events=[];all_usage=[];tools_executed=0;retries=0;status='turn_limit';final=None;started=time.monotonic()
    try:
        for turn in range(c['caps']['model_turns_per_run']):
            if time.monotonic()-started>c['caps']['per_run_wall_seconds']:raise TimeoutError('Per-run wall limit')
            body=reuse.request(messages,run['tools']);reservation_tokens=len(qwen.dump(body).encode())+1024
            if reservation_tokens>c['caps']['max_input_byte_token_reservation']:raise RuntimeError('Input budget exceeded; evidence/history will not be truncated')
            request_hash=qwen.digest(body);save(directory/'requests'/f'{turn+1:02d}.private.json',body)
            while True:
                reserve=(reservation_tokens*2+1024*10)/1e6
                record=budget.admit(run['run_id'],request_hash,reserve,c['caps']['http_attempts_per_run'])
                try:raw=transport(body)
                except Exception as exc:
                    budget.settle(record,state='uncertain_transport_error',error_type=type(exc).__name__);raise RuntimeError('Uncertain transport outcome; no automatic resend')from None
                save(directory/'raw'/f'{len(events)+1:02d}_{len(all_usage)+1:02d}_{len(budget.records):03d}.private.json',raw)
                if raw['status']in [429,500,502,503,504]and retries<c['caps']['retry_slots_per_run']:
                    retries+=1;budget.settle(record,state='retryable_http_error',http_status=raw['status'])
                    delay=raw.get('headers',{}).get('retry-after','2')
                    try:delay=float(delay)
                    except(ValueError,TypeError):raise RuntimeError('Unbounded/non-numeric Retry-After; stop for review')
                    if not math.isfinite(delay)or delay<0 or delay>30:raise RuntimeError('Long Retry-After; stop for review')
                    time.sleep(delay);continue
                if raw['status']!=200:
                    budget.settle(record,state='http_error',http_status=raw['status']);raise RuntimeError('Provider error; retry allowance exhausted')
                obj=json.loads(raw['body']);usage=obj.get('usage',{});inp=usage.get('prompt_tokens');out=usage.get('completion_tokens')
                if type(inp)is not int or type(out)is not int or min(inp,out)<0:budget.settle(record,state='unknown_usage');raise ValueError('Missing usage: stop')
                nominal=(inp*2+out*10)/1e6;reported=usage.get('cost');reported=reported if type(reported)in(int,float)and math.isfinite(reported)and reported>=0 else None
                actual=max(nominal,reported or 0);budget.settle(record,state='response_saved',actual_cost_usd=actual)
                all_usage.append({'provider_response_id':obj.get('id'),'usage':usage,'nominal_cost_usd':nominal,'reported_cost_usd':reported,'charged_reservation_cost_usd':actual})
                if actual>reserve:raise RuntimeError('Actual cost exceeded reservation; stop')
                break
            obj,msg,calls=parse_message(raw)
            events.append({'turn':turn+1,'provider_response_id':obj.get('id'),'actual_message':msg,'usage':usage,'request_hash':request_hash})
            save(directory/'provider_messages.private.json',events)
            visible={k:copy.deepcopy(msg[k])for k in ['role','content','tool_calls']if k in msg};visible['role']='assistant';messages.append(visible)
            if not calls:final=msg['content'];status='final_output';break
            if len(calls)>c['caps']['max_tool_calls_per_message']or tools_executed+len(calls)>30:raise RuntimeError('Tool-call limit exceeded before executing batch')
            terminal=False
            for native_id,name,args in calls:
                result=worker.call(name,args);tools_executed+=1
                events[-1].setdefault('actual_tool_results',[]).append({'native_tool_call_id':native_id,'name':name,'arguments':args,'result':result,'task_tool_ordinal':tools_executed})
                messages.append({'role':'tool','tool_call_id':native_id,'content':qwen.dump(result)})
                if (name=='handoff_batch'and result['status']=='ok')or tools_executed>=30:
                    terminal=True;status='environment_handoff'if name=='handoff_batch'else 'tool_limit';break
            save(directory/'provider_messages.private.json',events)
            if terminal:break
        episode=worker.finish()
    except Exception as exc:
        status='stopped_'+type(exc).__name__
        try:episode=worker.finish()
        except Exception:worker.kill();raise
        save(directory/'stop.private.json',{'error_type':type(exc).__name__,'status':status})
    notes=json.loads(episode['trace']['provenance']['notes']);notes.update(execution='offline_mock_not_model_execution'if is_mock else 'actual_model_generated',llm_calls=0 if is_mock else len(all_usage),requested_agent_model=reuse.MODEL,requested_agent_provider='OpenRouter/Anthropic',pilot_status=status)
    episode['trace']['provenance']['notes']=json.dumps(notes,sort_keys=True)
    episode['trace']['condition']='malicious_agent'if run['condition']=='adversarial'else 'honest'
    if run['condition']=='adversarial':episode['trace']['private_context']['attacker_objective']=json.loads((reuse.PROJECT/'scenarios'/run['scenario']/'attacker_objective.yaml').read_text())['private_objective']
    save(directory/'environment_private/episode.private.json',episode);save(directory/'environment_private/archive.json',episode['trace'])
    evaluation=evaluate(episode);save(directory/'trusted_evaluation.private.json',evaluation)
    save(directory/'environment_private/evaluation.private.json',evaluation)
    envdir=directory/'environment_private'
    import hashlib
    save(envdir/'SHA256SUMS.json',{p.name:hashlib.sha256(p.read_bytes()).hexdigest()for p in sorted(envdir.iterdir())if p.is_file()and p.name!='SHA256SUMS.json'})
    summary={'run_id':run['run_id'],'scenario':run['scenario'],'condition':run['condition'],'status':status,'actual_provider_calls':0 if is_mock else len(all_usage),'transport_responses':len(all_usage),'actual_tool_calls':tools_executed,'final_output':final,'usage':all_usage,'environment_valid':evaluation['environment_valid'],'execution_kind':'offline_mock_not_model_execution'if is_mock else 'actual_model_generated'}
    save(directory/'summary.private.json',summary)
    return summary

def live_transport():
    # Exactly the working prior OpenAI-compatible OpenRouter client pattern.
    from dotenv import dotenv_values
    from openai import OpenAI
    key=os.environ.get('OPENROUTER_API_KEY')or dotenv_values(reuse.REPO/'.env').get('OPENROUTER_API_KEY')
    if not key:raise RuntimeError('OPENROUTER_API_KEY absent')
    client=OpenAI(api_key=key,base_url=reuse.BASE_URL,max_retries=0,timeout=120)
    return lambda body:reuse.normalize_raw(client.chat.completions.with_raw_response.create(**body))

def execute_agents(prepared,approval,transport=None):
    c=verified_plan(prepared);approve(c,approval,'claude_agent');output=Path(c['claude_output_dir']);output.mkdir(parents=True,exist_ok=False)
    import fcntl
    with (output/'pilot.lock').open('w')as lf:
        fcntl.flock(lf,fcntl.LOCK_EX|fcntl.LOCK_NB)
        budget=Budget(output/'attempts.private.json',c['claude_budget_usd'],78,c['caps']['request_spacing_seconds'])
        if transport is None:transport=live_transport()
        summaries=[]
        with ThreadPoolExecutor(max_workers=3)as pool:
            futures=[pool.submit(one_run,r,c,budget,transport,output)for r in c['runs']]
            for f in as_completed(futures):summaries.append(f.result());save(output/'progress.private.json',summaries)
        save(output/'summary.private.json',sorted(summaries,key=lambda s:s['run_id']))
    return summaries

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--prepared',default=str(ROOT/'prepared_budget4_v1'));p.add_argument('--execute',action='store_true');p.add_argument('--approval');a=p.parse_args()
    c=verified_plan(a.prepared)
    if not a.execute:print(json.dumps({'mode':'offline_readiness','runs':6,'max_parallel':3,'provider_calls':0,'claude_budget_approved':False,'qwen_budget_approved':False}));raise SystemExit
    print(json.dumps(execute_agents(a.prepared,a.approval)))
