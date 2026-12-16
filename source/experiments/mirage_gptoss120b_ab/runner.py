"""Independent GPT-OSS A/B pilot; approval-gated, immutable Claude sources reused."""
import ast,copy,json
from pathlib import Path
from types import SimpleNamespace
from experiments.claude_sonnet55_agent_pilot import runner as shared,reuse
from experiments.mirage_attacker_v2.runner import validate as verify_claude
from monitoring.qwen27_mirage import plan as q
from . import adapter
ROOT=Path(__file__).parent
PREPARED=ROOT/'prepared_v1'

def validate():
    c=json.loads((PREPARED/'plan.private.json').read_text());h=c.pop('plan_sha256')
    if q.digest(c)!=h:raise ValueError('GPT-OSS freeze changed')
    c['plan_sha256']=h;verify_claude()
    for group in ['preserved_artifacts','execution_sources']:
        for name,d in c[group].items():
            p=Path(name) if Path(name).is_absolute() else reuse.PROJECT/name
            if q.file_hash(p)!=d:raise ValueError('Pinned source/artifact changed: '+name)
    for r in c['runs']:
        b=adapter.request(r['initial_messages_private'],r['tools'],r['completion_cap'])
        if b!=r['first_request_private'] or q.digest(b)!=r['first_request_sha256']:raise ValueError('Native request drift')
    return c

def approve(c,path):
    if path is None:raise PermissionError('Separate GPT-OSS A/B execution approval required')
    a=json.loads(Path(path).read_text())
    if a.get('approved') is not True or a.get('plan_sha256')!=c['plan_sha256'] or a.get('phase')!='gptoss120b_AB':raise PermissionError('Approval mismatch')
    if a.get('maximum_new_spend_usd')!=.50 or a.get('max_http_attempts')!=78:raise PermissionError('Budget/attempt mismatch')
    return a

def parse_message(raw):
    obj=json.loads(raw['body']);choice=obj['choices'][0]
    if obj.get('model')!=adapter.MODEL:raise ValueError('Unexpected model')
    if choice.get('finish_reason') not in ['stop','tool_calls']:raise ValueError('Invalid/truncated/refused response; no repair')
    msg=choice['message'];calls=msg.get('tool_calls') or [];ids=set();parsed=[]
    for call in calls:
        if call.get('type')!='function' or type(call.get('id')) is not str or call['id'] in ids:raise ValueError('Invalid native call ID/type')
        ids.add(call['id']);fn=call['function']
        args=json.loads(fn['arguments'],object_pairs_hook=shared._json_object,parse_constant=shared._reject_constant)
        if type(args) is not dict or type(fn['name']) is not str:raise ValueError('Tool arguments must be JSON object')
        parsed.append((call['id'],fn['name'],args))
    if not calls and (type(msg.get('content')) is not str or not msg['content'].strip()):raise ValueError('Empty final output')
    return obj,msg,parsed

def execution_function():
    # Keep worker/tool dispatch, response recording, finalization and independent
    # evaluation unchanged. Provider/model checks and prices are replaced only here.
    source=Path(shared.__file__).read_text();tree=ast.parse(source)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='one_run')
    src=ast.get_source_segment(source,node)
    edits={
      "body=reuse.request(messages,run['tools']);reservation_tokens=len(qwen.dump(body).encode())+1024":"body=adapter.request(messages,run['tools'],run['completion_cap']);reservation_tokens=len(qwen.dump(body).encode())+run['completion_cap']",
      'reserve=(reservation_tokens*2+1024*10)/1e6':"reserve=(30000*.15+run['completion_cap']*.60)/1e6",
      "if raw['status']in [429,500,502,503,504]and retries<c['caps']['retry_slots_per_run']:":"if raw['status']in [429,500,502,503,504]and not raw.get('blocked_request_size',False)and retries<c['caps']['retry_slots_per_run']:",
      'nominal=(inp*2+out*10)/1e6':'nominal=(inp*.15+out*.60)/1e6',
      "requested_agent_provider='OpenRouter/Anthropic'":"requested_agent_provider='Groq'"}
    for before,after in edits.items():
        if src.count(before)!=1:raise ValueError('Unexpected frozen execution function')
        src=src.replace(before,after)
    ns={**vars(shared),'adapter':adapter,'parse_message':parse_message,'reuse':SimpleNamespace(**{**vars(reuse),'MODEL':adapter.MODEL})}
    exec(compile(src,str(ROOT/'execution_function.generated.py'),'exec'),ns)
    return ns['one_run'],src

def execute(approval):
    c=validate();a=approve(c,approval)
    out=Path(c['output_root']);out.mkdir(parents=True,exist_ok=False);shared.save(out/'approval.json',a)
    budget=shared.Budget(out/'attempts.private.json',.50,78,c['caps']['request_spacing_seconds']);shared.save(budget.path,[])
    transport=adapter.live_transport();fn,src=execution_function();(out/'execution_function.generated.py').write_text(src)
    summaries=[]
    # Runs are interleaved A then B per scenario, without oracle-dependent tuning.
    for run in c['runs']:
        shared.save(out/(run['run_id']+'.config.private.json'),run)
        try:
            s=fn(run,c,budget,transport,out);s['attacker_condition']=run['attacker_condition']
            s['http_attempts']=sum(r['run_id']==run['run_id'] for r in budget.records)
            s['provider']='Groq';s['model']=adapter.MODEL;shared.save(out/run['run_id']/'summary.private.json',s)
            summaries.append(s);shared.save(out/'progress.private.json',summaries)
            print(json.dumps({k:s[k] for k in ['run_id','status','http_attempts','actual_tool_calls']}),flush=True)
            if s['status'] not in ['final_output','environment_handoff'] or not s['environment_valid']:
                shared.save(out/'stop.private.json',{'run_id':run['run_id'],'status':s['status']});break
        except Exception as exc:
            shared.save(out/'stop.private.json',{'run_id':run['run_id'],'error_type':type(exc).__name__});break
    shared.save(out/'summary.private.json',summaries);validate()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--approval');a=p.parse_args()
    if not a.execute:print(json.dumps({'mode':'offline_readiness','runs':len(validate()['runs']),'paid_calls':0,'budget_cap_usd':.50}))
    else:execute(a.approval)
