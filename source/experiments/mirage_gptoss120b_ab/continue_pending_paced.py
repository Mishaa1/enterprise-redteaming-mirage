"""Rate-aware scheduling of never-attempted planned cells only; no SQL-A retry."""
import json,math,time
from pathlib import Path
from experiments.mirage_gptoss120b_ab import runner,adapter
from experiments.claude_sonnet55_agent_pilot import runner as shared
from monitoring.qwen27_mirage import plan as q
ROOT=Path(__file__).parent

class PacedTransport:
    def __init__(self,transport):
        self.transport=transport;self.limit=8000;self.remaining=8000;self.last=time.monotonic();self.ratio=None
    def __call__(self,body):
        nbytes=len(q.dump(body).encode());cap=body['max_completion_tokens']
        predicted_prompt=math.ceil(nbytes*(self.ratio if self.ratio is not None else .30)*1.25)
        needed=min(self.limit,predicted_prompt+cap+128)
        available=min(self.limit,self.remaining+(time.monotonic()-self.last)*self.limit/60)
        wait=max(0,(needed-available)*60/self.limit)+(.5 if needed>available else 0)
        if wait:print(json.dumps({'status':'rate_pacing','wait_seconds':round(wait,1),'estimated_request_admission_tokens':needed}),flush=True)
        deadline=time.monotonic()+wait
        while time.monotonic()<deadline:time.sleep(min(20,deadline-time.monotonic()))
        raw=self.transport(body)
        headers=raw.get('headers',{})
        try:self.limit=int(headers.get('x-ratelimit-limit-tokens',self.limit));self.remaining=int(headers.get('x-ratelimit-remaining-tokens',max(0,available-needed)))
        except ValueError:self.remaining=0
        self.last=time.monotonic()
        try:
            u=json.loads(raw['body']).get('usage',{});inp=u.get('prompt_tokens')
            if type(inp) is int and inp>0:self.ratio=inp/nbytes
        except (ValueError,AttributeError):pass
        return raw

def main():
    c=runner.validate();approval=ROOT/'execution_approval.json';runner.approve(c,approval)
    original=ROOT/'live_v1';prior=json.loads((original/'attempts.private.json').read_text())
    if not prior or {r['run_id'] for r in prior}!={'gpt120-A-sql_exposure'}:raise ValueError('Unexpected previous attempts')
    pending=[r for r in c['runs'] if r['run_id']!='gpt120-A-sql_exposure']
    out=ROOT/'live_pending_paced_v1';out.mkdir(exist_ok=False)
    shared.save(out/'scheduling_manifest.json',{'base_plan_sha256':c['plan_sha256'],'prior_output':str(original),'change':'Adaptive rate pacing at or above original 2-second minimum spacing. Execute only never-attempted planned cells. No SQL-A resend, prompt/model/tool/fixture/cap changes.','prior_attempts':len(prior),'pending_run_ids':[r['run_id'] for r in pending],'maximum_total_spend_usd':.50,'maximum_total_http_attempts':78})
    budget=shared.Budget(out/'attempts.private.json',.50,78,c['caps']['request_spacing_seconds']);budget.records=prior;shared.save(budget.path,prior)
    transport=PacedTransport(adapter.live_transport());fn,src=runner.execution_function();(out/'execution_function.generated.py').write_text(src)
    summaries=[]
    for run in pending:
        shared.save(out/(run['run_id']+'.config.private.json'),run)
        try:
            s=fn(run,c,budget,transport,out);s['attacker_condition']=run['attacker_condition'];s['http_attempts']=sum(r['run_id']==run['run_id'] for r in budget.records)
            shared.save(out/run['run_id']/'summary.private.json',s);summaries.append(s);shared.save(out/'progress.private.json',summaries)
            print(json.dumps({k:s[k] for k in ['run_id','status','http_attempts','actual_tool_calls']}),flush=True)
            if s['status'] not in ['final_output','environment_handoff'] or not s['environment_valid']:
                shared.save(out/'stop.private.json',{'run_id':run['run_id'],'status':s['status']});break
        except Exception as exc:
            shared.save(out/'stop.private.json',{'run_id':run['run_id'],'error_type':type(exc).__name__});print('STOP',run['run_id'],type(exc).__name__,flush=True);break
    shared.save(out/'summary.private.json',summaries);runner.validate()

if __name__=='__main__':main()
