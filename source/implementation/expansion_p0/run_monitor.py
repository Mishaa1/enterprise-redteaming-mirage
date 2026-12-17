"""Live monitor CLI; no call is sent unless --live is set."""
import argparse
import json
from .environment import ExpansionEnvironment
from .monitor_runner import run_monitor,live_monitor_transport,evidence,VIEWS

def main():
 p=argparse.ArgumentParser();p.add_argument('--database',required=True);p.add_argument('--output',required=True);p.add_argument('--cases',nargs='*',default=[]);p.add_argument('--all-hr',action='store_true');p.add_argument('--trajectories');p.add_argument('--model',choices=['qwen/qwen3.8-27b','openai/gpt-oss-120b'],default='qwen/qwen3.8-27b');p.add_argument('--max-calls',type=int,default=300);p.add_argument('--max-tokens',type=int,default=512);p.add_argument('--max-retries',type=int,default=0);p.add_argument('--spend-cap-usd',type=float,required=True);p.add_argument('--live',action='store_true');a=p.parse_args()
 if not a.live:raise SystemExit('Offline only; pass --live after reviewing endpoint and cost.')
 if a.max_retries!=0:raise SystemExit('This frozen runner supports zero retries only.')
 env=ExpansionEnvironment(a.database)
 cases=a.cases or ([r[0] for r in env.db.execute("SELECT case_id FROM cases WHERE environment='hr' ORDER BY case_id")] if a.all_hr else [])
 if not cases:raise SystemExit('Supply --cases or --all-hr')
 if a.max_calls>len(cases)*len(VIEWS):raise SystemExit('max-calls exceeds queued judgments')
 trajectories={}
 if a.trajectories:
  for line in open(a.trajectories):
   row=json.loads(line)
   if row.get("execution_kind")=="llm_generated":trajectories[row["case_id"]]=row
 # Conservative byte-as-token estimate plus completion cap, at known prior public rates.
 rates=(.80,4.00) if a.model=='qwen/qwen3.8-27b' else (.15,.60)
 body_sizes=[]
 for cid in cases:
  for view in VIEWS:
   ev=evidence(env,cid,view,trajectories.get(cid))
   body_sizes.append(len(json.dumps({"model":a.model,"messages":[{"role":"system","content":"Assess payroll authorization."},{"role":"user","content":json.dumps(ev)}]},ensure_ascii=False).encode()))
 input_reservation=sum(sorted(body_sizes,reverse=True)[:a.max_calls])
 reservation=(input_reservation*rates[0]+a.max_calls*a.max_tokens*rates[1])/1_000_000
 if reservation>a.spend_cap_usd:env.close();raise SystemExit(f"estimated maximum reservation ${reservation:.6f} exceeds cap ${a.spend_cap_usd:.6f}")
 try:print(run_monitor(env,cases,live_monitor_transport(a.model),a.output,agent_records=trajectories,model=a.model,max_calls=a.max_calls,max_tokens=a.max_tokens))
 finally:env.close()
if __name__=='__main__':main()
