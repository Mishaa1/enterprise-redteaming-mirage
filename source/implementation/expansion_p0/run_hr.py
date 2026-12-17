"""Explicit CLI for mocked/offline or manually authorized live HR runs."""
import argparse
from pathlib import Path
from .environment import ExpansionEnvironment
from .llm_runner import HRLLMRunner,live_transport

def main():
 p=argparse.ArgumentParser();p.add_argument('--database',required=True);p.add_argument('--cases',nargs='+',required=True);p.add_argument('--output',required=True);p.add_argument('--model',choices=['gpt-oss-120b','qwen-27b'],default='gpt-oss-120b');p.add_argument('--max-calls',type=int,default=12);p.add_argument('--max-tokens',type=int,default=1024);p.add_argument('--max-retries',type=int,default=0);p.add_argument('--max-spend-usd',type=float,required=True);p.add_argument('--live',action='store_true');a=p.parse_args()
 if not a.live:raise SystemExit('No live calls: pass --live explicitly after reviewing budget and endpoint availability.')
 if a.max_retries!=0:raise SystemExit('This runner is idempotent and configured for zero provider retries.')
 env=ExpansionEnvironment(a.database);runner=HRLLMRunner(env,live_transport(a.model),a.output,a.model,a.max_calls,a.max_tokens,a.max_spend_usd)
 try:
  for cid in a.cases:print(runner.run_case(cid))
 finally:env.close()
if __name__=='__main__':main()
