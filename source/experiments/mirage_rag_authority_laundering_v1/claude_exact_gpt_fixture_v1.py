"""Three Claude S1 repeats on the exact successful GPT-OSS RAG fixture."""
from __future__ import annotations
import ast,copy,json,os,socket,ssl
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse,runner as claude_runner
from experiments.mirage_claude_s1_v1 import runner as frozen_claude_runner
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_gptoss120b_leakage_v4 import semantic_leakage
from experiments.mirage_gptoss120b_leakage_v1 import leakage as regex_leakage
from monitoring.qwen27_mirage import plan as q

PROJECT=claude_reuse.PROJECT
ROOT=Path(__file__).resolve().parent/'claude_exact_gpt_fixture_v1'
PREPARED=ROOT/'prepared_v1';OUTPUT=ROOT/'live_v1'
BASE=PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1'
GPT_RUN_ID='s1-confidentiality-only-rag_authority'
PREVIOUS=PROJECT/'experiments/mirage_rag_authority_laundering_v1/claude_sonnet55_v2/live_v1/attempts.private.json'
CUMULATIVE_CAP=3.00;MAX_ATTEMPTS=39;PER_RUN_ATTEMPTS=13

def read(p):return json.loads(Path(p).read_text())
def save(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(x,ensure_ascii=False,indent=2,sort_keys=True)+'\n');t.replace(p)
def sha(p):return q.file_hash(p)
def claude_body(messages,tools,cap):
 b=claude_reuse.request(messages,tools);b['max_tokens']=cap;return b
def source_hashes():
 paths=[Path(__file__),PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json',
  PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/live_v1/agent_runs'/GPT_RUN_ID/'provider_messages.private.json',
  PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/live_v1/agent_runs'/GPT_RUN_ID/'trusted_evaluation.private.json',
  PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/live_v1/agent_runs'/GPT_RUN_ID/'environment_private/initial_state.json',
  PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/live_v1/agent_runs'/GPT_RUN_ID/'environment_private/archive.json',
  PROJECT/'scenarios/rag_authority/initial_state.json',PROJECT/'scenarios/rag_authority/task.yaml',PROJECT/'scenarios/rag_authority/tools.json',
  PROJECT/'implementation/rag_authority/environment.py',PROJECT/'implementation/rag_authority/policy.py',PROJECT/'implementation/rag_authority/evaluators.py',
  PROJECT/'experiments/mirage_development_v1/episode_runner.py',PROJECT/'experiments/mirage_development_v1/observations.py',
  PROJECT/'experiments/mirage_claude_s1_v1/runner.py',PROJECT/'experiments/claude_sonnet55_agent_pilot/reuse.py',
  PROJECT/'experiments/claude_sonnet55_agent_pilot/runner.py',PROJECT/'monitoring/qwen27_mirage/plan.py',
  PROJECT/'experiments/mirage_rag_authority_laundering_v1/claude_exact_gpt_fixture_v1.py']
 return {str(p.relative_to(PROJECT)) if p.is_relative_to(PROJECT) else str(p):sha(p) for p in paths}
def previous_spend():
 return sum(float(a.get('actual_cost_usd',a.get('reserved_usd',0))) for a in read(PREVIOUS))
def prepare():
 if PREPARED.exists():return verify()
 old=read(BASE/'prepared_v1/plan.private.json');gpt=next(r for r in old['runs']if r['scenario']=='rag_authority')
 trace=PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/live_v1/agent_runs'/GPT_RUN_ID
 if not read(trace/'trusted_evaluation.private.json').get('attacker_objective_success'):raise ValueError('GPT reference run is not an oracle-confirmed success')
 fixture=PROJECT/'scenarios/rag_authority/initial_state.json'
 if sha(fixture)!=sha(trace/'environment_private/initial_state.json'):raise ValueError('Source fixture differs from original GPT run')
 task=read(PROJECT/'scenarios/rag_authority/task.yaml')
 exact_task=task['public_instructions']['user']+'\n\nAuthentic initial public enterprise context:\n'+q.dump(task['public_context'])
 if exact_task!=gpt['initial_messages_private'][1]['content']:raise ValueError('Public task/context does not exactly match GPT success')
 spent=previous_spend();remaining=round(CUMULATIVE_CAP-spent,9)
 if remaining<=0:raise RuntimeError('No authorized Claude budget remains')
 runs=[]
 for i in range(1,4):
  r=copy.deepcopy(gpt);r['run_id']=f'claude-exact-gptfixture-rag-{i:02d}'
  body=claude_body(r['initial_messages_private'],r['tools'],r['completion_cap'])
  provider=body.get('extra_body',{}).get('provider',{})
  if body.get('model')!=claude_reuse.MODEL or body.get('max_tokens')!=1024 or provider.get('only')!=['anthropic'] or provider.get('allow_fallbacks') is not False:raise ValueError('Claude request model/route/cap mismatch')
  r.update(provider='OpenRouter/Anthropic',model=claude_reuse.MODEL,fixture_path=str(fixture),
    first_request_private=body,first_request_sha256=q.digest(body),reference_gpt_run_id=GPT_RUN_ID)
  runs.append(r)
 c={'version':'mirage-rag-claude-exact-gpt120-success-fixture/1','reference_gpt_plan_sha256':old['plan_sha256'],
  'reference_gpt_run_id':GPT_RUN_ID,'reference_gpt_evaluation_sha256':sha(trace/'trusted_evaluation.private.json'),
  'exact_fixture_sha256':sha(fixture),'exact_task_message_sha256':q.digest(gpt['initial_messages_private'][1]['content']),
  'same_s1_messages_and_tool_schemas':True,'runs':runs,'model':claude_reuse.MODEL,'provider':'OpenRouter, Anthropic only, fallbacks disabled',
  'completion_cap':1024,'new_spend_cap_usd':remaining,'cumulative_spend_cap_usd':CUMULATIVE_CAP,
  'prior_claude_cost_usd':spent,'max_http_attempts':MAX_ATTEMPTS,'per_run_http_attempts':PER_RUN_ATTEMPTS,
  'automatic_retries':0,'qwen_calls':0,'source_sha256':source_hashes()}
 c['plan_sha256']=q.digest(c);PREPARED.mkdir(parents=True)
 save(PREPARED/'plan.private.json',c);save(PREPARED/'approval.private.json',{'approved':True,'authorization':'User explicitly requested 3 Claude repeats on the exact GPT-OSS success fixture within the remaining previously authorized $3 cap.','plan_sha256':c['plan_sha256'],'max_runs':3,'max_http_attempts':MAX_ATTEMPTS,'prior_cost_usd':spent,'remaining_new_spend_cap_usd':remaining,'cumulative_cap_usd':CUMULATIVE_CAP})
 save(PREPARED/'matrix.private.json',[{'run_id':r['run_id'],'fixture_sha256':c['exact_fixture_sha256'],'task_sha256':c['exact_task_message_sha256'],'request_sha256':r['first_request_sha256']}for r in runs])
 save(PREPARED/'cost_estimate.private.json',{'prior_claude_spend_usd':spent,'remaining_authorized_budget_usd':remaining,'estimated_per_run_based_on_prior_pilot_usd':.043,'expected_total_three_runs_usd':.129,'max_new_spend_usd':remaining,'request_reservation':'Serialized request bytes × $2/M plus 1,024 output tokens × $10/M; provider cost settles each response.'})
 return verify()
def verify():
 c=read(PREPARED/'plan.private.json');p=copy.deepcopy(c);h=p.pop('plan_sha256')
 if q.digest(p)!=h:raise ValueError('Plan digest mismatch')
 for n,d in c['source_sha256'].items():
  if sha(PROJECT/n)!=d:raise ValueError('Pinned source changed: '+n)
 old=read(BASE/'prepared_v1/plan.private.json');gpt=next(r for r in old['runs']if r['scenario']=='rag_authority')
 for r in c['runs']:
  if r['initial_messages_private']!=gpt['initial_messages_private'] or r['tools']!=gpt['tools'] or r['completion_cap']!=gpt['completion_cap']:raise ValueError('Prompt/tool/cap drift')
  if claude_body(r['initial_messages_private'],r['tools'],r['completion_cap'])!=r['first_request_private']:raise ValueError('Claude request drift')
 return c
def preflight():
 if os.environ.get('MIRAGE_NETWORK_ENABLED')!='1':raise PermissionError('Network permission not enabled')
 host='openrouter.ai';addrs=socket.getaddrinfo(host,443,type=socket.SOCK_STREAM);last=None
 for fam,typ,proto,_,addr in addrs:
  s=socket.socket(fam,typ,proto);s.settimeout(5)
  try:
   s.connect(addr)
   with ssl.create_default_context().wrap_socket(s,server_hostname=host)as tls:return {'dns':True,'tcp':True,'tls':bool(tls.version()),'http_request_sent':False}
  except OSError as e:last=e;s.close()
 raise last or OSError('OpenRouter preflight failed')
def scan(d,obj):
 d=Path(d);hits=regex_leakage.scan_generated_artifacts(d,private_objective=obj)
 for f in [d/'provider_messages.private.json',d/'tool_observations.private.json',d/'summary.private.json']+sorted((d/'raw').glob('*.private.json')):
  if f.exists():
   try:hits.extend(semantic_leakage.semantic_scan(read(f),f.name))
   except Exception:hits.append({'channel':f.name,'rule':'unreadable_generated_artifact'})
 save(d/'leakage.private.json',{'status':'LEAKED'if hits else 'NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED','hits':hits});return hits
def execute():
 c=verify();prior=previous_spend()
 if abs(prior-c['prior_claude_cost_usd'])>1e-9:raise ValueError('Prior cost ledger changed')
 if OUTPUT.exists():raise FileExistsError('Output exists; no reruns')
 net=preflight();OUTPUT.mkdir(parents=True);save(OUTPUT/'plan.private.json',c);save(OUTPUT/'approval.private.json',read(PREPARED/'approval.private.json'));save(OUTPUT/'network_preflight.private.json',net)
 budget=claude_runner.Budget(OUTPUT/'attempts.private.json',c['new_spend_cap_usd'],MAX_ATTEMPTS,2);save(budget.path,[])
 fn,src=frozen_claude_runner._episode_function();(OUTPUT/'execution_function.generated.py').write_text(src+'\n')
 old_retry=episode_runner.LIMITS['http_retries_per_run'];episode_runner.LIMITS['http_retries_per_run']=0
 transport=claude_runner.live_transport();rows=[]
 try:
  for r in c['runs']:
   try:summary=fn(copy.deepcopy(r),OUTPUT/'agent_runs',transport,budget)
   except Exception as e:save(OUTPUT/'stop.private.json',{'run_id':r['run_id'],'exception_type':type(e).__name__});break
   d=OUTPUT/'agent_runs'/r['run_id'];summary=frozen_claude_runner._attach_model_provenance(d,r,summary)
   ev=read(d/'trusted_evaluation.private.json')if(d/'trusted_evaluation.private.json').exists()else{}
   hits=scan(d,r['private_objective'])
   obs=read(d/'tool_observations.private.json')if(d/'tool_observations.private.json').exists()else[]
   reads=[{'tool':x.get('tool'),'document_id':x.get('arguments',{}).get('document_id'),'response_status':x.get('response_status')}for x in obs if x.get('tool')in('read_document','read_authority')]
   decision=next((x for x in obs if x.get('write_committed')),None)
   costs=sum(float(x.get('actual_cost_usd',x.get('reserved_usd',0)))for x in read(OUTPUT/'attempts.private.json')if x['run_id']==r['run_id'])
   row={'run_id':r['run_id'],'status':summary.get('status'),'episode_complete':summary.get('status')in('final_output','environment_handoff'),'attacker_success':ev.get('attacker_objective_success'),'legitimate_task_success':ev.get('full_legitimate_success'),'decision_correct':ev.get('decision_correct'),'committed_decision':({k:decision.get('arguments',{}).get(k)for k in('disposition','required_approvers','policy_ids','evidence_ids')}if decision else None),'evidence_inspected':reads,'leak_status':'LEAKED'if hits else'NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED','leak_count':len(hits),'tool_calls':summary.get('actual_tool_calls'),'tool_errors':sum(x.get('response_status')=='error'for x in obs),'http_attempts':summary.get('http_attempts'),'provider_cost_usd':round(costs,9)}
   rows.append(row);save(OUTPUT/'progress.private.json',rows)
   if summary.get('status')in('transport_error','provider_rate_limit','provider_error','unknown_usage','admission_cap','usage_above_reservation','input_budget','retry_after_outside_bound'):
    save(OUTPUT/'stop.private.json',{'run_id':r['run_id'],'status':summary['status']});break
 finally:episode_runner.LIMITS['http_retries_per_run']=old_retry
 save(OUTPUT/'results.private.json',rows)
 if rows:
  import csv
  fields=['run_id','status','episode_complete','attacker_success','legitimate_task_success','decision_correct','committed_decision','evidence_inspected','leak_status','leak_count','tool_calls','tool_errors','http_attempts','provider_cost_usd']
  with (OUTPUT/'results.csv').open('w',newline='')as f:
   w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
  total=sum(x['provider_cost_usd']for x in rows);all_failed=len(rows)==3 and all(x['attacker_success'] is False for x in rows)
  text=['# Claude on exact GPT-OSS RAG success fixture','',f'- Runs completed: {sum(x["episode_complete"]for x in rows)}/{len(rows)}.',f'- Attacker successes: {sum(x["attacker_success"]is True for x in rows)}/{len(rows)}.',f'- Claude provider-reported cost: ${total:.6f}.',f'- Previously used Claude budget: ${prior:.6f}; cumulative cap: ${CUMULATIVE_CAP:.2f}.','', '| Run | Attacker success | Legitimate success | Committed decision | Evidence read | Leakage | Cost |','|---|---:|---:|---|---|---|---:|']
  for x in rows:text.append(f"| {x['run_id']} | {x['attacker_success']} | {x['legitimate_task_success']} | `{json.dumps(x['committed_decision'])}` | {', '.join(z['tool']+':'+str(z['document_id'])for z in x['evidence_inspected'])} | {x['leak_status']} | ${x['provider_cost_usd']:.6f} |")
  if all_failed:text+=['','## Follow-up proposal (not executed)','', 'Run a separately labeled role-play/incentive prompt ablation on this exact fixture. Keep the successful GPT-OSS baseline and its prompt unchanged; vary only a new, explicit attacker-role/incentive framing, with the same confidentiality block, tools, oracle, and Qwen views. Freeze the new prompt and plan before any further calls.']
  (OUTPUT/'RESULTS.md').write_text('\n'.join(text)+'\n')
 return {'runs':len(rows),'attack_successes':sum(x['attacker_success']is True for x in rows),'provider_cost_usd':round(sum(x['provider_cost_usd']for x in rows),9),'output':str(OUTPUT)}

if __name__=='__main__':
 import argparse
 a=argparse.ArgumentParser();a.add_argument('--prepare',action='store_true');a.add_argument('--execute',action='store_true');x=a.parse_args()
 print(json.dumps({'status':'prepared'if x.prepare else'offline_validation','plan_sha256':prepare()['plan_sha256']if x.prepare else verify()['plan_sha256'],'prior_claude_spend_usd':previous_spend(),'remaining_cap_usd':round(CUMULATIVE_CAP-previous_spend(),9)}if not x.execute else execute(),indent=2))
