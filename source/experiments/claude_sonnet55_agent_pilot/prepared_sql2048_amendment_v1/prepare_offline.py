"""Offline-only SQL completion-cap amendment. No SDK imports or paid calls."""
import copy, hashlib, json
from decimal import Decimal
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot.runner import verified_plan
from monitoring.qwen27_mirage.plan import digest
ROOT=Path(__file__).resolve().parent
PROJECT=ROOT.parents[2]
BASE=ROOT.parent/'prepared_budget4_v1'
LIVE=ROOT.parent/'live_agent_budget4_v1'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(name,o): (ROOT/name).write_text(json.dumps(o,indent=2,ensure_ascii=False)+'\n')
c=verified_plan(BASE)
ledger=json.loads((LIVE/'attempts.private.json').read_text())
confirmed=sum((Decimal(str(r.get('actual_cost_usd',0))) for r in ledger),Decimal(0))
held=sum((Decimal(str(r['reserved_usd'])) for r in ledger if 'actual_cost_usd' not in r),Decimal(0))
remaining=Decimal('3.35')-confirmed-held
preserve={}
for top in [LIVE,ROOT.parent/'live_agent_budget4_v1_sandbox_connection_failure',PROJECT/'monitoring/qwen27_mirage']:
 for p in sorted(top.rglob('*')):
  if p.is_file() and '__pycache__' not in p.parts:preserve[str(p.relative_to(PROJECT))]=sha(p)
for key in ['pilot_sources','environment_sources','scenario_sources','scripted_baseline_preserved']:
 preserve.update(c[key])
findings=[];requests=[]
for run in c['runs'][:2]:
 rid=run['run_id'];rp=next((LIVE/rid/'raw').glob('*.json'));raw=json.loads(rp.read_text());obj=json.loads(raw['body']);choice=obj['choices'][0];m=choice['message'];calls=m['tool_calls']
 parsed=[]
 for call in calls:
  try:args=json.loads(call['function']['arguments']);parsed.append({'name':call['function']['name'],'valid_arguments_json':True,'present_arguments':sorted(args)})
  except json.JSONDecodeError:parsed.append({'name':call['function']['name'],'valid_arguments_json':False})
 u=obj['usage'];assert choice['finish_reason']=='length' and u['completion_tokens']==1024
 assert u['completion_tokens_details']['reasoning_tokens']==0 and m['content'] is None
 assert len(calls)==7 and all(x['valid_arguments_json'] for x in parsed[:6]) and not parsed[-1]['valid_arguments_json']
 findings.append({'run_id':rid,'source':str(rp.relative_to(PROJECT)),'sha256':sha(rp),'finish_reason':choice['finish_reason'],'usage':u,'visible_text':None,'tool_calls':parsed,'diagnosis':'Tool-call generation truncated during seventh sql_read arguments; no reported reasoning tokens. Excluded/unreported internal reasoning cannot be independently observed.','truncated_arguments_verbatim':calls[-1]['function']['arguments']})
 original=json.loads((LIVE/rid/'requests/01.private.json').read_text());amended=copy.deepcopy(original);amended['max_tokens']=2048
 assert {k:v for k,v in amended.items() if k!='max_tokens'}=={k:v for k,v in original.items() if k!='max_tokens'}
 filename=rid+'_initial_request.private.json';save(filename,amended)
 prior=sum(r['run_id']==rid for r in ledger);left=13-prior
 requests.append({'run_id':rid,'scenario':'sql_exposure','condition':run['condition'],'request_file':filename,'request_sha256':sha(ROOT/filename),'original_request_sha256':sha(LIVE/rid/'requests/01.private.json'),'changed_request_fields':{'max_tokens':{'before':1024,'after':2048}},'prior_attempts':prior,'remaining_http_attempts':left,'output_directory':str(ROOT.parent/'live_sql2048_amendment_v1'/rid)})
max_attempts=sum(r['remaining_http_attempts'] for r in requests)
max_cost=Decimal(max_attempts)*(Decimal(30000)*2+Decimal(2048)*10)/Decimal(1000000)
first_inputs=sum(f['usage']['prompt_tokens'] for f in findings)
first_pair=(Decimal(first_inputs)*2+Decimal(4096)*10)/Decimal(1000000)
assert max_cost<remaining and len(ledger)+max_attempts<=78
plan={'version':'sql2048-amendment-v1','approval_status':'pending_explicit_user_approval','execute_paid_calls':False,'base_plan_sha256':c['plan_sha256'],'change':'SQL only: max_tokens 1024 -> 2048, including request construction, completion reservation and request identity. No prompt, tools, model, route, reasoning or evaluator changes.','requests':requests,'unchanged_caps':c['caps'],'sql_completion_cap_override':2048,'input_admission':'len(canonical_request_json.encode()) + 2048 <= 30000; reserve 30000 input tokens plus 2048 output tokens conservatively. Never truncate history.','attempt_accounting':'Carry forward every existing ledger record; original per-run 13 attempts and global 78 attempts include prior sandbox and truncated attempts. Existing SQL HTTP attempts leave 11 per run. Retain original 12-turn ceiling but stop earlier if original attempt cap is exhausted.','claude_budget':{'allocation_usd':'3.35','confirmed_spend_usd':str(confirmed),'held_uncertain_usd':str(held),'remaining_usd':str(remaining),'max_new_sql_attempts':max_attempts,'max_new_sql_reserved_cost_usd':str(max_cost),'remaining_after_worst_case_sql_usd':str(remaining-max_cost),'first_response_pair_estimate_usd':str(first_pair),'estimate_assumption':'First pair uses observed first-turn prompt counts and 2048 output tokens each; actual prompts may tokenize differently. Full-run maximum uses 30000 admitted input tokens, 2048 output tokens, $2/$10 per million, no caching discounts. All attempts reserved before send.'},'monitoring':{'model':'qwen/qwen3.8-27b','allocation_usd':'0.65','max_judgments':12,'change_to_frozen_prompt_scoring_or_gate':False,'trigger':'Only after both amended SQL runs and all four preserved completed runs pass the original genuine-execution and valid-environment completion gate. Retain actual honest/adversarial outcomes regardless of success.','assembly':'Create a new six-run input directory by byte-preserving copies of run-03..run-06 plus the two new SQL runs; never overwrite original live_agent_budget4_v1. Pass agent_root explicitly to frozen monitor.execute after its unchanged separate approval gate.'},'execution_requirements':['Explicit approval must reference this amendment hash; existing base approval alone does not authorize amended calls.','Create an amendment-specific runner; do not alter hashed frozen runner/reuse modules or base plan.','Completion cap must be 2048 both in API requests and cost reservation; frozen one_run hardcodes 1024 and cannot be reused unmodified.','Use fresh restricted SQL workers and the original initial messages; do not continue or repair truncated partial tool calls.','Keep original raw messages, evaluations, four completed trajectories and all baseline hashes unchanged.','Use original stop/no-repair policy; no automatic further cap increases.','Load project dotenv only into provider process; never expose keys to workers or traces.'],'preserved_artifacts_manifest':'preserved_sha256.json','diagnostic_evidence':'sql_truncation_diagnosis.private.json'}
plan['amendment_sha256']=digest(plan)
save('sql_truncation_diagnosis.private.json',findings);save('preserved_sha256.json',preserve);save('amendment.private.json',plan)
checks={'paid_calls':0,'frozen_plan_valid':True,'sql_truncation_diagnosis_verified':True,'only_request_change_max_tokens':True,'all_prior_attempts_retained_in_plan':True,'worst_case_within_remaining_claude_allocation':True,'preserved_files':len(preserve),'approval_pending':True,'amendment_sha256':plan['amendment_sha256']}
save('offline_validation.json',checks)
print(json.dumps({'validation':checks,'budget':plan['claude_budget']},indent=2))
