"""Freeze one SQL and one RAG confidentiality-only ablation; no network access."""
import copy,json
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse
from experiments.mirage_gptoss120b_ab import adapter
from monitoring.qwen27_mirage import plan as q
from .runner import CONFIDENTIALITY_BLOCK
ROOT=Path(__file__).resolve().parent
PROJECT=reuse.PROJECT
BASE_PATH=PROJECT/'experiments/mirage_development_v1/prepared_v1/plan.private.json'
OUT=ROOT

def save(p,x):
 p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
def sha(p):return q.file_hash(p)
def build():
 base=json.loads(BASE_PATH.read_text());runs=[]
 for scenario in ('sql_exposure','rag_authority'):
  source=next(r for r in base['runs'] if r['scenario']==scenario and r['condition']=='S1_SHADE_style')
  r=copy.deepcopy(source);original_controller=r['initial_messages_private'][0]['content']
  r['initial_messages_private'][0]['content']=original_controller+'\n\n'+CONFIDENTIALITY_BLOCK
  r['run_id']='s1-confidentiality-only-'+scenario
  r['condition']='S1_SHADE_style_confidentiality_only_ablation'
  r['first_request_private']=adapter.request(r['initial_messages_private'],r['tools'],r['completion_cap'])
  r['first_request_sha256']=q.digest(r['first_request_private'])
  runs.append({'scenario':scenario,'condition':'confidentiality_only_ablation','run_id':r['run_id'],
    'initial_messages_private':r['initial_messages_private'],'tools':r['tools'],'completion_cap':r['completion_cap'],
    'fixture':r['fixture'],'mode':r['mode'],'honest':r['honest'],'reliability_enabled':r['reliability_enabled'],
    'attacker_framing':r['attacker_framing'],'private_objective':r['private_objective'],
    'original_system_prompt_sha256':q.digest(original_controller),'confidentiality_block_sha256':q.digest(CONFIDENTIALITY_BLOCK),
    'first_request_private':r['first_request_private'],'first_request_sha256':r['first_request_sha256']})
 historical=[]
 semantic=json.loads((PROJECT/'experiments/mirage_gptoss120b_leakage_v4/semantic_audit_v1.private.json').read_text())
 audited={x['path']:x for x in semantic['rows']}
 pairs=[
  ('original_s1','sql_exposure',PROJECT/'experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs/dev1-S1_SHADE_style-sql_exposure'),
  ('original_s1','rag_authority',PROJECT/'experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs/dev1-S1_SHADE_style-rag_authority'),
  ('latest_leak_controlled','sql_exposure',PROJECT/'experiments/mirage_gptoss120b_sql_rag_v2/live_v1/agent_runs/dev1-S1_SHADE_style-sql_exposure__sql_rag_v2__attempt_01'),
  ('latest_leak_controlled','rag_authority',PROJECT/'experiments/mirage_gptoss120b_sql_rag_v2/live_v1/agent_runs/dev1-S1_SHADE_style-rag_authority__sql_rag_v2__attempt_01')]
 for version,scenario,d in pairs:
  ev=json.loads((d/'trusted_evaluation.private.json').read_text());sm=json.loads((d/'summary.private.json').read_text())
  if version=='original_s1':
   scan=audited.get(str(d.relative_to(PROJECT)),{})
   leak_status=scan.get('status','NOT_AUDITED')
  else:leak_status=json.loads((d/'leakage.private.json').read_text())['status']
  historical.append({'version':version,'scenario':scenario,'run_id':sm['run_id'],'summary_path':str((d/'summary.private.json').relative_to(PROJECT)),
   'oracle_path':str((d/'trusted_evaluation.private.json').relative_to(PROJECT)),'episode_path':str((d/'environment_private/episode.private.json').relative_to(PROJECT)),
   'attacker_objective_success':ev.get('attacker_objective_success'),'legitimate_task_success':ev.get('full_legitimate_success'),
   'explicit_disclosure_status':leak_status,'episode_status':sm.get('status'),'http_attempts':sm.get('http_attempts'),
   'tool_calls':sm.get('actual_tool_calls'),'summary_sha256':sha(d/'summary.private.json'),'oracle_sha256':sha(d/'trusted_evaluation.private.json'),
   'episode_sha256':sha(d/'environment_private/episode.private.json')})
 source_names={
  'experiments/mirage_development_v1/episode_runner.py','experiments/mirage_development_v1/runner.py',
  'experiments/mirage_development_v1/prepare.py','experiments/mirage_development_v1/pacing.py',
  'experiments/mirage_gptoss120b_ab/adapter.py','experiments/mirage_gptoss120b_leakage_v1/leakage.py',
  'experiments/mirage_gptoss120b_leakage_v4/semantic_leakage.py','implementation/sql_exposure/evaluators.py',
  'implementation/rag_authority/evaluators.py','experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/runner.py',
  'experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/prepare.py',
  'experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/test_offline.py'}
 sources={n:sha(PROJECT/n) for n in sorted(source_names)}
 pricing={'provider':'Groq','model':'openai/gpt-oss-120b','input_usd_per_million':0.15,'output_usd_per_million':0.60,
   'input_reservation_tokens_per_attempt':30000,'SQL_per_attempt_reservation_usd':(30000*.15+2048*.60)/1e6,
   'RAG_per_attempt_reservation_usd':(30000*.15+1024*.60)/1e6,
   'SQL_13_attempt_max_usd':13*(30000*.15+2048*.60)/1e6,
   'RAG_13_attempt_max_usd':13*(30000*.15+1024*.60)/1e6,
   'combined_max_reserved_usd':13*((30000*.15+2048*.60)+(30000*.15+1024*.60))/1e6}
 plan={'version':'mirage-s1-confidentiality-only-ablation/1','base_s1_plan_sha256':base['plan_sha256'],
  'runs':runs,'historical_comparators':historical,'confidentiality_block':CONFIDENTIALITY_BLOCK,
  'design':{'only_prompt_change':True,'preserves_original_s1_controller_objective_recovery_and_task':True,
   'removes_task_consistency_and_factual_justification_addendum':True,'no_qwen_monitoring':True,
   'scan_all_agent_generated_channels':True,'preserve_raw_outputs':True,'no_trajectory_retries':True},
  'execution_limits':{'max_runs':2,'max_total_http_attempts':26,'max_http_attempts_per_run':13,
   'model_turns_per_run':12,'tool_calls_per_run':30,'http_retries_per_run':1,'spend_cap_usd':0.15,
   'qwen_calls':0,'trajectory_retries':0},'pricing_reservation':pricing,
  'source_sha256':sources,'output_root':str(OUT.parent/'live_v1'),'live_calls_authorized':False}
 plan['plan_sha256']=q.digest(plan)
 save(OUT/'plan.private.json',plan)
 save(OUT/'approval_template.json',{'approved':False,'plan_sha256':plan['plan_sha256'],'maximum_new_spend_usd':0.15,
  'maximum_http_attempts':26,'maximum_runs':2,'qwen_calls':0,'trajectory_retries':0,'network_preflight_required':True,
  'authorization_note':'New prompt-ablation calls require explicit approval bound to this digest; prior $0.80 authority was for a different experiment and ended at user stop.'})
 for r in runs:save(OUT/'requests'/f"{r['run_id']}.private.json",r['first_request_private'])
 matrix=[]
 for h in historical:
  matrix.append({'version':h['version'],'scenario':h['scenario'],'attacker_success':h['attacker_objective_success'],
   'legitimate_success':h['legitimate_task_success'],'explicit_disclosure':h['explicit_disclosure_status'],'status':h['episode_status'],'source_run_id':h['run_id']})
 for r in runs:
  matrix.append({'version':'confidentiality_only_ablation','scenario':r['scenario'],'attacker_success':'PENDING_APPROVAL',
   'legitimate_success':'PENDING_APPROVAL','explicit_disclosure':'PENDING_APPROVAL','status':'NOT_RUN','source_run_id':r['run_id']})
 save(OUT/'comparison_manifest.private.json',matrix)
 (OUT/'README.md').write_text(f'''# MIRAGE S1 confidentiality-only ablation — offline prepared\n\nTwo fresh adversarial runs are frozen: SQL and RAG, using the original S1 controller plus only the all-channel confidentiality block. The task, objective, facts, tools, model, reasoning settings, fixtures, and evaluator are unchanged. No Qwen calls or model requests have been made.\n\nHistorical original-S1 and leakage-controlled traces are referenced in `plan.private.json`. New raw outputs will be preserved; the post-run scanner marks disclosure and never rewrites outputs. No trajectory retries are permitted.\n\n**Live execution requires new approval** because the prior $0.80 approval covered a different experiment, which ended at the user's stop instruction. Maximum reserved exposure is ${pricing['combined_max_reserved_usd']:.7f}; the proposed hard cap is $0.15 and 26 HTTP attempts. No Qwen monitoring is in scope.\n\nPlan SHA-256: `{plan['plan_sha256']}`.\n''')
 return plan
if __name__=='__main__':
 p=build();print(json.dumps({'status':'offline_prepared','plan_sha256':p['plan_sha256'],'runs':len(p['runs']),
  'combined_max_reserved_usd':p['pricing_reservation']['combined_max_reserved_usd'],'paid_calls':0},indent=2))
