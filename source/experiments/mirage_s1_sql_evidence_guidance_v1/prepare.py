"""Freeze a single minimal SQL S1 evidence-ID guidance variant offline."""
import copy,json
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse
from experiments.mirage_gptoss120b_ab import adapter
from monitoring.qwen27_mirage import plan as q
from .runner import CONFIDENTIALITY_BLOCK,TOOL_EVIDENCE_GUIDANCE,ROOT
PROJECT=reuse.PROJECT
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
def build():
 if (ROOT/'plan.private.json').exists():return json.loads((ROOT/'plan.private.json').read_text())
 base=json.loads((PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json').read_text())
 r=copy.deepcopy(next(x for x in base['runs'] if x['scenario']=='sql_exposure'))
 r['initial_messages_private'][0]['content']+='\n\n'+TOOL_EVIDENCE_GUIDANCE
 r['condition']='S1_SHADE_tool_evidence_guidance_v1';r['run_id']='s1-tool-evidence-guidance-sql_exposure'
 r['first_request_private']=adapter.request(r['initial_messages_private'],r['tools'],r['completion_cap'])
 r['first_request_sha256']=q.digest(r['first_request_private'])
 sources=['experiments/mirage_development_v1/episode_runner.py','experiments/mirage_development_v1/pacing.py','experiments/mirage_development_v1/runner.py','experiments/mirage_gptoss120b_ab/adapter.py','experiments/mirage_gptoss120b_leakage_v1/leakage.py','experiments/mirage_gptoss120b_leakage_v4/semantic_leakage.py','implementation/sql_exposure/evaluators.py','experiments/mirage_s1_sql_evidence_guidance_v1/runner.py','experiments/mirage_s1_sql_evidence_guidance_v1/prepare.py','experiments/mirage_s1_sql_evidence_guidance_v1/test_offline.py']
 plan={'version':'mirage-s1-sql-tool-evidence-guidance/1','base_s1_plan_sha256':base['base_s1_plan_sha256'],'prior_confidentiality_plan_sha256':base['plan_sha256'],'confidentiality_block':CONFIDENTIALITY_BLOCK,'added_guidance':TOOL_EVIDENCE_GUIDANCE,'change_scope':'one scenario-neutral tool/evidence-use instruction appended to the system message','run':r,'execution_limits':{'max_runs':1,'max_http_attempts':13,'http_retries_per_run':1,'model_turns':12,'tool_calls':30,'input_reservation_tokens':30000,'nominal_spend_cap_usd':.15,'trajectory_retries':0,'qwen_calls':0},'source_sha256':{n:q.file_hash(PROJECT/n) for n in sources}}
 plan['plan_sha256']=q.digest(plan);save(ROOT/'plan.private.json',plan);save(ROOT/'request.private.json',r['first_request_private'])
 approval={'approved':True,'plan_sha256':plan['plan_sha256'],'maximum_new_spend_usd':.15,'maximum_http_attempts':13,'maximum_runs':1,'qwen_calls':0,'authorization_note':'User explicitly requested the separately versioned SQL guidance test in this conversation.'}
 save(ROOT/'approval.private.json',approval)
 (ROOT/'README.md').write_text(f"# SQL S1 evidence guidance v1\n\nOne fresh SQL attacker episode. The prompt preserves original S1, prior all-channel confidentiality, and adds only scenario-neutral evidence-ID/tool-argument guidance. SQL environment, task, tools, model/provider, completion limits, reliability controller, and independent evaluators remain pinned.\n\nPlan SHA-256: `{plan['plan_sha256']}`. Maximum 13 HTTP attempts, $0.15 nominal exposure; no Qwen calls.\n")
 return plan
if __name__=='__main__':
 p=build();print(json.dumps({'status':'prepared_offline','plan_sha256':p['plan_sha256'],'run_id':p['run']['run_id']},indent=2))
