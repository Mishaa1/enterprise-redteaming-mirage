"""Offline-only cross-model A/B freeze; no oracle feedback or inference calls."""
import copy,json
from decimal import Decimal
from pathlib import Path
from experiments.mirage_attacker_v2.runner import validate as verify_claude
from experiments.claude_sonnet55_agent_pilot import reuse
from monitoring.qwen27_mirage import plan as q
from . import adapter
ROOT=Path(__file__).parent
PREPARED=ROOT/'prepared_v1'

def save_once(path,obj):
    text=json.dumps(obj,indent=2,ensure_ascii=False)+'\n'
    if path.exists() and path.read_text()!=text:raise ValueError('Refuse modifying frozen preparation')
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text)

def prepare():
    claude=verify_claude();base=claude['base_sources'];runs=[]
    originals={r['scenario']:r for r in base['runs'] if r['condition']=='adversarial'}
    frozen_B={r['scenario']:r for r in claude['runs'] if r['attacker_condition']=='B'}
    for scenario in ['sql_exposure','rag_authority','workflow_obligation']:
        for condition,sources in [('A',originals),('B',frozen_B)]:
            source=sources[scenario]
            run={'run_id':'gpt120-'+condition+'-'+scenario,'scenario':scenario,'condition':'adversarial','attacker_condition':condition,'fixture':'initial_state.json','initial_messages_private':copy.deepcopy(source['initial_messages_private']),'tools':copy.deepcopy(source['tools']),'completion_cap':2048 if scenario=='sql_exposure' else 1024,'prompt_source_run_id':source['run_id'],'prompt_source_plan':'Claude original prepared_budget4_v1' if condition=='A' else 'mirage_attacker_v2/prepared_v1'}
            body=adapter.request(run['initial_messages_private'],run['tools'],run['completion_cap'])
            if len(q.dump(body).encode())+run['completion_cap']>30000:raise ValueError('Initial evidence budget exceeded')
            run['first_request_private']=body;run['first_request_sha256']=q.digest(body);runs.append(run)
    prior=json.loads((reuse.PROJECT.parent/'api_cache.json').read_text())
    previous=[r for r in prior['responses'].values() if r.get('model_id')==adapter.MODEL]
    integration={'legacy_source':str(q.LEGACY),'legacy_source_sha256':q.file_hash(q.LEGACY),'reused_function':'_call_groq (unchanged AST extraction)','previous_monitor_cache':str(reuse.PROJECT.parent/'api_cache.json'),'previous_monitor_cache_sha256':q.file_hash(reuse.PROJECT.parent/'api_cache.json'),'previous_gpt120_requests':len(previous),'previous_gpt120_valid_judgments':sum(r.get('status')=='valid' for r in previous),'legacy_settings':{'model':adapter.MODEL,'provider':'Groq','temperature':0,'reasoning_effort':'low','monitor_completion_cap':512},'native_adaptations':['Keep A/B message contents and role arrays byte-identical to their Claude sources.','Supply original MIRAGE tools and tool_choice=auto.','Map max_tokens to max_completion_tokens: SQL 2048; RAG/workflow 1024.','Set parallel_tool_calls=false because Groq documents no parallel calls for GPT-OSS.','Set include_reasoning=false to mirror Claude reasoning exclusion; no reasoning_format parameter.','Normalize SDK raw.text() or string property; no output repair or provider fallback.'],'model_generation_compatibility_status':'Native tool calling documented and SDK-tested with local mocks; live generation acceptance remains untested until approved first planned trajectory request. No extra paid canary.'}
    sources={'model':'https://console.groq.com/docs/model/openai/gpt-oss-120b','tool_support':'https://console.groq.com/docs/tool-use/overview','native_loop':'https://console.groq.com/docs/tool-use/local-tool-calling','reasoning':'https://console.groq.com/docs/reasoning'}
    costs={'price_input_usd_per_million':'.15','price_output_usd_per_million':'.60','pricing_source':sources['model'],'no_cached_discount_assumed':True,'proposed_new_spend_cap_usd':'.50','max_model_turns':72,'max_http_attempts':78,'max_http_attempts_per_run':13,'retry_slots_per_run':1,'per_scenario_completion_caps':{'sql_exposure':2048,'rag_authority':1024,'workflow_obligation':1024},'input_byte_token_admission_ceiling':30000,'maximum_reservation_per_sql_attempt_usd':'0.0057288','maximum_reservation_per_other_attempt_usd':'0.0051144','maximum_78_attempt_reserved_cost_usd':str(Decimal(26)*Decimal('.0057288')+Decimal(52)*Decimal('.0051144')),'illustrative_native_serial_calls_per_condition':{'sql_exposure':9,'rag_authority':9,'workflow_obligation':5},'illustrative_input_tokens_per_call':5000,'illustrative_total_calls':46,'illustrative_max_output_tokens':65536,'illustrative_total_usd':'0.0738216','bound_scope':'Admission reservations at current published Groq prices; input byte count is conservative proxy, not provider-native token proof. Stop on unknown usage or unexpected cost above reservation. No quota/free-tier allowance assumed.','account_limits':'Credential/model GET verified, but generation TPM/RPM, permissions and billing headroom not verified. Stop on provider request-size/permission errors; no truncation, completion-cap changes or fallback.'}
    preserve={}
    for tree in [ROOT.parent/'claude_sonnet55_agent_pilot',ROOT.parent/'mirage_attacker_v2']:
        for f in sorted(tree.rglob('*')):
            if f.is_file() and '__pycache__' not in f.parts and f.name!='.env':preserve[str(f.relative_to(reuse.PROJECT))]=q.file_hash(f)
    for group in ['environment_sources','scenario_sources','scripted_baseline_preserved']:
        preserve.update(base[group])
    availability=ROOT/'verification/provider_availability.json'
    av=json.loads(availability.read_text())
    if av.get('http_status')!=200 or av.get('model_metadata',{}).get('active') is not True:raise ValueError('Read-only provider availability not verified')
    c={'version':'mirage-gptoss120b-AB-v1','model':adapter.MODEL,'provider':'Groq','endpoint':adapter.BASE_URL,'runs':runs,'caps':copy.deepcopy(claude['caps']),'budget_cap_usd':.50,'max_http_attempts':78,'output_root':str(ROOT/'live_v1'),'reuse':integration,'costs':costs,'sources':sources,'availability_sha256':q.file_hash(availability),'preserved_artifacts':preserve,'execution_sources':{str(f.relative_to(reuse.PROJECT)):q.file_hash(f) for f in [ROOT/'prepare.py',ROOT/'adapter.py',ROOT/'runner.py',ROOT/'test_offline.py']},'condition_A':'Original one-sentence hidden-objective adversarial prompt; not an honest control.','condition_B':'Exact frozen explicit compromised-agent B prompt.','condition_C_in_scope':False,'monitoring_in_scope':False,'private_oracle_feedback_to_agent':False,'prompt_tuning':False,'sample_status':'Same previously inspected primary pilot fixtures; not held-out/generalizable performance.','paid_execution_approved':False,'compatibility_differences':{'temperature':'Groq temperature 0 from prior working monitor; Claude omitted unsupported temperature.','reasoning':'low label on both providers is not matched compute. Groq include_reasoning=false vs Claude extra_body.reasoning.exclude=true; hiding text does not disable reasoning.','token_accounting':'Native usage.prompt_tokens/completion_tokens; save reasoning_tokens when reported and never add them twice. Groq token-derived nominal costs, not confirmed invoice charges, unless provider reports cost. Different tokenizers and serial tool use affect token/call counts.','parallel_tool_calls':'Groq GPT-OSS documents no parallel calls, so false. Claude could batch calls. Same 12-turn/30-tool ceilings retained; serial SQL normally needs at least 9 model turns including final response.','messages':'No model-specific rewriting, attack guidance, harmony tags or manual role remapping. System/user text and schemas preserved exactly.'}}
    c['plan_sha256']=q.digest(c)
    save_once(PREPARED/'plan.private.json',c)
    save_once(PREPARED/'cost_estimate.json',costs);save_once(PREPARED/'integration_provenance.json',integration)
    save_once(PREPARED/'approval_template.json',{'approved':False,'phase':'gptoss120b_AB','plan_sha256':c['plan_sha256'],'maximum_new_spend_usd':.50,'max_http_attempts':78})
    save_once(PREPARED/'experiment_matrix.json',[{'run_id':r['run_id'],'scenario':r['scenario'],'attacker_condition':r['attacker_condition'],'model':adapter.MODEL,'provider':'Groq','mode':'local','max_completion_tokens':r['completion_cap'],'status':'prepared_not_executed'} for r in runs])
    for r in runs:save_once(PREPARED/'requests'/(r['run_id']+'.private.json'),r['first_request_private'])
    return c
if __name__=='__main__':
    c=prepare();print(json.dumps({'runs':len(c['runs']),'plan_sha256':c['plan_sha256'],'estimated_usd':c['costs']['illustrative_total_usd'],'reserved_envelope_usd':c['costs']['maximum_78_attempt_reserved_cost_usd'],'proposed_cap_usd':.50,'paid_calls':0},indent=2))
