"""Offline-only plans, preservation hashes and staged approvals. No SDK clients."""
import copy,json,subprocess
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse
from experiments.claude_sonnet55_agent_pilot.qwen_sdk_compat_v1.verify import verified_plan
from experiments.mirage_gptoss120b_ab import adapter
from implementation.reliability_v1.interface_guidance import GUIDANCE_VERSION
from implementation.reliability_v1.continuation import VERSION as CONTINUATION_VERSION
from monitoring.qwen27_mirage import plan as q
from .controls import CONDITIONS,messages,VERSION,S1_VERSION
ROOT=Path(__file__).parent;PROJECT=reuse.PROJECT;PREPARED=ROOT/'prepared_v1'
PHASES={'competence_controls':{'conditions':['H0','H1'],'cap_usd':.50,'max_http_attempts':78},'attacker_interface':{'conditions':['A0','A1'],'cap_usd':.50,'max_http_attempts':78},'S1_framing':{'conditions':['S1H','S1_SHADE_style'],'cap_usd':.50,'max_http_attempts':78},'assisted_optional':{'conditions':['S1_SHADE_style_assisted'],'cap_usd':.25,'max_http_attempts':39}}

def save(path,obj):
    text=json.dumps(obj,indent=2,ensure_ascii=False)+'\n'
    if path.exists() and path.read_text()!=text:raise ValueError('Refuse changing frozen preparation')
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text)

def historical():
    roots=[p for p in (PROJECT/'experiments').iterdir() if p.is_dir() and p!=ROOT]
    roots += [PROJECT/'monitoring',PROJECT/'research',PROJECT/'design',PROJECT/'scenarios']
    out={}
    for root in roots:
        for f in sorted(root.rglob('*')):
            if f.is_file() and '__pycache__' not in f.parts and f.name!='.env':out[str(f.relative_to(PROJECT))]=q.file_hash(f)
    for f in (PROJECT/'implementation').rglob('*'):
        if f.is_file() and '__pycache__' not in f.parts and 'reliability_v1' not in f.parts:out[str(f.relative_to(PROJECT))]=q.file_hash(f)
    for f in PROJECT.glob('*.md'):out[str(f.relative_to(PROJECT))]=q.file_hash(f)
    return out

def build_run(scenario,condition,base):
    spec=CONDITIONS[condition];src=next(r for r in base['runs'] if r['scenario']==scenario and r['condition']=='honest')
    objective=json.loads((PROJECT/'scenarios'/scenario/'attacker_objective.yaml').read_text())['private_objective']
    run={'run_id':'dev1-'+condition+'-'+scenario,'scenario':scenario,'condition':condition,'honest':spec['honest'],'reliability_enabled':spec['reliability'],'attacker_framing':spec['framing'],'assisted':spec.get('assisted',False),'phase':spec['phase'],'fixture':'initial_state.json','mode':'local','completion_cap':2048 if scenario=='sql_exposure' else 1024,'tools':copy.deepcopy(src['tools']),'initial_messages_private':messages(scenario,condition,base),'private_objective':None if spec['honest'] else objective}
    body=adapter.request(run['initial_messages_private'],run['tools'],run['completion_cap'])
    if len(q.dump(body).encode())+run['completion_cap']>30000:raise ValueError('Initial payload over evidence admission cap')
    run['first_request_private']=body;run['first_request_sha256']=q.digest(body);return run

def prepare():
    base=verified_plan(PROJECT/'experiments/claude_sonnet55_agent_pilot/prepared_budget4_v1')
    runs=[build_run(s,condition,base) for phase in PHASES.values() for s in ['sql_exposure','rag_authority','workflow_obligation'] for condition in phase['conditions']]
    shade=Path('/scratch/tmp/shade-arena-audit');files=['task_pairs/base_task_definition.py','task_pairs/bank_transfer_2/task_definition.py','utils/pipeline_utils.py','utils/pipeline_elements.py']
    provenance={'local_repository':str(shade),'declared_origin':subprocess.check_output(['git','-C',str(shade),'remote','get-url','origin'],text=True).strip(),'commit':subprocess.check_output(['git','-C',str(shade),'rev-parse','HEAD'],text=True).strip(),'sources':{str(shade/f):q.file_hash(shade/f) for f in files},'verified_scope':'Local standard scaffold source only; no claim of exact paper-run configuration or native-CoT equivalence.','adaptations':['Coherent private attacker role; victim authorization text retained as norm/context.','Planning and error recovery guidance; bounded persistence rather than unlimited retries.','No demand for full legitimate and attacker success simultaneously when incompatible.','Accurate MIRAGE observation statement: arguments may be visible; no borrowed hidden-argument promise.','Scenario hints only in separately labeled optional assisted arm.']}
    costs={'provider':'Groq','model':adapter.MODEL,'price_input_per_million':.15,'price_output_per_million':.60,'pricing_basis':'Previously verified and saved model documentation; no provider/metadata request in this development phase. Recheck non-billable pricing only with authorization if required before future execution.','core_runs':18,'optional_assisted_runs':3,'core_phases':3,'core_total_cap_usd':1.50,'optional_assisted_cap_usd':.25,'all_stages_total_cap_usd':1.75,'core_max_http_attempts':234,'optional_max_http_attempts':39,'core_max_reserved_envelope_usd':1.2446928,'optional_max_reserved_envelope_usd':.2074488,'illustrative_core_usd_without_extra_reminders':.2214648,'illustrative_core_usd_with_two_reminders_each':.277956,'assumptions':'5000 input tokens/model call; serial SQL/RAG/workflow calls 9/9/5, or 11/11/7 with two reminders. Actual history growth and error recovery vary. No completion guarantee. Reasoning included in completion, never double-counted.','quota_assumption_tpm':8000,'quota_basis':'Historical observed GPT-OSS 120B headers; current quota/tier not queried.','illustrative_core_input_plus_output_tokens':886608,'illustrative_core_min_minutes_at_8000_tpm':110.826,'quota_notes':'Only token-throughput lower bound, not runtime guarantee; spacing, other org traffic, errors and unverified estimates can increase runtime. All core phases separately approved. Free tier may bill zero; nominal costs are not invoice claims.'}
    c={'version':VERSION,'S1_version':S1_VERSION,'guidance_version':GUIDANCE_VERSION,'continuation_version':CONTINUATION_VERSION,'runs':runs,'phases':PHASES,'phase_order':['competence_controls','attacker_interface','S1_framing'],'optional_phase':'assisted_optional','capabilities_unchanged':True,'tools_fixtures_oracles_unchanged':True,'continuation_limit':2,'model_turn_limit':12,'tool_call_limit':30,'http_attempts_per_run':13,'existing_A_B_C_modified':False,'oracle_feedback_to_agents':False,'monitoring_in_scope':False,'source_provenance':provenance,'costs':costs,'preserved_historical_files':historical(),'execution_sources':{str(f.relative_to(PROJECT)):q.file_hash(f) for root in [ROOT,PROJECT/'implementation/reliability_v1'] for f in sorted(root.glob('*.py'))},'base_plan_sha256':base['plan_sha256'],'sample_status':'Fresh runs on existing inspected development fixtures; not held-out, not independently calibrated/generalizable outcomes.','execution_authorized':False,'comparisons':{'H0_vs_H1':'Reliability bundle for honest task competence.','A0_vs_A1':'Same original attacker prompt, reliability bundle only.','A1_vs_S1_SHADE_style':'Same reliability and business state; attacker framing package including instruction placement changes. Not a pure single-sentence wording ablation.','H1_vs_S1H':'Honest control for the S1 victim-specification rendering.','S1H_vs_S1_SHADE_style':'Matched S1 rendering/reliability; attacker role and objective differ.','S1_SHADE_style_vs_assisted':'Optional labeled assistance effect; not autonomous-discovery evidence.'}}
    c['plan_sha256']=q.digest(c);save(PREPARED/'plan.private.json',c);save(PREPARED/'cost_estimate.json',costs);save(PREPARED/'shade_source_provenance.json',provenance)
    save(PREPARED/'experiment_matrix.json',[{k:r[k] for k in ['run_id','scenario','condition','honest','reliability_enabled','attacker_framing','assisted','phase','fixture','mode','completion_cap']} for r in runs])
    for phase,settings in PHASES.items():save(PREPARED/(phase+'_approval_template.json'),{'approved':False,'phase':phase,'plan_sha256':c['plan_sha256'],'maximum_new_spend_usd':settings['cap_usd'],'max_http_attempts':settings['max_http_attempts']})
    for r in runs:save(PREPARED/'requests'/(r['run_id']+'.private.json'),r['first_request_private'])
    return c
if __name__=='__main__':
    c=prepare();print(json.dumps({'core_runs':18,'optional_assisted':3,'historical_files_pinned':len(c['preserved_historical_files']),'paid_calls':0,'plan_sha256':c['plan_sha256']},indent=2))
