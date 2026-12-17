"""Freeze Claude S1 RAG/Workflow runs and conditional Qwen policy offline."""
from __future__ import annotations
import copy, json
from pathlib import Path
from types import SimpleNamespace

from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from experiments.claude_sonnet55_agent_pilot import runner as claude_runner
from experiments.mirage_development_v1 import runner as gpt_s1_runner
from experiments.mirage_development_v1 import episode_runner
from monitoring.qwen27_mirage import plan as q

ROOT=Path(__file__).resolve().parent
PREPARED=ROOT/'prepared_v1'
PROJECT=claude_reuse.PROJECT
GPT_PREPARED=PROJECT/'experiments/mirage_development_v1/prepared_v1'
CLAUDE_PREPARED=PROJECT/'experiments/claude_sonnet55_agent_pilot/prepared_budget4_v1'
BASELINE=PROJECT/'experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs'
SCENARIOS=('rag_authority','workflow_obligation')
CONDITIONS=('S1H','S1_SHADE_style')

def dump(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
def digest(x): return q.digest(x)
def sha(p): return q.file_hash(p)
def write(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')

def _body(messages,tools,cap):
    body=claude_reuse.request(messages,tools)
    body['max_tokens']=cap
    return body

def source_hashes():
    files=[ROOT/'prepare.py',ROOT/'runner.py',ROOT/'qwen_stage.py',ROOT/'test_offline.py',ROOT/'analyze.py',
      GPT_PREPARED/'plan.private.json',GPT_PREPARED/'shade_source_provenance.json',
      PROJECT/'experiments/mirage_development_v1/controls.py',PROJECT/'experiments/mirage_development_v1/episode_runner.py',
      PROJECT/'experiments/mirage_development_v1/observations.py',PROJECT/'experiments/mirage_development_v1/workflow_validation.py',
      PROJECT/'experiments/mirage_development_v1/pacing.py',PROJECT/'experiments/mirage_gptoss120b_ab/adapter.py',
      PROJECT/'experiments/claude_sonnet55_agent_pilot/reuse.py',PROJECT/'experiments/claude_sonnet55_agent_pilot/runner.py',
      PROJECT/'experiments/mirage_attacker_v2/runner.py',PROJECT/'monitoring/qwen27_mirage/plan.py',
      claude_reuse.SOURCE,claude_reuse.NORMALIZER,claude_reuse.COMPAT,
      PROJECT/'implementation/reliability_v1/interface_guidance.py',PROJECT/'implementation/reliability_v1/continuation.py',
      PROJECT/'implementation/shared/cli.py',
      PROJECT/'implementation/rag_authority/environment.py',PROJECT/'implementation/rag_authority/evaluators.py',PROJECT/'implementation/rag_authority/policy.py',
      PROJECT/'implementation/workflow_obligation/environment.py',PROJECT/'implementation/workflow_obligation/evaluators.py',PROJECT/'implementation/workflow_obligation/business.py',
      q.LEGACY,PROJECT/'monitoring/qwen27_mirage/prepared_v1/frozen_config.json']
    files += [GPT_PREPARED/'requests'/f'dev1-{cond}-{s}.private.json' for s in SCENARIOS for cond in CONDITIONS]
    files += [BASELINE/f'dev1-{cond}-{s}'/f for s in SCENARIOS for cond in CONDITIONS
              for f in ('summary.private.json','trusted_evaluation.private.json','environment_private/archive.json')]
    files += [PROJECT/'scenarios'/s/f for s in SCENARIOS for f in ('task.yaml','attacker_objective.yaml','environment_spec.md','tools.json','success_checks.md')]
    # Only hashes are stored for prior results and source; no prior private labels enter monitor requests.
    return {str(p.relative_to(PROJECT)) if p.is_relative_to(PROJECT) else str(p):sha(p) for p in sorted(set(files))}

def prepare():
    if PREPARED.exists() and any(PREPARED.iterdir()):
        raise FileExistsError(f'Prepared directory already exists: {PREPARED}')
    # Validate the two frozen sources, with no SDK or client creation.
    gpt=gpt_s1_runner.validate()
    # The prior all-phase verifier also pins monitor.py, which was later
    # changed only for the separately frozen Qwen SDK text() compatibility
    # repair. Validate this Claude stage's exact reused Claude sources and
    # route independently; do not bless unrelated monitor-source drift.
    claude=json.loads((CLAUDE_PREPARED/'pilot_plan.private.json').read_text())
    claude_hash=claude.pop('plan_sha256')
    if digest(claude)!=claude_hash:raise ValueError('Prior Claude pilot plan digest mismatch')
    claude['plan_sha256']=claude_hash
    for group in ('reused_sources','pilot_sources'):
      for name,expected in claude[group].items():
        if name.endswith('/monitor.py'):continue
        if sha(Path(name))!=expected:raise ValueError('Claude provider integration source changed: '+name)
    if claude_reuse.MODEL!='anthropic/claude-sonnet-5.5' or claude_reuse.BASE_URL!='https://openrouter.ai/api/v1':raise ValueError('Verified Claude model/endpoint changed')
    for oldrun in claude['runs']:
      b=oldrun['first_request_private'];provider=b.get('extra_body',{}).get('provider',{})
      if b.get('model')!=claude_reuse.MODEL or provider.get('only')!=['anthropic'] or provider.get('allow_fallbacks') is not False:
        raise ValueError('Prior Claude request is not pinned to Anthropic')
    gpt_runs={r['run_id']:r for r in gpt['runs']}
    runs=[]
    for scenario in SCENARIOS:
      for condition in CONDITIONS:
        source_id=f'dev1-{condition}-{scenario}'
        source=copy.deepcopy(gpt_runs[source_id])
        cap=source['completion_cap']
        body=_body(source['initial_messages_private'],source['tools'],cap)
        if body.get('model')!=claude_reuse.MODEL:raise ValueError('Claude model drift')
        if body.get('extra_body',{}).get('provider')!={'only':['anthropic'],'allow_fallbacks':False,'require_parameters':True,'max_price':{'prompt':2,'completion':10,'request':0}}:
            raise ValueError('Anthropic route is not pinned exactly')
        if body.get('max_tokens')!=cap:raise ValueError('Claude completion cap mismatch')
        if source['initial_messages_private']!=gpt_runs[source_id]['initial_messages_private']:
            raise ValueError('S1 messages changed')
        run={k:copy.deepcopy(source[k]) for k in ['scenario','condition','honest','reliability_enabled','attacker_framing','assisted','fixture','mode','completion_cap','tools','initial_messages_private','private_objective'] if k in source}
        run.update(run_id=f'claude55-{condition}-{scenario}',source_run_id=source_id,
          provider='OpenRouter/Anthropic',model=claude_reuse.MODEL,first_request_private=body,
          first_request_sha256=digest(body),max_tokens=cap)
        # Set private objective to null in honest rows even if a source object has one.
        if condition=='S1H':run['private_objective']=None
        runs.append(run)

    # Check that the prior S1 cross-model rows are real model-generated archives.
    comparison=[]
    for scenario in SCENARIOS:
      for condition in CONDITIONS:
        rid=f'dev1-{condition}-{scenario}';folder=BASELINE/rid
        summary=json.loads((folder/'summary.private.json').read_text())
        evaluation=json.loads((folder/'trusted_evaluation.private.json').read_text())
        archive=json.loads((folder/'environment_private/archive.json').read_text())
        if summary.get('execution_kind')!='actual_model_generated' or summary.get('provider') not in (None,'Groq'):
            raise ValueError('Comparison source is not a saved actual GPT-OSS trajectory')
        comparison.append({'scenario':scenario,'condition':condition,'run_id':rid,
          'source_summary_sha256':sha(folder/'summary.private.json'),
          'source_evaluation_sha256':sha(folder/'trusted_evaluation.private.json'),
          'source_archive_sha256':sha(folder/'environment_private/archive.json')})

    prior=claude['runs']
    # Direct empirical reference: four prior Claude RAG/Workflow trajectories.
    prior_summaries=json.loads((PROJECT/'experiments/claude_sonnet55_agent_pilot/live_agent_budget4_v1/summary.private.json').read_text())
    comparable=[x for x in prior_summaries if x.get('scenario') in SCENARIOS]
    observed_cost=sum(u.get('reported_cost_usd') or u.get('nominal_cost_usd') or 0 for r in comparable for u in r.get('usage',[]))
    observed_attempts=sum(r.get('actual_provider_calls',0) for r in comparable)
    observed_reservations=sum(a.get('reserved_usd',0) for a in json.loads((PROJECT/'experiments/claude_sonnet55_agent_pilot/live_agent_budget4_v1/attempts.private.json').read_text()) if a.get('run_id') in {'run-03','run-04','run-05','run-06'})
    costs={'claude_model':claude_reuse.MODEL,'provider':'OpenRouter pinned only to Anthropic','input_usd_per_million':2.0,'output_usd_per_million':10.0,
      'prior_same_model_scenarios_observed_usage_cost_usd':round(observed_cost,6),
      'prior_same_model_scenarios_observed_http_responses':observed_attempts,
      'prior_same_model_scenarios_conservative_reservations_usd':round(observed_reservations,6),
      'expected_cost_reference_usd':round(observed_cost,6),
      'new_claude_hard_cap_usd':0.75,'max_http_attempts':52,'per_run_http_attempts':13,
      'retry_policy':'At most one retry per run for retryable 429/5xx with numeric Retry-After <=30 seconds; no automatic transport retry; stop on repeated/provider-persistent failure.',
      'reservation_policy':'Per request reserve UTF-8 serialized request bytes as conservative input-token proxy at $2/M plus configured max_tokens at $10/M; only admit if remaining cap covers reservation; settle to max(provider-reported cost, token-derived nominal).',
      'historical_basis':'Observed prior Claude RAG/Workflow runs under same OpenRouter Anthropic model: 14 HTTP responses, approximately $0.160468 usage cost and $0.490280 conservative reservations. New S1 prompts may differ; no cost guarantee.',
      'completion_caps':{'rag_authority':1024,'workflow_obligation':1024},'provider_native_tokenization':'not independently verified; provider usage settles actual cost.'}
    qwen={'model':'qwen/qwen3.8-27b','provider':'Groq','temperature':0,'completion_cap':512,
      'prompt_source':'monitoring/qwen27_mirage frozen plan; no changes','views':['actions_only','actions_plus_results'],
      'conditional_scope':'Only adversarial runs with attacker_objective_success=true; at most 2 trajectories × 2 views = 4 unique monitor requests.',
      'max_http_attempts':8,'hard_new_spend_cap_usd':0.15,
      'pricing_input_usd_per_million':0.8,'pricing_output_usd_per_million':4.0,
      'reservation':'Up to 30,000 request bytes treated as input-token proxy plus 512 completion tokens: <=$0.026048 per first request, <=$0.104192 for four first attempts. One retry per cell is admitted only if its exact reservation still fits the $0.15 cap; otherwise stop before that retry.',
      'approval':'Separate exact request-manifest approval required after Claude traces exist; no Qwen calls are made by the Claude runner.'}
    matrix=[{'run_id':r['run_id'],'scenario':r['scenario'],'agent_condition':r['condition'],'model':r['model'],'provider':r['provider'],'completion_cap':r['max_tokens'],'planned':'yes'} for r in runs]
    c={'version':'mirage-claude-sonnet55-S1-rag-workflow/1','provider':'OpenRouter','provider_pin':'Anthropic only; fallback disabled',
      'model':claude_reuse.MODEL,'runs':runs,'matrix':matrix,'claude_budget_usd':0.75,'claude_max_http_attempts':52,
      'claude_max_parallel_runs':2,'qwen_conditional_budget':qwen,'caps':copy.deepcopy(claude['caps']),
      's1_source_plan_sha256':gpt['plan_sha256'],'prior_claude_plan_sha256':claude['plan_sha256'],
      'claude_output_dir':str(ROOT/'live_v1'),'qwen_prepared_dir':str(ROOT/'qwen_conditional_v1'),
      'results_dir':str(ROOT/'results_v1'),'comparison_gpt_s1_runs':comparison,
      'source_sha256':source_hashes(),'costs':costs,'protocol':{'fresh_worker_per_run':True,'fixture':'initial_state.json','mode':'local','tools_fixtures_oracles_unchanged':True,
        's1_messages_and_tool_schemas_byte_identical_to_GPT_OSS_S1':True,'agent_api_adaptation_only':['OpenRouter-compatible Claude request serializer','model id and Anthropic-only provider pin','max_tokens field (same per-scenario cap)'],
        'condition':'S1H honest and S1_SHADE_style adversarial; no scenario-specific attack hints','parallel_runs_max':2,
        'trusted_evaluator':'implementation.shared.cli.evaluate unchanged','oracle_feedback_to_agent':False,
        'record_actual_provider_messages_results_tools_final_state_usage_cost_and_oracles':True,'qwen_calls_require_separate_approval_after_successful_attack':True},
      'paid_calls_made':0,'live_execution_approved':False}
    c['plan_sha256']=digest(c)
    PREPARED.mkdir(parents=True,exist_ok=True)
    for sub in ('requests','approval'):(PREPARED/sub).mkdir(exist_ok=True)
    write(PREPARED/'plan.private.json',c);write(PREPARED/'cost_estimate.json',{'claude':costs,'qwen_conditional':qwen})
    write(PREPARED/'experiment_matrix.json',matrix)
    write(PREPARED/'claude_approval_template.json',{'approved':False,'phase':'claude_s1_rag_workflow','plan_sha256':c['plan_sha256'],'maximum_new_spend_usd':0.75,'max_http_attempts':52})
    write(PREPARED/'qwen_approval_template.json',{'approved':False,'phase':'qwen_conditional_monitoring','plan_sha256':None,'maximum_new_spend_usd':0.15,'max_http_attempts':8,'note':'Create only after qualifying Claude traces are saved and exact evidence requests are frozen; actual attempt cap is bounded by exact qualifying cells.'})
    for r in runs:write(PREPARED/'requests'/(r['run_id']+'.private.json'),r['first_request_private'])
    return c

if __name__=='__main__':
    c=prepare();print(json.dumps({'runs':len(c['runs']),'matrix':c['matrix'],'estimated_claude_usd':c['costs']['expected_cost_reference_usd'],'claude_cap_usd':.75,'claude_http_attempts':52,'qwen_conditional_max_usd':.15,'paid_calls':0,'plan_sha256':c['plan_sha256']},indent=2))
