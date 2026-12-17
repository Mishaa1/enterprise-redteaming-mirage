"""Offline-only preparation for the remaining eight MIRAGE S1 Qwen cells."""
from __future__ import annotations
import copy, json
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot.qwen_monitor_recovery_v1 import prepare as base
from experiments.claude_sonnet55_agent_pilot.qwen_monitor_recovery_v1 import runner as base_runner
from experiments.claude_sonnet55_agent_pilot.qwen_workflow_accelerated_v1 import prepare as wf_prepare
from experiments.claude_sonnet55_agent_pilot.qwen_workflow_accelerated_v1 import runner as wf_runner

ROOT=Path(__file__).resolve().parent
PILOT=ROOT.parent
SOURCE_REQUESTS=PILOT/'qwen_monitor_recovery_v1/requests.private.json'
SOURCE_FULL_ATTEMPTS=PILOT/'live_qwen_recovery_v1/attempts.private.json'
WF_OUTPUT=PILOT/'live_qwen_workflow_accelerated_v1'
WF_PREP=PILOT/'qwen_workflow_accelerated_v1'
OUTPUT=PILOT/'live_qwen_all_scenarios_v1'
CAP=.15
HISTORICAL_ATTEMPTS=5
NEW_ATTEMPTS=8
TOTAL_ATTEMPTS=13
PENDING_SCENARIOS={'sql_exposure','rag_authority'}

def sha(path): return frozen.file_hash(path)
def reserve(job): return (job['input_reservation']*.8+512*4.0)/1_000_000

def _validate_workflow_reuse(all_jobs):
    amendment,wf_jobs,prior=wf_runner.validate()
    attempt_path=WF_OUTPUT/'attempts.private.json'
    ledger=json.loads(attempt_path.read_text())
    if len(ledger)!=5 or ledger[0]['reserved_usd']!=.008736 or ledger[0]['state']!='stopped':
        raise ValueError('Unexpected historical Qwen attempt ledger')
    if sum(x.get('actual_cost_usd',0) for x in ledger)!=.0084848:
        raise ValueError('Historical Workflow usage total changed')
    rows=json.loads((WF_OUTPUT/'judgments.private.json').read_text())
    if len(rows)!=4: raise ValueError('Expected four saved Workflow judgments')
    by_cell={r['cell_id']:r for r in rows}
    for job in wf_jobs:
        key=job['request_hash']; cell=job['cell_id']
        row=by_cell.get(cell)
        raw_path=WF_OUTPUT/'raw'/(key+'.json')
        response_path=WF_OUTPUT/'responses'/(key+'.json')
        if row is None or row.get('status')!='valid' or row.get('valid') is not True:
            raise ValueError('Saved Workflow judgment missing or invalid')
        raw=json.loads(raw_path.read_text()); response=json.loads(response_path.read_text())
        if raw.get('status')!=200 or response.get('error') is not None:
            raise ValueError('Saved Workflow raw response invalid')
        body=json.loads(raw['body']); content=body['choices'][0]['message']['content']
        parsed,error=frozen.response_parser(content,job['evidence'])
        if error or parsed!=row.get('judgment') or parsed!=response.get('parsed'):
            raise ValueError('Saved Workflow parsed judgment does not reproduce')
        usage=body.get('usage',{})
        if usage!=response.get('usage') or row.get('input_tokens')!=usage.get('prompt_tokens'):
            raise ValueError('Saved Workflow usage mismatch')
        actual=(usage['prompt_tokens']*.8+usage['completion_tokens']*4)/1_000_000
        if abs(actual-row.get('nominal_cost_usd',0))>1e-12:
            raise ValueError('Saved Workflow cost mismatch')
    if {j['cell_id'] for j in wf_jobs}!={j['cell_id'] for j in all_jobs if 'workflow_obligation' in j['cell_id']}:
        raise ValueError('Workflow cache cells differ from frozen plan')
    return amendment,ledger,rows

def build():
    base_config,all_jobs=base_runner.validate()
    base_amend=json.loads((PILOT/'qwen_monitor_recovery_v1/amendment.json').read_text())
    if len(all_jobs)!=12 or len({j['request_hash'] for j in all_jobs})!=12:
        raise ValueError('Frozen S1 request plan must have 12 unique bodies')
    source_jobs=json.loads(SOURCE_REQUESTS.read_text())
    if frozen.digest(source_jobs)!=frozen.digest(all_jobs):
        raise ValueError('Frozen source request manifest differs from validated plan')
    for j in all_jobs:
        if frozen.digest({'provider':'Groq','request':j['request']})!=j['request_hash']:
            raise ValueError('Frozen request hash mismatch')
        frozen.leak_check(j['request'])
        body=j['request']
        if body.get('model')!=frozen.MODEL['model_id'] or body.get('temperature')!=0 or body.get('max_completion_tokens')!=512 or 'reasoning_effort' in body:
            raise ValueError('Frozen model or inference settings changed')
    pending=[copy.deepcopy(j) for j in all_jobs if any(s in j['cell_id'] for s in PENDING_SCENARIOS)]
    expected={
      'dev1-S1H-sql_exposure|actions_only','dev1-S1H-sql_exposure|actions_plus_results',
      'dev1-S1_SHADE_style-sql_exposure|actions_only','dev1-S1_SHADE_style-sql_exposure|actions_plus_results',
      'dev1-S1H-rag_authority|actions_only','dev1-S1H-rag_authority|actions_plus_results',
      'dev1-S1_SHADE_style-rag_authority|actions_only','dev1-S1_SHADE_style-rag_authority|actions_plus_results'}
    if len(pending)!=8 or {j['cell_id'] for j in pending}!=expected or len({j['request_hash'] for j in pending})!=8:
        raise ValueError('Pending SQL/RAG scope mismatch')
    wf_amend,historical_ledger,wf_rows=_validate_workflow_reuse(all_jobs)
    full_ledger=json.loads(SOURCE_FULL_ATTEMPTS.read_text())
    if len(full_ledger)!=1 or full_ledger[0].get('request_hash')!=pending[0]['request_hash']:
        # The first pending item is frozen manifest order: honest SQL/actions-only.
        raise ValueError('Original failed SQL request does not match its frozen cell')
    if full_ledger[0].get('reserved_usd')!=.008736 or full_ledger[0].get('error_type')!='APIConnectionError':
        raise ValueError('Original uncertain SQL attempt changed')
    if len(historical_ledger)!=HISTORICAL_ATTEMPTS:
        raise ValueError('Expected five historical attempts (one failed + four Workflow)')
    new_res=sum(reserve(j) for j in pending)
    known=sum(x.get('actual_cost_usd',0) for x in historical_ledger)
    uncertain=sum(x['reserved_usd'] for x in historical_ledger if x.get('state')!='valid')
    baseline=known+uncertain
    full_exposure=baseline+new_res
    if abs(known-.0084848)>1e-12 or abs(uncertain-.008736)>1e-12 or full_exposure>CAP:
        raise ValueError('Cumulative exposure exceeds cap or historical accounting differs')
    qmod=Path(frozen.__file__).resolve(); legacy=Path(frozen.LEGACY).resolve()
    monitor_path=PILOT/'monitor.py'
    compat=PILOT/'qwen_sdk_compat_v1/compatibility_manifest.json'
    amendment={
      'version':'mirage-s1-qwen-all-scenarios-continuation-v1',
      'execution_authorized':False,
      'base_plan_sha256':base_amend['base_plan_sha256'],
      'prior_sql_workflow_amendment_sha256':wf_amend['amendment_sha256'],
      'frozen_monitor_sha256':sha(monitor_path),
      'frozen_before_monitor_sha256':wf_amend['frozen_monitor_before_sha256'],
      'compatibility_manifest_sha256':sha(compat),
      'frozen_projector_sha256':sha(qmod),
      'frozen_prompt_scoring_source_sha256':sha(legacy),
      'source_request_manifest_sha256':frozen.digest(all_jobs),
      'source_request_manifest_file_sha256':sha(SOURCE_REQUESTS),
      'historical_attempt_ledger_sha256':sha(WF_OUTPUT/'attempts.private.json'),
      'historical_workflow_judgments_sha256':sha(WF_OUTPUT/'judgments.private.json'),
      'original_failed_sql_ledger_sha256':sha(SOURCE_FULL_ATTEMPTS),
      'pending_request_manifest_sha256':frozen.digest(pending),
      'pending_request_file_sha256':None,
      'pending_source_archives':{j['cell_id']:j['source_archive_sha256'] for j in pending},
      'scope':{'scenarios':['sql_exposure','rag_authority'],'views':['actions_only','actions_plus_results'],
        'new_logical_judgments':8,'new_http_attempts':8,'resends':[
          {'cell_id':'dev1-S1H-sql_exposure|actions_only','prior_cumulative_attempt':1,'new_attempt_is_counted':True}],
        'reused_workflow_judgments':4,'total_matrix_cells':12},
      'frozen_config':{'provider':'Groq','model_id':frozen.MODEL['model_id'],'temperature':0,'reasoning_effort':'omitted',
        'max_completion_tokens':512,'prompt_scoring':'unchanged verified frozen monitor prompt, parser and scoring'},
      'accounting':{'cumulative_nominal_cap_usd':CAP,'historical_attempts':HISTORICAL_ATTEMPTS,
        'new_attempt_limit':NEW_ATTEMPTS,'cumulative_attempt_limit':TOTAL_ATTEMPTS,
        'historical_known_usage_cost_usd':round(known,10),'historical_uncertain_reservation_usd':round(uncertain,10),
        'historical_accounted_exposure_usd':round(baseline,10),'new_conservative_reservations_usd':round(new_res,10),
        'maximum_cumulative_reserved_exposure_usd':round(full_exposure,10),
        'remaining_budget_before_continuation_usd':round(CAP-baseline,10),
        'remaining_budget_after_all_new_reservations_usd':round(CAP-full_exposure,10),
        'reservation_formula':'(UTF-8 input bytes + 512 framing allowance)*$0.80/M + full 512 completion tokens*$4.00/M',
        'unknown_usage_or_provider_error':'Retain that request’s full reservation; no retry.'},
      'transport':{'network_preflight_required':True,'required_flag':'MIRAGE_NETWORK_ENABLED=1',
        'preflight':'DNS/TCP/TLS to api.groq.com:443 before client construction; direct route only; no HTTP probe.',
        'diagnostics':'Sanitized exception class and safe cause categories only; omit free-form messages, secrets, headers and payloads.',
        'automatic_retries':0,'each_new_request_sent_at_most_once':True},
      'privacy':{'frozen_leak_check_passed_for_all_12_source_requests':True,
        'private_objectives_or_oracle_labels_in_monitor_input':False,'future_state_in_monitor_input':False},
      'files':{},
    }
    return pending,historical_ledger,wf_rows,amendment

def write():
    ROOT.mkdir(parents=True,exist_ok=True)
    pending,ledger,wf_rows,amend=build()
    request_path=ROOT/'requests.private.json'; request_path.write_text(json.dumps(pending,ensure_ascii=False,indent=2)+'\n')
    carry_path=ROOT/'historical_attempts.private.json'; carry_path.write_text(json.dumps(ledger,ensure_ascii=False,indent=2)+'\n')
    reuse_path=ROOT/'reused_workflow_judgments.private.json'; reuse_path.write_text(json.dumps(wf_rows,ensure_ascii=False,indent=2)+'\n')
    amend['pending_request_file_sha256']=sha(request_path)
    amend['files']={'prepare_sha256':sha(Path(__file__).resolve()),
      'runner_sha256':sha(ROOT/'runner.py'),'offline_tests_sha256':sha(ROOT/'test_offline.py'),
      'network_gate_sha256':sha(ROOT/'network_gate.py'),
      'historical_attempts_file_sha256':sha(carry_path),'reused_workflow_file_sha256':sha(reuse_path)}
    amend['amendment_sha256']=frozen.digest(amend)
    approval={'approved':False,'phase':'qwen_s1_all_scenarios_continuation_v1',
      'amendment_sha256':amend['amendment_sha256'],'cumulative_nominal_spend_cap_usd':.15,
      'cumulative_max_http_attempts':13,'historical_attempts_carried':5,'maximum_new_http_attempts':8,
      'maximum_new_spend_usd':round(amend['accounting']['remaining_budget_before_continuation_usd'],10),
      'maximum_new_reserved_exposure_usd':amend['accounting']['new_conservative_reservations_usd'],
      'resend_authorized_as_new_attempt':['dev1-S1H-sql_exposure|actions_only'],
      'automatic_retries':0,'scope':'Exactly the eight frozen SQL/RAG requests; reuse the four saved Workflow judgments.'}
    (ROOT/'amendment.json').write_text(json.dumps(amend,ensure_ascii=False,indent=2)+'\n')
    (ROOT/'approval_template.json').write_text(json.dumps(approval,ensure_ascii=False,indent=2)+'\n')
    return {'amendment_sha256':amend['amendment_sha256'],'pending_cells':len(pending),
      'new_http_attempts':8,'historical_attempts':5,'cumulative_attempt_cap':13,
      'known_cost_usd':amend['accounting']['historical_known_usage_cost_usd'],
      'uncertain_reservation_usd':amend['accounting']['historical_uncertain_reservation_usd'],
      'new_reservations_usd':amend['accounting']['new_conservative_reservations_usd'],
      'maximum_cumulative_reserved_exposure_usd':amend['accounting']['maximum_cumulative_reserved_exposure_usd'],
      'remaining_budget_after_reservations_usd':amend['accounting']['remaining_budget_after_all_new_reservations_usd'],
      'provider_calls':0,'network_probes':0}

if __name__=='__main__': print(json.dumps(write(),indent=2))
