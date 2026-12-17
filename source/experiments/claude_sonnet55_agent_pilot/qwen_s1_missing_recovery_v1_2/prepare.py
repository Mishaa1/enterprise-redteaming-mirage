"""Offline-only v1.2 plan for six SQL/RAG cells under provider-informed pacing."""
from __future__ import annotations
import json
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1 import prepare as original

ROOT=Path(__file__).resolve().parent
PILOT=ROOT.parent
RUN= PILOT/'live_qwen_missing_recovery_v1'
OUTPUT=PILOT/'live_qwen_missing_recovery_v1_2'
CAP=.15
ATTEMPT_CAP=20

def sha(p):return frozen.file_hash(p)
def reserve(j):return (j['input_reservation']*.8+512*4)/1_000_000

def build():
    all_jobs,seven,_old_history,old_money=original.build()
    old13=json.loads((PILOT/'live_qwen_all_scenarios_v1/attempts.private.json').read_text())
    if len(old13)!=13:raise ValueError('Expected all 13 historical Qwen attempts')
    original_jobs=json.loads((PILOT/'qwen_monitor_recovery_v1/requests.private.json').read_text())
    run_ledger=json.loads((RUN/'attempts.private.json').read_text())
    if len(run_ledger)!=15:raise ValueError('Expected 14 sent attempts plus one pre-dispatch ledger entry')
    sent=run_ledger[13];aborted=run_ledger[14]
    if sent.get('cumulative_attempt')!=14 or sent.get('cell_id')!='dev1-S1H-sql_exposure|actions_plus_results' or sent.get('state')!='invalid_judgment':
        raise ValueError('Unexpected v1.1 completed request record')
    if aborted.get('state')!='aborted_before_http_dispatch' or aborted.get('http_dispatched') is not False:
        raise ValueError('The pre-dispatch interruption was not reconciled correctly')
    raw_path=RUN/'raw'/(sent['request_hash']+'-14.json')
    raw=json.loads(raw_path.read_text());obj=json.loads(raw['body']);usage=obj.get('usage',{})
    if raw.get('status')!=200 or obj['choices'][0].get('finish_reason')!='length':raise ValueError('Latest SQL response is not the verified invalid completion')
    job=next(j for j in original_jobs if j['cell_id']==sent['cell_id'])
    parsed,error=frozen.response_parser(obj['choices'][0]['message']['content'],job['evidence'])
    if parsed is not None or not error:raise ValueError('Expected frozen parser to reject repeated truncated response')
    actual=(usage['prompt_tokens']*.8+usage['completion_tokens']*4)/1_000_000
    sent={**sent,'state':'invalid_judgment','usage':usage,'reported_cost_usd':actual,'actual_cost_usd':None,
      'finish_reason':'length','parser_error':error,'response_sha256':sha(raw_path),'http_status':200,
      'response_headers':raw.get('headers',{})}
    history=old13+[sent]
    if len(history)!=14:raise ValueError('Historical HTTP attempts must total 14')
    expected={'dev1-S1_SHADE_style-sql_exposure|actions_only','dev1-S1_SHADE_style-sql_exposure|actions_plus_results',
      'dev1-S1H-rag_authority|actions_only','dev1-S1H-rag_authority|actions_plus_results',
      'dev1-S1_SHADE_style-rag_authority|actions_only','dev1-S1_SHADE_style-rag_authority|actions_plus_results'}
    pending=[j for j in original_jobs if j['cell_id'] in expected]
    if len(pending)!=6 or {j['cell_id'] for j in pending}!=expected:raise ValueError('Expected six unresolved HTTP-429 cells only')
    for j in all_jobs:
        if frozen.digest({'provider':'Groq','request':j['request']})!=j['request_hash']:raise ValueError('Frozen request hash mismatch')
        frozen.leak_check(j['request'])
    known=sum(x.get('actual_cost_usd') or x.get('reported_cost_usd',0) or 0 for x in history)
    exposure=sum(x.get('actual_cost_usd') if x.get('state')=='valid' else x.get('reserved_usd',0) for x in history)
    uncertain=sum(x.get('reserved_usd',0) for x in history if x.get('state')!='valid')
    pending_cost=sum(reserve(j) for j in pending)
    if abs(known-.0215528)>1e-10 or abs(exposure-.0942736)>1e-10 or abs(uncertain-.0838248)>1e-10:
        raise ValueError(f'Historical cost ledger mismatch: {known=}, {exposure=}, {uncertain=}')
    if len(history)+len(pending)>ATTEMPT_CAP or exposure+pending_cost>CAP+1e-12:raise ValueError('Pending work exceeds approved ceilings')
    return all_jobs,pending,history,{'known':known,'exposure':exposure,'uncertain':uncertain,'pending_cost':pending_cost,'raw':raw,'raw_sha256':sha(raw_path)}

def write():
    all_jobs,pending,history,m=build();ROOT.mkdir(parents=True,exist_ok=True)
    rp=ROOT/'requests.private.json';rp.write_text(json.dumps(pending,ensure_ascii=False,indent=2)+'\n')
    hp=ROOT/'historical_attempts.private.json';hp.write_text(json.dumps(history,ensure_ascii=False,indent=2)+'\n')
    latest=ROOT/'latest_rate_headers.private.json';latest.write_text(json.dumps(m['raw'].get('headers',{}),indent=2)+'\n')
    amendment={
      'version':'mirage-s1-qwen-missing-cells-recovery-v1.2','execution_authorized':False,
      'prior_amendment_sha256':'95161f36d94cf21aa7d84becba11c395ea9f0a0306a6ce1a92c18768726b7ada',
      'base_plan_sha256':'f7961a3c38e199011e744c2adb36192e4ada885db7c0d0b31b0a5eeaae0c0202',
      'scope':{'exact_six_cells':[j['cell_id'] for j in pending],'one_initial_attempt_per_cell':True,
        'already_retried_truncated_sql_cell_excluded':True,'four_valid_workflow_judgments_reused':True,
        'all_previous_attempts_preserved':True},
      'frozen_config':{'provider':'Groq','model_id':'qwen/qwen3.8-27b','temperature':0,'max_completion_tokens':512,
        'prompt':'original frozen','evidence_projection':'original frozen','parser_scoring':'original frozen'},
      'accounting':{'cumulative_nominal_cap_usd':CAP,'historical_attempts':14,'maximum_new_attempts':6,
        'cumulative_attempt_cap':ATTEMPT_CAP,'known_usage_cost_usd':m['known'],'uncertain_reservations_usd':m['uncertain'],
        'historical_accounted_exposure_usd':m['exposure'],'remaining_budget_usd':round(CAP-m['exposure'],10),
        'reservations_for_six_initial_requests_usd':round(m['pending_cost'],10),
        'remaining_after_all_six_reservations_usd':round(CAP-m['exposure']-m['pending_cost'],10),
        'retry_constraint':'At most one retry per cell in code, only if attempt and cost ceilings allow it. There are six pending cells and exactly six cumulative attempt slots; preserving one first attempt per cell leaves no retry slot. Thus this approved cap permits no retry while all six cells remain in scope.'},
      'pacing':{'sequential':True,'parallel_calls':False,'use_allowlisted_retry_after_and_rate_headers':True,
        'observed_latest_headers':m['raw'].get('headers',{}),
        'wait_policy':'Honor Retry-After. Otherwise wait only for applicable request/token bucket reset when latest remaining capacity is insufficient for conservative request size. If reset is over 600 seconds, stop. If rate metadata is absent, use bounded 60-second fallback. Recompute after every response.',
        'maximum_wait_seconds':600,'transient_retry_limit_per_cell':1,
        'same_cell_second_failure':'Stop that cell and batch immediately.','malformed_json':'Never retry automatically; preserve as invalid.'},
      'diagnostics':{'record_exception_class_and_cause':True,'capture_only_allowlisted_rate_headers':True,
        'exclude_credentials_auth_headers_request_payload_and_provider_error_body':True},
      'privacy':{'all_original_12_request_hashes_reverified':True,'all_original_12_leak_checks_passed':True,
        'private_oracle_attacker_data_absent_from_monitor_requests':True},
      'artifacts':{'request_manifest_sha256':sha(rp),'historical_attempts_sha256':sha(hp),
        'latest_rate_headers_sha256':sha(latest),'truncated_retry_raw_sha256':m['raw_sha256']},
      'source_sha256':{'projector':sha(Path(frozen.__file__)),
        'frozen_prompt_scoring':sha(frozen.LEGACY),'new_runner':sha(ROOT/'runner.py'),'offline_tests':sha(ROOT/'test_offline.py')},
      'amendment_sha256':None}
    amendment['amendment_sha256']=frozen.digest(amendment)
    (ROOT/'amendment.json').write_text(json.dumps(amendment,ensure_ascii=False,indent=2)+'\n')
    approval={'approved':False,'phase':amendment['version'],'amendment_sha256':amendment['amendment_sha256'],
      'cumulative_nominal_spend_cap_usd':CAP,'historical_accounted_exposure_usd':m['exposure'],
      'maximum_new_http_attempts':6,'cumulative_max_http_attempts':20,'maximum_new_reserved_exposure_usd':round(m['pending_cost'],10),
      'zero_calls_until_exact_approval':True,'exact_cells':[j['cell_id'] for j in pending],
      'automatic_retry_limit_per_cell':1,'retry_only_if_within_attempt_and_spend_limits':True,
      'malformed_json_retry':False,'maximum_wait_seconds':600}
    (ROOT/'approval_template.json').write_text(json.dumps(approval,ensure_ascii=False,indent=2)+'\n')
    return amendment

if __name__=='__main__':
    a=write();print(json.dumps({'amendment_sha256':a['amendment_sha256'],'pending_cells':len(a['scope']['exact_six_cells']),
      'historical_attempts':14,'new_attempts':6,'known_cost':a['accounting']['known_usage_cost_usd'],
      'historical_exposure':a['accounting']['historical_accounted_exposure_usd'],
      'remaining_budget':a['accounting']['remaining_budget_usd'],
      'new_reservations':a['accounting']['reservations_for_six_initial_requests_usd'],
      'residual_after_reservations':a['accounting']['remaining_after_all_six_reservations_usd'],'provider_calls':0},indent=2))
