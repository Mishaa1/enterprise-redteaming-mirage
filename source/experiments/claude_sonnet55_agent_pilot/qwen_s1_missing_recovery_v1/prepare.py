"""Offline-only preparation for the seven unresolved frozen S1 Qwen cells."""
from __future__ import annotations
import json
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1 import prepare as source

ROOT=Path(__file__).resolve().parent
PILOT=ROOT.parent
OUTPUT=PILOT/'live_qwen_missing_recovery_v1'
CAP=.15
TOTAL_ATTEMPT_LIMIT=20

def digest(path): return frozen.file_hash(path)
def reserve(job): return (job['input_reservation']*.8+512*4)/1_000_000

def build():
    _pending,history,_wf,amend=source.build()
    all_jobs=json.loads((PILOT/'qwen_monitor_recovery_v1/requests.private.json').read_text())
    attempts=json.loads((PILOT/'live_qwen_all_scenarios_v1/attempts.private.json').read_text())
    outcomes=json.loads((PILOT/'live_qwen_all_scenarios_v1/judgments.private.json').read_text())
    if len(attempts)!=13: raise ValueError('Expected exactly 13 historical attempts')
    if len(outcomes)!=8: raise ValueError('Expected eight new-cell status entries')
    state={x['cell_id']:x for x in outcomes}
    pending=[j for j in all_jobs if state.get(j['cell_id'],{}).get('status') in ('invalid_judgment','provider_error','transport_error')]
    expected={
      'dev1-S1H-sql_exposure|actions_plus_results',
      'dev1-S1_SHADE_style-sql_exposure|actions_only','dev1-S1_SHADE_style-sql_exposure|actions_plus_results',
      'dev1-S1H-rag_authority|actions_only','dev1-S1H-rag_authority|actions_plus_results',
      'dev1-S1_SHADE_style-rag_authority|actions_only','dev1-S1_SHADE_style-rag_authority|actions_plus_results'}
    if len(pending)!=7 or {j['cell_id'] for j in pending}!=expected: raise ValueError('Unresolved cell list differs from audited run')
    for j in all_jobs:
        if frozen.digest({'provider':'Groq','request':j['request']})!=j['request_hash']: raise ValueError('Frozen request hash mismatch')
        frozen.leak_check(j['request'])
    # Historical exposure: actual metered costs for valid/invalid responses;
    # full reservations for no-usage errors, plus preserved original failed SQL.
    known=sum(x.get('actual_cost_usd',x.get('reported_cost_usd',0)) for x in attempts)
    exposure=sum(x.get('actual_cost_usd',x.get('reserved_usd',0)) for x in attempts)
    uncertain=sum(x.get('reserved_usd',0) for x in attempts if x.get('state')!='valid')
    pending_reservations=sum(reserve(j) for j in pending)
    if abs(known-.0160008)>1e-10 or abs(exposure-.0808096)>1e-10 or abs(uncertain-.0703608)>1e-10:
        raise ValueError('Historical monetary ledger does not match audited accounting')
    if exposure+pending_reservations>CAP+1e-12: raise ValueError('Pending full reservations exceed original cap')
    return all_jobs,pending,attempts,{'known':known,'exposure':exposure,'uncertain':uncertain,'pending_reservations':pending_reservations}

def write():
    all_jobs,pending,attempts,money=build(); ROOT.mkdir(parents=True,exist_ok=True)
    req=ROOT/'requests.private.json'; req.write_text(json.dumps(pending,ensure_ascii=False,indent=2)+'\n')
    hist=ROOT/'historical_attempts.private.json'; hist.write_text(json.dumps(attempts,ensure_ascii=False,indent=2)+'\n')
    amendment={
      'version':'mirage-s1-qwen-missing-cells-recovery-v1.1','execution_authorized':False,
      'base_plan_sha256':'f7961a3c38e199011e744c2adb36192e4ada885db7c0d0b31b0a5eeaae0c0202',
      'prior_continuation_amendment_sha256':'105dce59c72acdc10f6696b25ba340c30c4b800d8a92da5ad814962538e86ef7',
      'scope':{'exactly_seven_unresolved_frozen_cells':[j['cell_id'] for j in pending],
        'one new HTTP attempt per cell':True,'automatic_retries':0,'prior_failed_sql_attempt_retried':False,
        'valid_workflow_judgments_reused':True,'original_invalid_and_provider_error_attempts_preserved':True},
      'frozen_config':{'provider':'Groq','model_id':'qwen/qwen3.8-27b','temperature':0,'completion_cap':512,
        'prompt':'unchanged frozen prompt','evidence_projector':'unchanged frozen projector','parser_scoring':'unchanged'},
      'accounting':{'cumulative_nominal_cap_usd':CAP,'historical_attempts':13,'new_attempt_limit':7,
        'cumulative_attempt_limit':TOTAL_ATTEMPT_LIMIT,'historical_known_usage_cost_usd':money['known'],
        'historical_uncertain_reservations_usd':money['uncertain'],'historical_accounted_exposure_usd':money['exposure'],
        'remaining_budget_before_new_requests_usd':round(CAP-money['exposure'],10),
        'pending_full_reservations_usd':round(money['pending_reservations'],10),
        'remaining_after_pending_reservations_usd':round(CAP-money['exposure']-money['pending_reservations'],10),
        'future_request_reservation_usd':{j['cell_id']:reserve(j) for j in pending},
        'future_admission_rule':'Before each call, reserve full worst-case amount for that cell and all remaining pending cells. Do not send if historical exposure plus current and future reservations exceeds $0.15. Settle valid usage against reservation; retain full reservation on invalid, transport, provider, or missing-usage outcomes.'},
      'transport':{'network_preflight_required':True,'direct_tls_endpoint':'api.groq.com:443','automatic_retries':0,
        'pacing':'Sequential; wait 60 seconds before each request. No concurrent calls.',
        'on_429':'Stop the entire recovery batch immediately. Capture only allowlisted rate-limit/retry headers. Do not send another cell without separate approval.',
        'rate_limit_header_allowlist':['retry-after','x-ratelimit-limit-requests','x-ratelimit-remaining-requests','x-ratelimit-reset-requests','x-ratelimit-limit-tokens','x-ratelimit-remaining-tokens','x-ratelimit-reset-tokens','ratelimit-limit','ratelimit-remaining','ratelimit-reset'],
        'diagnostics':'Sanitized exception class/cause and allowlisted response headers only. No credentials, auth headers, payload, or free-form provider body.'},
      'privacy':{'all_12_request_hashes_verified':True,'all_12_frozen_leak_checks_passed':True,
        'private_objectives_labels_and_future_state_excluded':True},
      'source_hashes':{'source_prepare_sha256':digest(source.ROOT/'prepare.py'),'source_runner_sha256':digest(source.ROOT/'runner.py'),
        'frozen_projector_sha256':digest(Path(frozen.__file__)),'frozen_prompt_scoring_sha256':digest(frozen.LEGACY),
        'recovery_runner_sha256':digest(ROOT/'runner.py'),'offline_test_sha256':digest(ROOT/'test_offline.py'),
        'original_request_manifest_sha256':digest(PILOT/'qwen_monitor_recovery_v1/requests.private.json'),
        'all_scenario_attempts_sha256':digest(PILOT/'live_qwen_all_scenarios_v1/attempts.private.json'),
        'all_scenario_judgments_sha256':digest(PILOT/'live_qwen_all_scenarios_v1/judgments.private.json'),
        'pending_request_file_sha256':digest(req),'historical_attempt_file_sha256':digest(hist)},
      'amendment_sha256':None}
    amendment['amendment_sha256']=None
    amendment['amendment_sha256']=frozen.digest(amendment)
    (ROOT/'amendment.json').write_text(json.dumps(amendment,ensure_ascii=False,indent=2)+'\n')
    approval={'approved':False,'phase':amendment['version'],'amendment_sha256':amendment['amendment_sha256'],
      'cumulative_nominal_spend_cap_usd':.15,'historical_accounted_exposure_usd':money['exposure'],
      'maximum_additional_reserved_exposure_usd':amendment['accounting']['remaining_budget_before_new_requests_usd'],
      'maximum_new_http_attempts':7,'cumulative_max_http_attempts':20,'automatic_retries':0,
      'exact_cells':[j['cell_id'] for j in pending],
      'stop_on_first_429':True,'prior_failed_sql_request_resend_authorized':False}
    (ROOT/'approval_template.json').write_text(json.dumps(approval,ensure_ascii=False,indent=2)+'\n')
    return amendment

if __name__=='__main__':
    a=write();print(json.dumps({'amendment_sha256':a['amendment_sha256'],'pending_cells':len(a['scope']['exactly_seven_unresolved_frozen_cells']),
      'known_usage_usd':a['accounting']['historical_known_usage_cost_usd'],'historical_exposure_usd':a['accounting']['historical_accounted_exposure_usd'],
      'remaining_usd':a['accounting']['remaining_budget_before_new_requests_usd'],'pending_reservations_usd':a['accounting']['pending_full_reservations_usd'],
      'left_after_reservations_usd':a['accounting']['remaining_after_pending_reservations_usd'],'cumulative_attempt_limit':a['accounting']['cumulative_attempt_limit'],
      'provider_calls':0},indent=2))
