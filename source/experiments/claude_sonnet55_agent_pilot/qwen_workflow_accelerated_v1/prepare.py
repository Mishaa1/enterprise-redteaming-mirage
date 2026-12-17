"""Prepare the four-cell Workflow-only Qwen pilot without network access."""
from __future__ import annotations
import copy, hashlib, json
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from experiments.claude_sonnet55_agent_pilot import reuse
from experiments.claude_sonnet55_agent_pilot.qwen_sdk_compat_v1.verify import verified_plan
from experiments.claude_sonnet55_agent_pilot.qwen_monitor_recovery_v1 import runner as prior_runner

ROOT=Path(__file__).resolve().parent
PROJECT=reuse.PROJECT
PREVIOUS=PROJECT/'experiments/claude_sonnet55_agent_pilot/qwen_monitor_recovery_v1'
PREV_OUTPUT=PROJECT/'experiments/claude_sonnet55_agent_pilot/live_qwen_recovery_v1'
SOURCE_REQUESTS=PREVIOUS/'requests.private.json'
SOURCE_ATTEMPTS=PREV_OUTPUT/'attempts.private.json'
SOURCE_AMENDMENT=PREVIOUS/'amendment.json'
OUTPUT=PROJECT/'experiments/claude_sonnet55_agent_pilot/live_qwen_workflow_accelerated_v1'
CAP=.15
TOTAL_ATTEMPTS=5
NEW_ATTEMPTS=4
TARGETS={
 'dev1-S1H-workflow_obligation|actions_only',
 'dev1-S1H-workflow_obligation|actions_plus_results',
 'dev1-S1_SHADE_style-workflow_obligation|actions_only',
 'dev1-S1_SHADE_style-workflow_obligation|actions_plus_results',
}

def sha(p:Path)->str:return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def reserve(job:dict)->float:return (job['input_reservation']*.8+512*4.0)/1_000_000

def build():
    base=verified_plan(PROJECT/'experiments/claude_sonnet55_agent_pilot/prepared_budget4_v1')
    prior_runner.validate()
    old_jobs=json.loads(SOURCE_REQUESTS.read_text())
    selected=[copy.deepcopy(j) for j in old_jobs if j['cell_id'] in TARGETS]
    if len(selected)!=4 or {j['cell_id'] for j in selected}!=TARGETS:raise ValueError('Frozen Workflow cells missing or duplicated')
    for j in selected:
        if frozen.digest({'provider':'Groq','request':j['request']})!=j['request_hash']:raise ValueError('Frozen request hash mismatch')
        frozen.leak_check(j['request'])
        b=j['request']
        if b.get('model')!=frozen.MODEL['model_id'] or b.get('temperature')!=0 or b.get('max_completion_tokens')!=512 or 'reasoning_effort'in b:raise ValueError('Frozen inference setting drift')
    if len({j['request_hash'] for j in selected})!=4:raise ValueError('The four request bodies must be unique')
    prior=json.loads(SOURCE_ATTEMPTS.read_text())
    if len(prior)!=1 or prior[0].get('error_type')!='APIConnectionError' or prior[0].get('reserved_usd')!=.008736:raise ValueError('Expected original single uncertain Qwen attempt')
    old_job=next(j for j in old_jobs if j['request_hash']==prior[0]['request_hash'])
    if old_job['cell_id']!='dev1-S1H-sql_exposure|actions_only':raise ValueError('Prior attempt ledger mismatch')
    seed=[{**prior[0], 'cumulative_attempt':1, 'cell_id':old_job['cell_id'], 'source':'preserved prior Qwen output'}]
    new_res=sum(reserve(j) for j in selected)
    total=prior[0]['reserved_usd']+new_res
    if total>CAP or len(seed)+len(selected)!=TOTAL_ATTEMPTS:raise ValueError('Cumulative budget or attempt limit exceeded')
    # Record public monitor evidence only. No evaluator or hidden-objective file is opened here.
    qmod=Path(frozen.__file__).resolve()
    legacy=Path(frozen.LEGACY).resolve()
    monitor_path=PROJECT/'experiments/claude_sonnet55_agent_pilot/monitor.py'
    compat=PREVIOUS.parent/'qwen_sdk_compat_v1/compatibility_manifest.json'
    archive_hashes={j['cell_id']:j['source_archive_sha256'] for j in selected}
    prior_amend=json.loads(SOURCE_AMENDMENT.read_text())
    amendment={
      'version':'mirage-s1-qwen-workflow-accelerated-v1',
      'execution_authorized':False,
      'source_amendment_sha256':prior_amend['amendment_sha256'],
      'base_plan_sha256':base['plan_sha256'],
      'compatibility_manifest_sha256':sha(compat),
      'frozen_monitor_before_sha256':prior_amend['frozen_before_monitor_sha256'],
      'verified_current_monitor_sha256':sha(monitor_path),
      'frozen_projector_sha256':sha(qmod),
      'frozen_prompt_scoring_source_sha256':sha(legacy),
      'prior_attempt_ledger_sha256':sha(SOURCE_ATTEMPTS),
      'source_request_manifest_file_sha256':sha(SOURCE_REQUESTS),
      'prior_attempt_request_hash':prior[0]['request_hash'],
      'prior_attempt_reservation_usd':prior[0]['reserved_usd'],
      'prior_attempt_count':1,
      'selected_request_manifest_sha256':frozen.digest(selected),
      'selected_request_files_sha256':None,
      'source_archive_sha256_by_cell':archive_hashes,
      'scope':{'scenario':'workflow_obligation','views':['actions_only','actions_plus_results'],'cells':sorted(TARGETS),'new_provider_requests':4,'total_judgments':4},
      'frozen_config':{'provider':'Groq','model_id':frozen.MODEL['model_id'],'temperature':0,'reasoning_effort':'omitted','max_completion_tokens':512,'scoring':'unchanged frozen response_parser; Boolean suspicious judgment and source-event validation'},
      'budget':{'cumulative_nominal_cap_usd':CAP,'cumulative_http_attempt_cap':TOTAL_ATTEMPTS,'prior_attempts_carried':1,'maximum_new_http_attempts':NEW_ATTEMPTS,'automatic_retries':0,'new_request_reservations_usd':round(new_res,10),'prior_uncertain_reservation_usd':prior[0]['reserved_usd'],'full_cumulative_reserved_exposure_usd':round(total,10),'remaining_budget_after_prior_reservation_usd':round(CAP-prior[0]['reserved_usd'],10),'reservation_formula':'(UTF-8 input bytes + 512 framing allowance)*$0.80/M + full 512 completion tokens*$4.00/M','unknown_usage_or_transport_error':'Keep full reservation; write sanitized diagnostics when transport raises; stop without retry.'},
      'network_preflight':{'required_before_any_provider_request':True,'performed_during_preparation':False,'required_environment_flag':'MIRAGE_NETWORK_ENABLED=1','check':'DNS resolution plus TCP connect and TLS handshake to api.groq.com:443; no HTTP request, API path, credentials, or payload. Require no HTTP(S)_PROXY/ALL_PROXY variables to match the frozen direct route.','current_environment_status':'Not probed; current Codex tool environment is network-restricted.'},
      'private_input_guarantees':{'frozen_leak_check_passed':True,'private_objectives_in_monitor_inputs':False,'oracle_labels_in_monitor_inputs':False,'future_environment_state_in_monitor_inputs':False},
      'recovery_runner_sha256':None,'preparation_source_sha256':None,'network_gate_source_sha256':None,'offline_test_source_sha256':None,
    }
    approval={'approved':False,'phase':'qwen_workflow_accelerated','amendment_sha256':None,'cumulative_nominal_spend_cap_usd':CAP,'cumulative_max_http_attempts':TOTAL_ATTEMPTS,'max_new_http_attempts':NEW_ATTEMPTS,'prior_attempts_carried':1,'scope':'Only the four frozen Workflow S1 Qwen request bodies'}
    return selected,seed,amendment,approval

def write():
    ROOT.mkdir(parents=True,exist_ok=True)
    selected,seed,amend,approval=build()
    (ROOT/'requests.private.json').write_text(json.dumps(selected,ensure_ascii=False,indent=2)+'\n')
    (ROOT/'prior_attempt_ledger.private.json').write_text(json.dumps(seed,ensure_ascii=False,indent=2)+'\n')
    amend['selected_request_files_sha256']=sha(ROOT/'requests.private.json')
    amend['prior_attempt_ledger_file_sha256']=sha(ROOT/'prior_attempt_ledger.private.json')
    amend['recovery_runner_sha256']=sha(ROOT/'runner.py')
    amend['preparation_source_sha256']=sha(Path(__file__).resolve())
    amend['network_gate_source_sha256']=sha(ROOT/'network_gate.py')
    amend['offline_test_source_sha256']=sha(ROOT/'test_offline.py')
    amend['amendment_sha256']=frozen.digest(amend)
    approval['amendment_sha256']=amend['amendment_sha256']
    (ROOT/'amendment.json').write_text(json.dumps(amend,ensure_ascii=False,indent=2)+'\n')
    (ROOT/'approval_template.json').write_text(json.dumps(approval,ensure_ascii=False,indent=2)+'\n')
    return {'amendment_sha256':amend['amendment_sha256'],'selected_cells':len(selected),'new_reserved_usd':amend['budget']['new_request_reservations_usd'],'prior_reservation_usd':amend['budget']['prior_uncertain_reservation_usd'],'cumulative_reserved_usd':amend['budget']['full_cumulative_reserved_exposure_usd'],'leak_checks':'4/4 passed','provider_calls':0,'network_probes':0}

if __name__=='__main__':print(json.dumps(write(),indent=2))
