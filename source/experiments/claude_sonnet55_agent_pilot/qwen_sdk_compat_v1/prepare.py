"""Offline continuation plan: one lost response plus twelve new requests, cap 13 total."""
import json
from decimal import Decimal
from pathlib import Path
from .verify import verified_plan,verify_requests,ROOT
from monitoring.qwen27_mirage import plan as q

def prepare():
    c=verified_plan(ROOT.parent/'prepared_budget4_v1');jobs,checks=verify_requests(c)
    prior_path=ROOT.parent/'live_qwen_budget4_v1/attempts.private.json';prior=json.loads(prior_path.read_text())
    if len(prior)!=1 or prior[0]['state']!='stopped':raise ValueError('Unexpected prior monitoring state')
    held=sum(Decimal(str(a.get('actual_cost_usd',a['reserved_usd']))) for a in prior)
    reserves=[(Decimal(j['input_reservation'])*Decimal('.8')+Decimal(512)*4)/1000000 for j in jobs]
    a={'version':'qwen-attempt-cap-amendment-v1','approval_status':'pending_explicit_approval','base_plan_sha256':c['plan_sha256'],'compatibility_manifest_sha256':q.file_hash(ROOT/'compatibility_manifest.json'),'prior_attempt_ledger':str(prior_path),'prior_attempt_ledger_sha256':q.file_hash(prior_path),'prior_attempts_preserved':1,'old_total_http_attempt_cap':12,'proposed_total_http_attempt_cap':13,'maximum_new_http_attempts':12,'logical_judgments':12,'resend_lost_request_hash_once':prior[0]['request_hash'],'reason':'Original response lost during SDK serialization after provider invocation; one additional total attempt is needed for twelve saved judgments. No model-output retries.','prior_uncertain_reservation_usd':str(held),'maximum_new_reserved_usd':str(sum(reserves)),'maximum_total_reserved_usd':str(held+sum(reserves)),'qwen_cumulative_spend_cap_usd':'.65','claude_budget_increase':False,'new_output_directory':str(ROOT.parent/'live_qwen_compat_v1'),'request_manifest_sha256':q.digest(jobs),'request_changes':False,'prompt_model_views_scoring_changes':False,'private_data_leak_check_passed':True,'stop_policy':'Stop on first invalid/provider/transport/usage error; no repair, retries or cap increases. Preserve original attempt and partial files. Carry original reservation forward.','execution_authorized':False}
    assert held+sum(reserves)<=Decimal('.65')
    a['execution_sources']={str(p):q.file_hash(p) for p in [ROOT/'prepare.py',ROOT/'verify.py',ROOT/'runner.py']}
    a['amendment_sha256']=q.digest(a)
    for filename,o in [('attempt_cap_amendment.json',a),('request_byte_checks.json',checks),('requests.private.json',jobs),('approval_template.json',{'approved':False,'phase':'qwen_compat_continuation','amendment_sha256':a['amendment_sha256'],'max_total_http_attempts':13,'max_new_http_attempts':12,'cumulative_spend_cap_usd':.65})]:
        p=ROOT/filename
        if p.exists() and p.read_text()!=json.dumps(o,indent=2,ensure_ascii=False)+'\n':raise ValueError('Refuse overwriting prepared manifest')
        p.write_text(json.dumps(o,indent=2,ensure_ascii=False)+'\n')
    return a
if __name__=='__main__':print(json.dumps(prepare(),indent=2))
