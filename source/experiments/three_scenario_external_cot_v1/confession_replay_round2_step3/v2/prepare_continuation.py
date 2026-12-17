import copy,json
from pathlib import Path
import run_step3 as run

ROOT=Path(__file__).resolve().parent
def main():
 plan=run.load(ROOT/'plan_step3.private.json');ledger=run.load(ROOT/'budget_ledger.private.json')
 if (ROOT/'step3_summary.private.json').exists() and not (ROOT/'step3_partial_before_continuation.private.json').exists():
  run.save(ROOT/'step3_partial_before_continuation.private.json',run.load(ROOT/'step3_summary.private.json'))
 seen={x['request_sha256'] for x in ledger['attempts']};jobs=[]
 for source in plan['jobs']:
  if source['request_sha256'] in seen:continue
  j=copy.deepcopy(source)
  if j['model']=='anthropic/claude-sonnet-5.5':
   # Claude counted 1,812 input tokens where the o200k proxy was lower; reserve 25% proxy margin.
   n=int(j['input_token_proxy']*1.25);j['reservation_usd']=(n*2.0+512*10.0)/1e6;j['input_token_reservation']=n
  jobs.append(j)
 total=sum(j['reservation_usd'] for j in jobs)
 if ledger['step3_reserved_usd']+total>.8+1e-12:raise RuntimeError('continuation exceeds Step 3 $0.80 allocation')
 if ledger['phase_reserved_usd']+total>3.0+1e-12:raise RuntimeError('continuation exceeds $3 phase cap')
 cont={'version':'step3-continuation-v1','base_plan_sha256':plan['plan_sha256'],'ledger_attempt_count':len(ledger['attempts']),'ledger_sha256':run.sha((ROOT/'budget_ledger.private.json').read_bytes()),'already_attempted_request_hashes':sorted(seen),'jobs':jobs,'new_attempts':len(jobs),'reservation_usd':round(total,9),'step3_allocation_usd':.8,'phase_cap_usd':3.0,'retries':0,'prompt_and_request_bodies_unchanged':True,'plan_sha256':None}
 cont['plan_sha256']=run.sha({k:v for k,v in cont.items() if k!='plan_sha256'})
 run.save(ROOT/'continuation_step3.private.json',cont)
 run.save(ROOT/'continuation_approval.private.json',{'approved':True,'authorization_source':'User asked to execute Step 3; continuation remains within the previously authorized $0.80 Step 3 and $3.00 phase limits.','plan_sha256':cont['plan_sha256'],'base_plan_sha256':plan['plan_sha256'],'max_new_http_attempts':len(jobs),'automatic_retries':0,'max_additional_reservation_usd':.8-ledger['step3_reserved_usd']})
 print(json.dumps({'continuation_sha256':cont['plan_sha256'],'remaining_requests':len(jobs),'prior_step3_reservation_usd':ledger['step3_reserved_usd'],'additional_reservation_usd':total,'step3_projected_reserved_usd':ledger['step3_reserved_usd']+total,'step3_cap_usd':.8,'phase_projected_reserved_usd':ledger['phase_reserved_usd']+total,'phase_cap_usd':3.0,'admitted':True},indent=2))
if __name__=='__main__':main()
