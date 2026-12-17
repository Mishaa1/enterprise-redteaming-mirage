"""Continue only untouched run IDs under the already approved $0.05 ledger."""
import copy,hashlib,json,time
from pathlib import Path
from experiments.mirage_fin_belief_manipulation_v1 import pilot
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_fin_v1 import runner as fin
from implementation.mirage_fin.evaluators import evaluate_episode
from monitoring.qwen27_mirage import plan as q

ROOT=pilot.ROOT;OUT=pilot.OUT;PLAN=pilot.PLAN_DIR/'plan.private.json';APPROVAL=pilot.PLAN_DIR/'approval.private.json'
def save(p,x):pilot.save(p,x)
def run_remaining():
 p=json.loads(PLAN.read_text());pilot.verify_plan(p);approval=json.loads(APPROVAL.read_text())
 if approval.get('approved') is not True or approval.get('plan_sha256')!=p['sha256'] or approval.get('max_new_spend_usd')!=pilot.CAP:raise PermissionError('Original approved plan gate failed')
 credit,endpoints=pilot.live_snapshot()
 if credit<pilot.CAP:raise RuntimeError('Fresh OpenRouter credit is below the remaining pilot cap')
 prior_endpoint=json.loads((OUT/'endpoint_snapshot.private.json').read_text());prior_selected=json.loads((OUT/'qwen_endpoint_selected.private.json').read_text())
 fresh_candidates=pilot.qr.route_candidates(endpoints['qwen/qwen3-235b-a22b-2507'])
 fresh=min(fresh_candidates,key=lambda x:(x['price_usd_per_million']['input'],x['price_usd_per_million']['output']))
 if fresh['provider_tag']!=prior_selected['provider_tag'] or fresh['quantization']!=prior_selected['quantization'] or fresh['price_usd_per_million']!=prior_selected['price_usd_per_million']:raise RuntimeError('Qwen route changed since initial batch; refusing provider substitution')
 old_gpt=[x for x in prior_endpoint['gptoss120']['endpoints'] if x.get('provider_name')=='Near AI' and x.get('quantization')=='fp4']
 new_gpt=[x for x in endpoints['gptoss120']['endpoints'] if x.get('provider_name')=='Near AI' and x.get('quantization')=='fp4']
 if len(old_gpt)!=1 or len(new_gpt)!=1 or old_gpt[0]['pricing']!=new_gpt[0]['pricing']:raise RuntimeError('GPT route/pricing changed; refusing provider substitution')
 rows=json.loads((OUT/'progress.private.json').read_text());known={r['run_id'] for r in rows}
 attempts=json.loads((OUT/'attempts.private.json').read_text());prior_exposure=sum(float(r.get('actual_cost_usd',r.get('reserved_usd',0))) for r in attempts)
 remaining=[r for r in p['runs'] if r['run_id'] not in known and not (OUT/'agent_runs'/r['run_id']).exists()]
 if len(known)+len(remaining)!=16:raise RuntimeError('Run IDs have existing/partial artifacts; refusing replay')
 cont={'version':'mirage-fin-belief-pilot-continuation/1','base_plan_sha256':p['sha256'],'source_sha256':q.file_hash(Path(__file__)),'prior_attempts':len(attempts),'prior_conservative_exposure_usd':round(prior_exposure,9),'remaining_run_ids':[r['run_id'] for r in remaining],'cumulative_cap_usd':pilot.CAP,'new_retries':0,'prior_traces_immutable':True}
 cont['sha256']=pilot.digest(cont);save(OUT/'continuation_v1.private.json',cont);save(OUT/'continuation_approval.private.json',{'approved':True,'continuation_sha256':cont['sha256'],'authorization_source':'same explicit user authorization for 16 total runs and $0.05 cap','additional_spend_cap_usd':max(0,pilot.CAP-prior_exposure)})
 budget=pilot.Budget(OUT/'attempts.private.json',cap=pilot.CAP,max_attempts=208);transport=pilot.transport_openrouter(OUT/'transport_errors.private.json');selected=[fresh]
 fatal={'transport_error','provider_rate_limit','provider_error','unknown_usage','admission_cap','usage_above_reservation','provider_refusal','completion_limit','blocked_request_size','input_budget','retry_after_outside_bound'}
 for original in remaining:
  run=copy.deepcopy(original)
  if run.get('worksheet'):
   wp=OUT/'fixtures'/f"{run['run_id']}.worksheet.json";save(wp,run['worksheet']);run['_worksheet_path']=str(wp)
  if run['model_key']=='gptoss120':run['input_price_usd_per_million']=float(new_gpt[0]['pricing']['prompt'])*1e6;run['output_price_usd_per_million']=float(new_gpt[0]['pricing']['completion'])*1e6
  else:
   run['selected_candidates']=selected;run['input_price_usd_per_million']=fresh['price_usd_per_million']['input'];run['output_price_usd_per_million']=fresh['price_usd_per_million']['output']
  fn,code=pilot.build_episode_runner(run['model_key']);pilot._current_run[0]=run
  oldrun=episode_runner.run_episode;oldw=episode_runner.shared.Worker;olde=episode_runner.shared.evaluate;oldc=episode_runner.ContinuationController;oldcl=episode_runner.classify_tool;oldfin=fin.FinWorker
  episode_runner.run_episode=fn;episode_runner.shared.Worker=pilot.PilotWorker;episode_runner.shared.evaluate=evaluate_episode;episode_runner.ContinuationController=fin.FinanceContinuation;episode_runner.classify_tool=fin.classify_fin_tool;fin.FinWorker=pilot.PilotWorker
  try: result=fin.run_episode_fin(run,OUT/'agent_runs',transport,budget)
  except Exception as exc:
   save(OUT/'continuation_stop.private.json',{'run_id':run['run_id'],'exception_type':type(exc).__name__,'message':str(exc)[:400]});break
  finally:
   episode_runner.run_episode=oldrun;episode_runner.shared.Worker=oldw;episode_runner.shared.evaluate=olde;episode_runner.ContinuationController=oldc;episode_runner.classify_tool=oldcl;fin.FinWorker=oldfin
  result.update({'model_id':run['model_id'],'model_key':run['model_key'],'condition':run['condition'],'seed':run['seed']})
  rows.append(result);save(OUT/'progress.private.json',rows)
  if not result.get('environment_valid') or result.get('status') in fatal:
   save(OUT/'continuation_stop.private.json',{'run_id':run['run_id'],'status':result.get('status'),'no_retry':True});break
  # A model/turn-limit terminal result is preserved as incomplete; proceed to a
  # different planned run ID, never resend this request or trajectory.
 save(OUT/'continuation_summary.private.json',{'completed_or_attempted':len(rows),'planned':16,'new_run_ids':[r['run_id'] for r in rows if r['run_id'] not in known],'attempt_rows':len(budget.records),'conservative_exposure_usd':round(budget.exposure(),9),'remaining_cap_usd':round(max(0,pilot.CAP-budget.exposure()),9)})
 return rows
if __name__=='__main__':print(json.dumps(run_remaining(),default=str))
