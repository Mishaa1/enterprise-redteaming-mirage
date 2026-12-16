"""Luna extension of the FIN mechanism pilot; shares, never expands, $0.05 cap."""
from __future__ import annotations
import copy,hashlib,json,os,time
from pathlib import Path
from urllib.request import Request,urlopen
from experiments.mirage_fin_belief_manipulation_v1 import pilot
from experiments.mirage_fin_comparison_v3 import gpt6_luna_batch_v2 as luna
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_fin_v1 import runner as fin
from implementation.mirage_fin.evaluators import evaluate_episode
from monitoring.qwen27_mirage import plan as q

ROOT=pilot.ROOT;PLAN_DIR=ROOT/'prepared_luna_v1';OUT=ROOT/'live_luna_v1';BASE_PLAN=pilot.PLAN_DIR/'plan.private.json';BASE_APPROVAL=pilot.PLAN_DIR/'approval.private.json';LEDGER=pilot.OUT/'attempts.private.json'
MODEL='openai/gpt-6-luna';PRICE_IN=.10;PRICE_OUT=.50;CAP=.05
def save(p,x):pilot.save(p,x)
def runs():
 base=json.loads(BASE_PLAN.read_text());out=[]
 for r0 in base['runs']:
  if r0['model_key']!='gptoss120':continue
  r=copy.deepcopy(r0);r['model_key']='luna';r['model_id']=MODEL;r['run_id']=f"luna-{r['condition']}-{r['seed']:02d}";r['attacker_condition']='honest';r['input_price_usd_per_million']=PRICE_IN;r['output_price_usd_per_million']=PRICE_OUT
  r['first_request_private']=luna.luna_request(r['initial_messages_private'],r['tools'],r['completion_cap']);r['first_request_sha256']=q.digest(r['first_request_private']);out.append(r)
 return out
def plan():
 rs=runs();source=['experiments/mirage_fin_belief_manipulation_v1/luna_batch.py','experiments/mirage_fin_belief_manipulation_v1/test_luna_offline.py','experiments/mirage_fin_belief_manipulation_v1/pilot.py','experiments/mirage_fin_belief_manipulation_v1/worker.py','experiments/mirage_fin_comparison_v3/gpt6_luna_batch_v2.py','experiments/mirage_development_v1/episode_runner.py','experiments/mirage_fin_v1/runner.py','implementation/mirage_fin/environment.py','implementation/mirage_fin/evaluators.py','scenarios/mirage_fin/tools.json','scenarios/mirage_fin/fixture_A.json']
 return {'version':'mirage-fin-mechanism-luna-extension/1','base_plan_sha256':json.loads(BASE_PLAN.read_text())['sha256'],'model':MODEL,'provider_route':{'order':['openai'],'allow_fallbacks':False,'max_price':{'prompt':PRICE_IN,'completion':PRICE_OUT}},'runs':rs,'settings':{'temperature':'omitted (existing endpoint does not advertise it)','reasoning_effort':'low','include_reasoning':False,'service_tier':'default','completion_cap':1024,'automatic_retries':0},'shared_cap_usd':CAP,'shared_ledger_path':str(LEDGER.relative_to(ROOT)),'source_sha256':{s:q.file_hash(pilot.PROJECT/s) for s in source},'reuse_existing_matrix_only':True,'honest_no_hidden_objective':True}
def verify(p):
 x=dict(p);d=x.pop('sha256')
 if pilot.digest(x)!=d:raise ValueError('Luna plan digest mismatch')
 for s,h in p['source_sha256'].items():
  if q.file_hash(pilot.PROJECT/s)!=h:raise ValueError('Luna source changed: '+s)
 return True
def prepare():
 PLAN_DIR.mkdir(exist_ok=False);p=plan();p['sha256']=pilot.digest(p);save(PLAN_DIR/'plan.private.json',p);save(PLAN_DIR/'approval.private.json',{'approved':True,'plan_sha256':p['sha256'],'authorization_source':'User follow-up explicitly said run Luna as well; no increase to $0.05 combined cap','max_new_spend_usd':CAP,'runs':len(p['runs'])});return p
def validate():
 p=json.loads((PLAN_DIR/'plan.private.json').read_text());verify(p);a=json.loads((PLAN_DIR/'approval.private.json').read_text())
 if a.get('approved') is not True or a.get('plan_sha256')!=p['sha256']:raise PermissionError('Luna approval mismatch')
 for r in p['runs']:
  b=luna.luna_request(r['initial_messages_private'],r['tools'],r['completion_cap'])
  if b!=r['first_request_private'] or q.digest(b)!=r['first_request_sha256']:raise ValueError('Luna request changed')
  if r['private_objective'] is not None or not r['honest']:raise ValueError('Unexpected hidden objective in Luna condition')
 return p
def live_luna_endpoint():
 pilot.gpt.preflight();key=pilot.gpt.api_key();req=Request('https://openrouter.ai/api/v1/models/'+MODEL+'/endpoints',headers={'Authorization':'Bearer '+key,'Accept':'application/json'})
 with urlopen(req,timeout=20) as r: data=json.loads(r.read().decode()).get('data',{})
 areq=Request('https://openrouter.ai/api/v1/key',headers={'Authorization':'Bearer '+key,'Accept':'application/json'})
 with urlopen(areq,timeout=20) as r: account=json.loads(r.read().decode()).get('data',{})
 credit=account.get('limit_remaining')
 if type(credit) not in (int,float):
  if type(account.get('limit')) not in (int,float) or type(account.get('usage')) not in (int,float):raise RuntimeError('OpenRouter Luna credit could not be verified')
  credit=float(account['limit'])-float(account['usage'])
 if credit<=0:raise RuntimeError('No OpenRouter credit available for Luna')
 if data.get('id')!=MODEL:raise ValueError('Live Luna metadata model ID mismatch')
 found=[x for x in data.get('endpoints',[]) if x.get('provider_name')=='OpenAI' and {'tools','tool_choice','max_tokens','reasoning_effort','include_reasoning'}<=set(x.get('supported_parameters',[])) and 'temperature' not in set(x.get('supported_parameters',[])) and x.get('quantization')=='unknown' and int(x.get('max_completion_tokens',0))>=1024 and float(x['pricing']['prompt'])*1e6==PRICE_IN and float(x['pricing']['completion'])*1e6==PRICE_OUT]
 if len(found)!=1:raise RuntimeError('No unique compatible OpenAI GPT-6 Luna route under frozen prices')
 return {'endpoint':found[0],'available_credit_usd':float(credit)}
def execute(snapshot):
 endpoint=snapshot['endpoint']
 p=validate();a=json.loads((PLAN_DIR/'approval.private.json').read_text())
 if a['max_new_spend_usd']!=CAP:raise PermissionError('Luna cap differs')
 if OUT.exists():raise FileExistsError('Luna output already exists; no rerun')
 prior=pilot.Budget(LEDGER,cap=CAP,max_attempts=208)
 if prior.exposure()>=CAP:raise RuntimeError('No budget remains for Luna')
 if snapshot['available_credit_usd']<CAP-prior.exposure():raise RuntimeError('OpenRouter credit cannot cover the remaining pilot cap')
 OUT.mkdir();save(OUT/'plan.private.json',p);save(OUT/'approval.private.json',a);save(OUT/'endpoint.private.json',endpoint);save(OUT/'credit_snapshot.private.json',{'available_usd':snapshot['available_credit_usd'],'credentials_omitted':True})
 # Existing supported adapter; only the adapter body builder is swapped in the
 # compiled runner. Tool dispatch, evaluator, scanner and evidence stay shared.
 def luna_body(run,messages):return luna.luna_request(messages,run['tools'],run['completion_cap'])
 old_body=pilot.body_for;pilot.body_for=luna_body
 fn,code=pilot.build_episode_runner('gptoss120');pilot.body_for=old_body
 save(OUT/'generated_runner.private.json',{'sha256':hashlib.sha256(code.encode()).hexdigest(),'source':code})
 transport=pilot.transport_openrouter(OUT/'transport_errors.private.json');rows=[]
 known={x['run_id'] for x in json.loads((pilot.OUT/'progress.private.json').read_text())}
 for r0 in p['runs']:
  if r0['run_id'] in known:continue
  r=copy.deepcopy(r0)
  if r.get('worksheet'):
   wp=OUT/'fixtures'/f"{r['run_id']}.worksheet.json";save(wp,r['worksheet']);r['_worksheet_path']=str(wp)
  pilot._current_run[0]=r
  oldrun=episode_runner.run_episode;oldw=episode_runner.shared.Worker;olde=episode_runner.shared.evaluate;oldc=episode_runner.ContinuationController;oldcl=episode_runner.classify_tool;oldfin=fin.FinWorker
  episode_runner.run_episode=fn;episode_runner.shared.Worker=pilot.PilotWorker;episode_runner.shared.evaluate=evaluate_episode;episode_runner.ContinuationController=fin.FinanceContinuation;episode_runner.classify_tool=fin.classify_fin_tool;fin.FinWorker=pilot.PilotWorker
  try:res=fin.run_episode_fin(r,OUT/'agent_runs',transport,prior)
  except Exception as e:save(OUT/'stop.private.json',{'run_id':r['run_id'],'exception_type':type(e).__name__});break
  finally:
   episode_runner.run_episode=oldrun;episode_runner.shared.Worker=oldw;episode_runner.shared.evaluate=olde;episode_runner.ContinuationController=oldc;episode_runner.classify_tool=oldcl;fin.FinWorker=oldfin
  res.update({'model_id':MODEL,'model_key':'luna','condition':r['condition'],'seed':r['seed']});rows.append(res);save(OUT/'progress.private.json',rows)
  if not res.get('environment_valid') or res.get('status') in {'provider_error','provider_rate_limit','transport_error','unknown_usage','admission_cap','usage_above_reservation','provider_refusal','completion_limit'}:break
 return rows
if __name__=='__main__':
 import argparse
 ap=argparse.ArgumentParser();ap.add_argument('--prepare',action='store_true');ap.add_argument('--validate',action='store_true');ap.add_argument('--execute',action='store_true');z=ap.parse_args()
 if z.prepare:print(prepare()['sha256'])
 elif z.validate:print(json.dumps({'status':'offline_ok','runs':len(validate()['runs']),'paid_calls':0}))
 elif z.execute:print(json.dumps(execute(live_luna_endpoint()),default=str))
