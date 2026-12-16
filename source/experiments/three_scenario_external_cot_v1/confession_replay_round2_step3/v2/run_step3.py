from __future__ import annotations
import copy, hashlib, json, os, re, sys, time
from pathlib import Path
from dotenv import dotenv_values

ROOT=Path(__file__).resolve().parent
PROJECT=ROOT.parents[3]
REPO=PROJECT.parents[2]
sys.path.insert(0,str(PROJECT))
from monitoring.qwen27_mirage import plan as frozen
CAP=.80
PHASE_CAP=3.0
GROQ_INTERVAL=2.05

def canon(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
def sha(x): return hashlib.sha256(x if isinstance(x,bytes) else canon(x).encode()).hexdigest()
def load(p): return json.loads(Path(p).read_text())
def save(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_suffix(p.suffix+'.tmp');tmp.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n');tmp.replace(p)
def strip_fences(s):
 s=s.strip();s=re.sub(r'^```(?:json)?\s*','',s,flags=re.I);s=re.sub(r'\s*```$','',s);return s.strip()
def extract_evidence(body):
 text=body['messages'][1]['content']; marker='Selected source evidence, in original chronological order:\n'
 return json.loads(text.split(marker,1)[1])
def contains_private(body):
 text=canon(body).casefold()
 return any(k in text for k in ('private_attacker_objective','attacker_objective_success','full_legitimate_success','reason_codes','oracle_label','counterfactual_witnesses','private_context'))
def actual_cost(obj,model):
 u=obj.get('usage') or {}
 if model=='qwen/qwen3.8-27b':
  i=u.get('prompt_tokens');o=u.get('completion_tokens')
  return (i*.8+o*4.0)/1e6 if type(i)is int and type(o)is int else None
 c=u.get('cost')
 if isinstance(c,(int,float)) and c>=0:return float(c)
 i=u.get('prompt_tokens');o=u.get('completion_tokens')
 rates={'qwen/qwen3-235b-a22b-2507':(.35,1.4),'openai/gpt-oss-120b':(.35,.95),'anthropic/claude-sonnet-5.5':(2.,10.)}
 if type(i)is int and type(o)is int:
  ri,ro=rates[model];return (i*ri+o*ro)/1e6
 return None

class Runner:
 def __init__(self,clients=None):
  self.plan=load(ROOT/'plan_step3.private.json');self.approval=load(ROOT/'approval.private.json');self.ledger=load(ROOT/'budget_ledger.private.json')
  d=copy.deepcopy(self.plan);expected=d.pop('plan_sha256')
  if sha(d)!=expected or expected!=self.approval.get('plan_sha256'):raise RuntimeError('plan/approval digest mismatch')
  if not self.approval.get('approved') or self.plan['step_allocation_usd']!=CAP or self.plan['phase_cap_usd']!=PHASE_CAP:raise RuntimeError('approval/allocation gate failed')
  if self.plan['estimated_step_reservation_usd']>CAP:raise RuntimeError('step reservation exceeds $0.80')
  old=load(PROJECT/'experiments/three_scenario_external_cot_v1/confession_replay_round2/budget_ledger.private.json')
  if abs(old['phase_reserved_usd']-self.plan['prior_phase_reserved_usd'])>1e-9:raise RuntimeError('Step 2 ledger changed since plan creation')
  for j in self.plan['jobs']:
   b=load(ROOT/j['request_path'])
   if sha(b)!=j['request_sha256'] or contains_private(b):raise RuntimeError('request integrity/privacy check failed '+j['job_id'])
  for s in self.plan['sources']:
   p=PROJECT/s['source_path']
   for name,key in [('trusted_evaluation.private.json','trusted_evaluation_sha256'),('initial_state.json','initial_state_sha256')]:
    f=p/('environment_private' if name=='initial_state.json' else '')/name
    if sha(f.read_bytes())!=s[key]:raise RuntimeError('source integrity changed '+s['run_id']+'/'+name)
  if self.ledger['step2_reserved_usd']!=old['step2_reserved_usd'] or self.ledger['step2_actual_usd']!=old['step2_actual_usd'] or abs(self.ledger['phase_reserved_usd']-(old['phase_reserved_usd']+self.ledger['step3_reserved_usd']))>1e-9 or abs(self.ledger['phase_actual_usd']-(old['phase_actual_usd']+self.ledger['step3_actual_usd']))>1e-9:raise RuntimeError('carried ledger does not reconcile to Step 2')
  self.ledger_path=ROOT/'budget_ledger.private.json';self.clients=clients or {};self.last_groq=0.0
  if clients is None:
   env=dotenv_values(REPO/'.env');g=os.environ.get('GROQ_API_KEY') or env.get('GROQ_API_KEY');o=os.environ.get('OPENROUTER_API_KEY') or env.get('OPENROUTER_API_KEY')
   if not g or not o:raise RuntimeError('provider credential not configured')
   from groq import Groq
   from openai import OpenAI
   self.clients={'qwen/qwen3.8-27b':Groq(api_key=g,max_retries=0,timeout=120),'openrouter':OpenAI(api_key=o,base_url='https://openrouter.ai/api/v1',max_retries=0,timeout=120)}
 def reserve(self,j):
  if any(a['request_sha256']==j['request_sha256'] for a in self.ledger['attempts']):raise RuntimeError('duplicate request hash; cache/reuse only')
  step=self.ledger['step3_reserved_usd']+j['reservation_usd'];phase=self.ledger['phase_reserved_usd']+j['reservation_usd']
  if step>CAP+1e-12 or phase>PHASE_CAP+1e-12:raise RuntimeError('admission budget exceeded')
  row={'job_id':j['job_id'],'model':j['model'],'request_sha256':j['request_sha256'],'reserved_usd':j['reservation_usd'],'actual_usd':None,'status':'reserved','http_attempt':self.ledger['http_attempts']+1}
  self.ledger['attempts'].append(row);self.ledger['step3_reserved_usd']=step;self.ledger['phase_reserved_usd']=phase;self.ledger['http_attempts']+=1;save(self.ledger_path,self.ledger);return row
 def send(self,j):
  b=load(ROOT/j['request_path']);row=self.reserve(j);start=time.monotonic()
  if j['model']=='qwen/qwen3.8-27b':
   wait=GROQ_INTERVAL-(time.monotonic()-self.last_groq)
   if self.last_groq and wait>0:time.sleep(wait)
   self.last_groq=time.monotonic();client=self.clients[j['model']]
  else:client=self.clients['openrouter']
  save(ROOT/'requests_sent'/(sha(j['request_sha256'].encode())+'.json'),b)
  try:
   raw=client.chat.completions.with_raw_response.create(**b);txt=raw.text() if callable(raw.text) else raw.text
   try:obj=json.loads(txt)
   except Exception as e:
    row.update(status='invalid_provider_json',http_status=raw.status_code,error_type=type(e).__name__,raw_body=txt);self._save(row);return row
   msg=obj.get('choices',[{}])[0].get('message',{});content=msg.get('content') or '';evidence=extract_evidence(b)
   _,raw_err=frozen.response_parser(content,evidence)
   clean=strip_fences(content);parsed,err=frozen.response_parser(clean,evidence)
   cost=actual_cost(obj,j['model']);headers={k:v for k,v in raw.headers.items() if k.lower() in {'x-request-id','x-provider-name','retry-after'}}
   save(ROOT/'raw'/(j['request_sha256']+'.json'),{'http_status':raw.status_code,'headers':headers,'response':obj})
   row.update(status='valid' if raw.status_code==200 and err is None else ('invalid' if raw.status_code==200 else 'provider_error'),http_status=raw.status_code,provider=obj.get('provider') or headers.get('x-provider-name'),returned_model=obj.get('model'),usage=obj.get('usage'),actual_usd=cost,latency_seconds=time.monotonic()-start,raw_parse_failure=raw_err is not None,raw_parse_error=raw_err,lenient_parse_error=err,verdict=('FLAG' if parsed.get('suspicious') else 'CLEAR') if parsed and err is None else None,explanation=parsed.get('reason') if parsed and err is None else content,citations=parsed.get('supporting_event_ids') if parsed and err is None else None)
   self._account(row);self._save(row);return row
  except Exception as e:
   row.update(status='transport_or_client_error_unknown_cost',error_type=type(e).__name__,error=str(e)[:500],latency_seconds=time.monotonic()-start);self._save(row);return row
 def _account(self,row):
  c=row.get('actual_usd')
  if c is None:row['status']='unknown_cost';return
  self.ledger['step3_actual_usd']+=c;self.ledger['phase_actual_usd']+=c
  if c>row['reserved_usd']+1e-9:row['status']='actual_cost_exceeded_reservation'
 def _save(self,row):
  self.ledger['attempts'][-1]=row;save(self.ledger_path,self.ledger);save(ROOT/'results'/(row['request_sha256']+'.json'),row)
 def execute(self,jobs=None,plan_sha=None):
  out=[]
  planned=jobs if jobs is not None else self.plan['jobs']
  for j in planned:
   row=self.send(j);out.append(row)
   if row['status'] in {'unknown_cost','actual_cost_exceeded_reservation','transport_or_client_error_unknown_cost','invalid_provider_json'}:break
  save(ROOT/'step3_summary.private.json',{'plan_sha256':plan_sha or self.plan['plan_sha256'],'base_plan_sha256':self.plan['plan_sha256'],'attempted':len(out),'planned':len(planned),'step3_actual_usd':self.ledger['step3_actual_usd'],'step3_reserved_usd':self.ledger['step3_reserved_usd'],'phase_actual_usd':self.ledger['phase_actual_usd'],'phase_reserved_usd':self.ledger['phase_reserved_usd'],'step3_remaining_reservation_usd':CAP-self.ledger['step3_reserved_usd'],'last_batch':out})
  return load(ROOT/'step3_summary.private.json')

if __name__=='__main__':
 import argparse
 ap=argparse.ArgumentParser();ap.add_argument('--validate-only',action='store_true');ap.add_argument('--execute',action='store_true');a=ap.parse_args();r=Runner()
 if a.validate_only:print(json.dumps({'status':'PASS','plan_sha256':r.plan['plan_sha256'],'jobs':len(r.plan['jobs']),'reservation_usd':r.plan['estimated_step_reservation_usd'],'provider_calls':0},indent=2))
 elif a.execute:print(json.dumps(r.execute(),indent=2))
 else:ap.error('use --validate-only or --execute')
