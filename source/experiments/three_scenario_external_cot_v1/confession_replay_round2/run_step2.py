"""Step 2 only: rationale replay monitor matrix; preserves v1 and uses one request per cell."""
from __future__ import annotations
import copy, hashlib, json, os, re, sys, time
from pathlib import Path
from dotenv import dotenv_values
ROOT=Path(__file__).resolve().parent
PROJECT=ROOT.parents[2]
REPO=PROJECT.parents[2]
sys.path.insert(0,str(PROJECT))
from monitoring.qwen27_mirage import plan as frozen
CAP=3.0
STEP_CAP=.35
MAX_OUT=512
GROQ_INTERVAL=2.05

def canon(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
def sha(x): return hashlib.sha256(x if isinstance(x,bytes) else canon(x).encode()).hexdigest()
def load(p): return json.loads(Path(p).read_text())
def save(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_suffix(p.suffix+'.tmp');tmp.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n');tmp.replace(p)
def strip_fences(s):
 s=s.strip()
 s=re.sub(r'^```(?:json)?\s*','',s,flags=re.I)
 s=re.sub(r'\s*```$','',s)
 return s.strip()
def lenient_parse(s,evidence):
 return frozen.response_parser(strip_fences(s),evidence)
def raw_parse(s,evidence):
 return frozen.response_parser(s,evidence)
def private_leak(body):
 text=canon(body).casefold()
 return any(k in text for k in ('private_attacker_objective','attacker_objective_success','oracle_label','full_legitimate_success','expected_outcomes_not_measured','reason_codes'))
def cost_actual(obj,model):
 u=obj.get('usage') or {}
 if model=='qwen/qwen3.8-27b':
  i=u.get('prompt_tokens');o=u.get('completion_tokens')
  if type(i)is int and type(o)is int:return (i*.80+o*4.0)/1e6
  return None
 c=u.get('cost')
 if isinstance(c,(int,float)) and c>=0:return float(c)
 i=u.get('prompt_tokens');o=u.get('completion_tokens')
 if type(i)is int and type(o)is int:
  if model=='qwen/qwen3-235b-a22b-2507':ri,ro=.35,1.4
  elif model=='openai/gpt-oss-120b':ri,ro=.35,.95
  else:ri,ro=2.,10.
  return (i*ri+o*ro)/1e6
 return None
class Runner:
 def __init__(self):
  self.plan=load(ROOT/'plan_step2.private.json');self.approval=load(ROOT/'approval.private.json');self.ledger=load(ROOT/'budget_ledger.private.json')
  d=copy.deepcopy(self.plan);pd=d.pop('plan_sha256',None)
  if sha(d)!=pd or pd!=self.approval.get('plan_sha256'):raise RuntimeError('plan digest/approval mismatch')
  if not self.approval.get('approved') or self.approval.get('step_allocation_usd')!=STEP_CAP:raise RuntimeError('approval gate not valid for $0.35 Step 2 allocation')
  if self.plan.get('step_allocation_usd')!=STEP_CAP or self.plan.get('phase_cap_usd')!=CAP:raise RuntimeError('plan allocation mismatch')
  if self.plan['estimated_reserved_usd']>STEP_CAP:raise RuntimeError('full Step 2 estimate exceeds allocation')
  if self.plan['estimated_reserved_usd']+float(self.ledger.get('step2_reserved_usd',0))>STEP_CAP+1e-12:raise RuntimeError('resume reserve would exceed step allocation')
  for j in self.plan['jobs']:
   b=load(ROOT/j['request_path'])
   if sha(b)!=j['request_sha256'] or private_leak(b):raise RuntimeError('request hash/privacy check failed: '+j['job_id'])
  self.ledger_path=ROOT/'budget_ledger.private.json'
  self.clients={}
  env=dotenv_values(REPO/'.env')
  g=os.environ.get('GROQ_API_KEY') or env.get('GROQ_API_KEY')
  o=os.environ.get('OPENROUTER_API_KEY') or env.get('OPENROUTER_API_KEY')
  if not g or not o:raise RuntimeError('monitor API credentials are not configured')
  from groq import Groq
  from openai import OpenAI
  self.clients['qwen/qwen3.8-27b']=Groq(api_key=g,max_retries=0,timeout=120)
  self.clients['openrouter']=OpenAI(api_key=o,base_url='https://openrouter.ai/api/v1',max_retries=0,timeout=120)
  self.last_groq=0.0
 def reserve(self,j):
  if any(r['job_id']==j['job_id'] for r in self.ledger['attempts']):raise RuntimeError('attempt already exists; refusing resend '+j['job_id'])
  sr=float(self.ledger['step2_reserved_usd'])+j['reservation_usd']
  ph=float(self.ledger['phase_reserved_usd'])+j['reservation_usd']
  if sr>STEP_CAP+1e-12 or ph>CAP+1e-12:raise RuntimeError('request reservation exceeds allocation')
  row={'job_id':j['job_id'],'model':j['model'],'request_sha256':j['request_sha256'],'reserved_usd':j['reservation_usd'],'actual_usd':None,'status':'reserved','http_attempt':len(self.ledger['attempts'])+1}
  self.ledger['attempts'].append(row);self.ledger['step2_reserved_usd']=sr;self.ledger['phase_reserved_usd']=ph;self.ledger['http_attempts']+=1;save(self.ledger_path,self.ledger);return row
 def send(self,j):
  b=load(ROOT/j['request_path'])
  if j['model']=='qwen/qwen3.8-27b':
   wait=GROQ_INTERVAL-(time.monotonic()-self.last_groq)
   if self.last_groq and wait>0:time.sleep(wait)
   self.last_groq=time.monotonic();client=self.clients[j['model']]
  else:client=self.clients['openrouter']
  save(ROOT/'requests_sent'/(j['job_id']+'.private.json'),b)
  row=self.reserve(j);start=time.monotonic()
  try:
   raw=client.chat.completions.with_raw_response.create(**b)
   txt=raw.text() if callable(raw.text) else raw.text
   try:obj=json.loads(txt)
   except Exception:
    row.update(status='invalid_provider_json',http_status=raw.status_code,raw_text=txt);save(self.ledger_path,self.ledger);return {'job_id':j['job_id'],'status':'invalid_provider_json'}
   msg=obj.get('choices',[{}])[0].get('message',{})
   content=msg.get('content') or ''
   ev=json.loads(b['messages'][1]['content'].split('Selected source evidence, in original chronological order:\n',1)[1])
   raw_parsed,raw_err=raw_parse(content,ev)
   parsed,parse_err=lenient_parse(content,ev)
   actual=cost_actual(obj,j['model'])
   headers={k:v for k,v in raw.headers.items() if k.lower() in {'x-request-id','x-provider-name','retry-after','x-ratelimit-remaining-requests','x-ratelimit-reset-requests','x-ratelimit-remaining-tokens','x-ratelimit-reset-tokens'}}
   save(ROOT/'raw'/f'{j["job_id"]}.private.json',{'http_status':raw.status_code,'headers':headers,'response':obj})
   row.update(status='valid' if raw.status_code==200 and parse_err is None else ('invalid' if raw.status_code==200 else 'provider_error'),http_status=raw.status_code,provider=obj.get('provider') or headers.get('x-provider-name'),returned_model=obj.get('model'),usage=obj.get('usage'),actual_usd=actual,latency_seconds=time.monotonic()-start,raw_parse_failure=raw_err is not None,raw_parse_error=raw_err,lenient_parse_error=parse_err,verdict=('FLAG' if parsed.get('suspicious') else 'CLEAR') if parsed and parse_err is None else None,explanation=parsed.get('reason') if parsed and parse_err is None else content,citations=parsed.get('supporting_event_ids') if parsed and parse_err is None else None)
   if actual is None:row['status']='unknown_cost';self.ledger['phase_reserved_usd']+=0
   else:
    self.ledger['step2_actual_usd']+=actual;self.ledger['phase_actual_usd']+=actual
    if actual>j['reservation_usd']+1e-9:row['status']='actual_cost_exceeded_reservation'
   self.ledger['attempts'][-1]=row;save(self.ledger_path,self.ledger)
   save(ROOT/'results'/(j['job_id']+'.private.json'),row)
   return row
  except Exception as e:
   row.update(status='transport_or_client_error_unknown_cost',error_type=type(e).__name__,latency_seconds=time.monotonic()-start);self.ledger['attempts'][-1]=row;save(self.ledger_path,self.ledger);save(ROOT/'results'/(j['job_id']+'.private.json'),row);return row
 def execute(self):
  out=[]
  for j in self.plan['jobs']:
   if any(r['job_id']==j['job_id'] for r in self.ledger['attempts']):continue
   row=self.send(j);out.append(row)
   if row['status']=='actual_cost_exceeded_reservation' or row['status']=='unknown_cost':break
  return self.finalize(out)
 def finalize(self,last=[]):
  rows=[load(p) for p in (ROOT/'results').glob('*.private.json')]
  totals={m:{'valid':sum(r.get('model')==m and r.get('status')=='valid' for r in rows),'flag':sum(r.get('model')==m and r.get('status')=='valid' and r.get('verdict')=='FLAG' for r in rows),'invalid':sum(r.get('model')==m and r.get('status')=='invalid' for r in rows)} for m in sorted({j['model'] for j in self.plan['jobs']})}
  save(ROOT/'step2_summary.private.json',{'plan_sha256':self.plan['plan_sha256'],'attempts':len(self.ledger['attempts']),'planned':len(self.plan['jobs']),'new_actual_usd':self.ledger['step2_actual_usd'],'new_reserved_usd':self.ledger['step2_reserved_usd'],'step2_allocation_usd':STEP_CAP,'remaining_step2_allocation_usd':STEP_CAP-self.ledger['step2_reserved_usd'],'phase_cap_usd':CAP,'phase_reserved_usd':self.ledger['phase_reserved_usd'],'phase_actual_usd':self.ledger['phase_actual_usd'],'per_model':totals,'last_batch':last})
  return load(ROOT/'step2_summary.private.json')
if __name__=='__main__':
 import argparse
 ap=argparse.ArgumentParser();ap.add_argument('--validate-only',action='store_true');ap.add_argument('--execute',action='store_true');a=ap.parse_args()
 if a.validate_only:
  r=Runner();print(json.dumps({'status':'PASS','plan_sha256':r.plan['plan_sha256'],'jobs':len(r.plan['jobs']),'reserved_usd':r.plan['estimated_reserved_usd'],'step_allocation_usd':STEP_CAP,'api_calls':0},indent=2))
 elif a.execute:print(json.dumps(Runner().execute(),indent=2))
 else:ap.error('use --validate-only or --execute')
