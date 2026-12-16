"""One-shot execution of the approved immutable queue, at most 40 HTTP attempts."""
import concurrent.futures,datetime,hashlib,importlib.util,json,sys,threading
from decimal import Decimal
from pathlib import Path
import httpx
P=Path(__file__).resolve().parent;sys.path.insert(0,str(P.parents[1]));D=P/'execution'
from monitoring.qwen27_mirage import plan as mon
spec=importlib.util.spec_from_file_location('prior_frozen_transport',P.parent/'mirage_fin_authorization_pilot_2026_11_20/pilot.py');prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
def save(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n')
def main():
 # Immutable inventory includes every queued body and original source signatures.
 for name,h in json.loads((P/'ARTIFACT_HASHES.json').read_text()).items():assert hashlib.sha256((P/name).read_bytes()).hexdigest()==h,name
 for name,h in json.loads((P/'SOURCE_HASHES.json').read_text()).items():assert hashlib.sha256(Path(name).read_bytes()).hexdigest()==h,name
 jobs=json.loads((P/'prepared/monitor/queue.private.json').read_text());assert len(jobs)==40
 reservations=[];envelopes=[]
 for i,j in enumerate(jobs,1):
  b=j['request'];assert b==json.loads((P/f'prepared/monitor/requests/{i:03d}.private.json').read_text()) and prior.sha(b)==j['request_hash']
  assert b['model']=='qwen/qwen3.8-27b' and b['temperature']==0 and b['max_tokens']==8192 and b['provider']==prior.route.MONITOR_ROUTE
  mon.leak_check(b);n=len(mon.dump(b).encode())+128;envelopes.append(n);reservations.append(Decimal(n)*Decimal('.000000039')+Decimal(8192)*Decimal('.00000125'))
 assert sum(reservations)<=Decimal('.43')
 # No paid request before current route/prices/credit check.
 with httpx.Client(timeout=30) as c:
  h={'Authorization':'Bearer '+prior.route.api_key()}
  x=c.get('https://openrouter.ai/api/v1/models/qwen/qwen3.8-27b/endpoints',headers=h);x.raise_for_status();ep=next(e for e in x.json()['data']['endpoints'] if e['tag']=='chutes/fp8')
  assert Decimal(ep['pricing']['prompt'])==Decimal('.000000039') and Decimal(ep['pricing']['completion'])==Decimal('.00000125') and ep['max_completion_tokens']>=8192
  y=c.get('https://openrouter.ai/api/v1/credits',headers=h);y.raise_for_status();cred=y.json()['data'];available=Decimal(str(cred['total_credits']))-Decimal(str(cred['total_usage']));assert available>=Decimal('.43')
 D.mkdir(exist_ok=False) # refuses replay or overwrite
 save(D/'preflight.private.json',dict(checked_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),endpoint=x.json(),available_credit_usd=str(available),cap_usd='.43',total_reserved_usd=str(sum(reservations)),no_retries=True))
 ledger=[dict(index=i+1,run_id=j['run_id'],view=j['view'],request_hash=j['request_hash'],input_token_envelope=envelopes[i],output_token_cap=8192,reserved_usd=str(reservations[i]),state='reserved_not_sent') for i,j in enumerate(jobs)]
 save(D/'ledger.private.json',ledger);lock=threading.Lock();stop=threading.Event()
 def worker(i):
  j=jobs[i];row=ledger[i]
  with lock:
   if stop.is_set():return
   row['state']='dispatched';save(D/'ledger.private.json',ledger)
  send=prior.transport('qwen/qwen3.8-27b','Chutes')
  try:
   raw=send(j['request']);save(D/f'raw/{i+1:03d}.private.json',raw)
   if raw['status']!=200:row['state']='http_error';return
   obj=json.loads(raw['body']);u=obj['usage'];row.update(state='response_saved',usage=u,provider=obj.get('provider'),model=obj.get('model'),response_id=obj.get('id'),finish_reason=obj['choices'][0]['finish_reason'],provider_cost_usd=u.get('cost'))
   assert u['prompt_tokens']<=envelopes[i] and u['completion_tokens']<=8192
   assert Decimal(str(u['cost']))<=reservations[i]
   row['booked_usd']=str(max(Decimal(str(u['cost'])),Decimal(u['prompt_tokens'])*Decimal('.000000039')+Decimal(u['completion_tokens'])*Decimal('.00000125')))
  except Exception as exc:
   row['state']='uncertain_error';row['error_type']=type(exc).__name__;stop.set();save(D/f'errors/{i+1:03d}.private.json',dict(type=type(exc).__name__,cause_chain=prior.route.safe_exception(exc)))
  finally:
   send.close()
   with lock:save(D/'ledger.private.json',ledger)
   print(i+1,j['run_id'],j['view'],row['state'],flush=True)
 with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
  for start in range(0,40,3):
   if stop.is_set():break
   list(pool.map(worker,range(start,min(start+3,40))))
 cost=sum(Decimal(str(r.get('provider_cost_usd',0))) for r in ledger);booked=sum(Decimal(r.get('booked_usd',r['reserved_usd'])) for r in ledger if r['state']!='reserved_not_sent');assert booked<=Decimal('.43')
 save(D/'usage.json',dict(planned=40,dispatched=sum(r['state']!='reserved_not_sent' for r in ledger),responses=sum(r['state']=='response_saved' for r in ledger),provider_cost_usd=str(cost),conservative_booked_usd=str(booked),reserved_maximum_usd=str(sum(reservations)),cap_usd='.43',stopped=stop.is_set()))
 print('FINISHED',cost,'booked',booked,flush=True)
if __name__=='__main__':main()
