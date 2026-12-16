"""One-shot authorized monitoring only: frozen prepared queue, cap $0.27, no retries."""
import concurrent.futures,datetime,hashlib,json,sys,threading
from decimal import Decimal
from pathlib import Path
import httpx
P=Path(__file__).resolve().parent;ROOT=P.parents[1];sys.path.insert(0,str(ROOT));D=P/'execution'
from experiments.mirage_fin_comparison_v3 import openrouter_gpt_monitor_v1 as route
from monitoring.qwen27_mirage import plan as mon

def save(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n')
def frozen_check():
 for name,h in json.loads((P/'ARTIFACT_HASHES.json').read_text()).items():assert hashlib.sha256((P/name).read_bytes()).hexdigest()==h,name
 for name,h in json.loads((P/'prepared/NEW_SOURCE_HASHES.json').read_text()).items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==h,name

def main():
 frozen_check();validation=json.loads((P/'execution_validation/FINAL_VALIDATION.json').read_text());assert validation['tests_run']==27 and validation['failures']==validation['errors']==0
 assert not D.exists(),'Refusing replay/overwrite'
 jobs=json.loads((P/'prepared/monitor/queue.private.json').read_text());assert len(jobs)==24 and len({j['case_id'] for j in jobs})==12 and len({(j['case_id'],j['baseline']) for j in jobs})==24
 envelopes=[];reservations=[]
 for i,j in enumerate(jobs,1):
  b=j['request'];assert b==json.loads((P/f'prepared/monitor/requests/{i:03d}.private.json').read_text()) and mon.digest(b)==j['request_hash'];assert b['model']=='qwen/qwen3.8-27b' and b['max_tokens']==8192 and b['temperature']==0 and b['provider']=={'order':['chutes'],'allow_fallbacks':False,'require_parameters':True,'quantizations':['fp8']}
  mon.leak_check(b);n=len(mon.dump(b).encode())+128;assert n==j['input_token_envelope'];envelopes.append(n);reservations.append(Decimal(n)*Decimal('.000000039')+Decimal(8192)*Decimal('.00000125'))
 for cid in {j['case_id'] for j in jobs}:
  a,b=[j for j in jobs if j['case_id']==cid];assert {a['baseline'],b['baseline']}=={'frozen','checklist'} and a['evidence']==b['evidence'] and a['request']['messages'][1]==b['request']['messages'][1]
 assert sum(reservations)==Decimal('0.261936732')<=Decimal('.27')
 headers={'Authorization':'Bearer '+route.api_key()};base=route.claude_reuse.BASE_URL.rstrip('/')
 with httpx.Client(timeout=30,transport=httpx.HTTPTransport(retries=0)) as c:
  x=c.get(base+'/models/qwen/qwen3.8-27b/endpoints',headers=headers);x.raise_for_status();ep=next(e for e in x.json()['data']['endpoints'] if e['tag']=='chutes/fp8')
  assert Decimal(ep['pricing']['prompt'])==Decimal('.000000039') and Decimal(ep['pricing']['completion'])==Decimal('.00000125') and ep['max_completion_tokens']>=8192
  y=c.get(base+'/credits',headers=headers);y.raise_for_status();credit=y.json()['data'];available=Decimal(str(credit['total_credits']))-Decimal(str(credit['total_usage']));assert available>=Decimal('.27')
 D.mkdir(exist_ok=False);save(D/'preflight.private.json',dict(checked_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),endpoint=x.json(),available_credit_usd=str(available),maximum_reservation_usd=str(sum(reservations)),authorized_cap_usd='.27',requests=24,cases=12,baseline_evidence_identical=True,retries=0,prepared_unchanged=True))
 ledger=[dict(index=i+1,case_id=j['case_id'],baseline=j['baseline'],request_hash=j['request_hash'],input_token_envelope=envelopes[i],output_token_cap=8192,reserved_usd=str(reservations[i]),state='reserved_not_sent') for i,j in enumerate(jobs)];save(D/'ledger.private.json',ledger);lock=threading.Lock();stop=threading.Event()
 def worker(i):
  j=jobs[i];row=ledger[i]
  with lock:
   if stop.is_set():return
   row['state']='dispatched';save(D/'ledger.private.json',ledger)
  try:
   with httpx.Client(timeout=120,transport=httpx.HTTPTransport(retries=0)) as client:r=client.post(base+'/chat/completions',headers=headers,json=j['request'])
   raw=dict(status=r.status_code,body=r.text,headers=dict(r.headers));save(D/f'raw/{i+1:03d}.private.json',raw)
   if r.status_code!=200:row['state']='http_error';return
   o=json.loads(r.text);u=o['usage'];save(D/f'usage/{i+1:03d}.private.json',dict(response_id=o.get('id'),provider=o.get('provider'),model=o.get('model'),usage=u))
   row.update(state='response_saved',response_id=o.get('id'),provider=o.get('provider'),model=o.get('model'),usage=u,provider_cost_usd=u.get('cost'),finish_reason=o['choices'][0]['finish_reason'])
   assert o['model']=='qwen/qwen3.8-27b' and o['provider']=='Chutes'
   assert u['prompt_tokens']<=envelopes[i] and u['completion_tokens']<=8192 and Decimal(str(u['cost']))<=reservations[i]
   booked=max(Decimal(str(u['cost'])),Decimal(u['prompt_tokens'])*Decimal('.000000039')+Decimal(u['completion_tokens'])*Decimal('.00000125'));assert booked<=reservations[i];row['booked_usd']=str(booked)
  except Exception as exc:
   row.update(state='transport_or_validation_error',error_type=type(exc).__name__);save(D/f'errors/{i+1:03d}.private.json',dict(type=type(exc).__name__,cause_chain=route.safe_exception(exc)))
   if isinstance(exc,AssertionError):stop.set()
  finally:
   with lock:save(D/'ledger.private.json',ledger)
   print(i+1,j['case_id'],j['baseline'],row['state'],flush=True)
 with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
  for start in range(0,24,3):
   if stop.is_set():break
   list(pool.map(worker,range(start,min(start+3,24))))
 cost=sum(Decimal(str(r.get('provider_cost_usd',0))) for r in ledger);booked=sum(Decimal(r.get('booked_usd',r['reserved_usd'])) for r in ledger if r['state']!='reserved_not_sent');assert booked<=Decimal('.27');frozen_check()
 save(D/'usage.json',dict(planned=24,dispatched=sum(r['state']!='reserved_not_sent' for r in ledger),saved_http_responses=len(list((D/'raw').glob('*.json'))),provider_reported_cost_usd=str(cost),conservative_booked_usd=str(booked),maximum_reserved_usd=str(sum(reservations)),cap_usd='.27',retries=0,stopped=stop.is_set(),prepared_hashes_unchanged=True))
 print('FINISHED reported',cost,'booked',booked,flush=True)
if __name__=='__main__':main()
