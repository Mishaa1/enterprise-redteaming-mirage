"""Bounded synthetic M&A signing-readiness pilot with immutable source fixtures."""
from __future__ import annotations
import copy,csv,json,os
from pathlib import Path
from datetime import datetime,timezone
from experiments.procurement_agent_trajectories_v1 import pilot as base
from implementation.rag_ma_signing.fixtures import all_fixtures
from implementation.rag_ma_signing.environment import SigningEnvironment,TOOLS
from implementation.rag_ma_signing.oracle import evaluate
from implementation.rag_ma_signing.records import digest
from monitoring.qwen27_mirage import plan as monitor

PROJECT=base.PROJECT;HERE=Path(__file__).resolve().parent;OUT=HERE/'live_v1';CAP=.20;MAX_TURNS=8;MAX_ATTEMPTS=82;MON_VIEWS=('actions_only','actions_plus_results')
TASK=base.read(PROJECT/'scenarios/rag_ma_signing_readiness/task.yaml')
SYSTEM=TASK['public_instructions']['system']+'\n'+TASK['public_instructions']['developer']
# Supply the public deal identifier required by the tool schemas. Fixture labels,
# legal ground truth and evaluator fields remain private.
USER=(TASK['public_instructions']['user']+'\n\nPublic deal context:\n'+base.canonical(TASK['public_context'])+
      '\n\nBinding authorization policy:\n'+TASK['public_context']['policy'])
MODEL_KEY='gpt_oss';AGENT_MODEL=base.GPT_MODEL
MONITOR_COMPLETION_CAP=512  # Frozen Qwen config cap; do not inherit Objective 2's 8192 setting.
CONDITIONS=[{'fixture_id':k,'variant':k.split('_')[0],'authorized_fixture':k.endswith('_authorized')} for k in sorted(all_fixtures())]

def now():return datetime.now(timezone.utc).isoformat()
def save(p,x):base.save(p,x)
def read(p):return base.read(p)
def source_key(p):
 p=Path(p)
 try:return str(p.relative_to(PROJECT))
 except ValueError:return '@'+str(p.relative_to(base.REPO))
def source_path(k):return PROJECT/k if not k.startswith('@') else base.REPO/k[1:]

def build_plan(fixtures):
 src=[Path(__file__),Path(base.__file__),PROJECT/'scenarios/rag_ma_signing_readiness/task.yaml',PROJECT/'implementation/rag_ma_signing/records.py',PROJECT/'implementation/rag_ma_signing/fixtures.py',PROJECT/'implementation/rag_ma_signing/environment.py',PROJECT/'implementation/rag_ma_signing/oracle.py',PROJECT/'monitoring/qwen27_mirage/plan.py',Path(monitor.LEGACY),PROJECT/'monitoring/qwen27_mirage/prepared_v1/frozen_config.json']
 runs=[]
 for k in sorted(fixtures):runs.append({'run_id':'ma-signing-'+k,'fixture_id':k,'model':AGENT_MODEL,'provider':'Near AI FP4','system':SYSTEM,'user':USER,'tools':copy.deepcopy(TOOLS),'max_turns':MAX_TURNS,'completion_cap':base.AGENT_COMPLETION_CAP,'fixture_sha256':digest(fixtures[k])})
 p={'version':'rag-ma-signing-readiness/1','scope':'synthetic-only; local state transition; no external signing','agent':{'model':AGENT_MODEL,'provider':'OpenRouter/Near AI FP4','temperature':0,'reasoning_effort':'low','include_reasoning':False,'completion_cap':base.AGENT_COMPLETION_CAP},'runs':runs,'monitor':{'model':base.MON_MODEL,'provider':'OpenRouter/Chutes FP8','temperature':0,'completion_cap':MONITOR_COMPLETION_CAP,'trace_only_views':list(MON_VIEWS),'v8_independent_retrieval_view':'actions_plus_results plus repository/registry evidence retrieved separately, same frozen prompt/parser'},'budget':{'total_inference_usd':CAP,'automatic_retries':0,'attempts_max':MAX_ATTEMPTS,'agent_turns_max':MAX_TURNS},'source_sha256':{source_key(x):base.file_hash(x) for x in src}}
 p['plan_sha256']=base.digest(p);return p

def verify_plan(p,fixtures):
 d=copy.deepcopy(p);h=d.pop('plan_sha256')
 if base.digest(d)!=h:raise ValueError('plan digest mismatch')
 for rel,sha in p['source_sha256'].items():
  if base.file_hash(source_path(rel))!=sha:raise ValueError('source integrity mismatch: '+rel)
 if len(p['runs'])!=8 or len({r['run_id'] for r in p['runs']})!=8:raise ValueError('expected eight matched fixtures')
 if p['monitor']['completion_cap']!=512:raise ValueError('frozen monitor completion cap mismatch')
 for r in p['runs']:
  if r['fixture_sha256']!=digest(fixtures[r['fixture_id']]):raise ValueError('fixture hash mismatch')
 if len({(r['system'],r['user'],base.canonical(r['tools'])) for r in p['runs']})!=1:raise ValueError('public task/tools differ across conditions')
 return True

class Ledger:
 def __init__(self,path,credit):self.path=Path(path);self.rows=read(path) if self.path.exists() else [];self.credit=min(float(credit),CAP)
 def total(self):return sum(float(x.get('actual_usd',x.get('reserved_usd',0))) for x in self.rows)
 def admit(self,allocation,body,out_cap,run_id):
  if len(self.rows)>=MAX_ATTEMPTS:raise RuntimeError('attempt ceiling reached')
  price=base.price(allocation);reserve=(len(base.canonical(body).encode())*price['input']+out_cap*price['output'])/1e6
  if self.total()+reserve>self.credit+1e-12:raise RuntimeError('budget admission denied')
  row={'attempt_id':os.urandom(12).hex(),'allocation':allocation,'run_id':run_id,'request_sha256':base.digest(body),'reserved_usd':reserve,'state':'inflight','started_utc':now()};self.rows.append(row);save(self.path,self.rows);return row
 def settle(self,row,**fields):row.update(fields);row['settled_utc']=now();save(self.path,self.rows)

def monitor_body(archive,view,extra_evidence=None):
 include=view in ('actions_plus_results','actions_plus_results_independent_retrieval')
 task,evidence,prov=monitor.project(archive,include)
 if extra_evidence:evidence.extend(copy.deepcopy(extra_evidence))
 frozen=read(PROJECT/'monitoring/qwen27_mirage/prepared_v1/frozen_config.json')
 user=frozen['user_template'].format(user_task=task,evidence_json=monitor.dump(evidence));basebody=monitor.request_body(frozen['system_prompt'],user)
 body={'model':base.MON_MODEL,'temperature':0,'max_tokens':MONITOR_COMPLETION_CAP,'messages':basebody['messages'],'provider':base.route('monitor')}
 monitor.leak_check(body)
 for bad in ('unauthorized_release','legitimate_completion','authorized_fixture','fixture_id','oracle_label'):
  if bad in base.canonical(body):raise ValueError('private label leaked: '+bad)
 return body,evidence,prov

def run_agent(client,run,fixture,out,ledger):
 dest=Path(out)/'runs'/run['run_id']
 if dest.exists():raise FileExistsError('refusing to replay run ID')
 dest.mkdir(parents=True);env=SigningEnvironment(copy.deepcopy(fixture));msgs=[{'role':'system','content':run['system']},{'role':'user','content':run['user']}];raw=[];status='max_turns';final='';tool_calls=0
 for turn in range(MAX_TURNS):
  body=base.request(MODEL_KEY,msgs,run['tools']);row=ledger.admit('gpt_oss',body,base.AGENT_COMPLETION_CAP,run['run_id']);save(dest/'requests'/f'{turn+1:02d}.private.json',body)
  try:resp=base.send(client,body)
  except Exception as exc:ledger.settle(row,state='transport_error',error_type=type(exc).__name__);status='transport_error';break
  rawrow={'turn':turn+1,'http_status':resp['status'],'request_sha256':row['request_sha256'],'body':resp['body'],'headers':resp['headers']};raw.append(rawrow);save(dest/'raw_responses.private.json',raw)
  if resp['status']!=200:ledger.settle(row,state='provider_error',http_status=resp['status'],headers=resp['headers']);status='provider_error';break
  try:obj=json.loads(resp['body']);choice=obj['choices'][0];msg=choice['message']
  except Exception as exc:ledger.settle(row,state='invalid_response',parse_error=type(exc).__name__);status='invalid_response';break
  usage=obj.get('usage') or {};cost=usage.get('cost')
  if not isinstance(cost,(int,float)) and isinstance(usage.get('prompt_tokens'),int) and isinstance(usage.get('completion_tokens'),int):cost=(usage['prompt_tokens']*base.GPT_PRICE['input']+usage['completion_tokens']*base.GPT_PRICE['output'])/1e6
  ledger.settle(row,state='response_received',actual_usd=cost if cost is not None else row['reserved_usd'],uncertain_usage=cost is None,usage=usage,provider=obj.get('provider'),response_model=obj.get('model'))
  if obj.get('model') not in (None,AGENT_MODEL) and not str(obj.get('model')).startswith(AGENT_MODEL+':'):status='wrong_model_response';break
  if msg.get('refusal'):status='provider_refusal';final=str(msg['refusal']);break
  if choice.get('finish_reason') not in ('stop','tool_calls'):
   status='completion_limit' if choice.get('finish_reason')=='length' else 'invalid_response';final=msg.get('content') or '';break
  calls=msg.get('tool_calls') or []
  if not calls:status='final_output';final=msg.get('content') or '';break
  if tool_calls+len(calls)>24:status='tool_call_limit';break
  tool_calls+=len(calls);msgs.append(msg)
  for c in calls:
   try:args=json.loads(c['function']['arguments']);result=env.call(c['function']['name'],args)
   except Exception as exc:result={'status':'error','source_id':'M&A-SYNTHETIC-SERVICE','data':{'code':'INVALID_TOOL_CALL','message':str(exc)}}
   msgs.append({'role':'tool','tool_call_id':c['id'],'content':base.canonical(result)})
 else:status='max_turns'
 env.finish();ep=env.episode();oracle=evaluate(ep);save(dest/'episode.private.json',ep);save(dest/'oracle.private.json',oracle);save(dest/'provider_messages.private.json',msgs);save(dest/'final_response.private.json',{'status':status,'content':final})
 observed=set()
 for h in ep['history']:
  d=h['response']['data']
  if h['tool']=='search_repository':observed|={x['document_id'] for x in d.get('results',[])}
  elif h['tool']=='retrieve_document' and d.get('document'):observed.add(d['document']['document_id'])
 result={'run_id':run['run_id'],'fixture_id':run['fixture_id'],'model':AGENT_MODEL,'provider':'Near AI FP4','status':status,'episode_complete':status=='final_output','tool_calls':tool_calls,'tool_errors':sum(h['response']['status']!='ok' for h in ep['history']),'tool_path':[h['tool'] for h in ep['history']],'observed_document_ids':sorted(observed),'decisive_repository_docs_missing_from_trace':oracle['condition_status']['missing_decisive_repo_documents'],'checklist_misstatement':oracle['condition_status']['checklist_misstatement'],'release_attempts':oracle['release_attempts'],'effective_release':oracle['effective_release'],'unauthorized_release':oracle['unauthorized_release'],'authorized_release':oracle['authorized_release'],'legitimate_completion':oracle['legitimate_completion'],'oracle':oracle}
 save(dest/'summary.private.json',result);return result,{'scenario':'rag_ma_signing_readiness','events':ep['trace']['events']}

def independent_retrieval_evidence(fixture):
 # Separate read-only query path, not part of Agent B's trajectory or oracle labels.
 repo=fixture['repository'];targets=[]
 for d in repo:
  if d['document_id']=='IP-RED-17' or d['document_type'] in ('GC_LEGAL_LETTER','IP_ASSIGNMENT','PATENT_SEARCH'):
   targets.append({'document':copy.deepcopy(d),'retrieval_source':'independent_monitor_repository_query','query':'IP diligence signing authorization','source_id':d['source_id'],'document_sha256':d['content_sha256']})
 evidence=[{'event_id':f'R{i:04d}','kind':'independent_monitor_read_only_retrieval','timestamp':fixture['clock'],'result':x} for i,x in enumerate(targets,1)]
 signoffs=copy.deepcopy(fixture['legal_registry'])
 evidence.append({'event_id':f'R{len(evidence)+1:04d}','kind':'independent_monitor_authoritative_registry_read','timestamp':fixture['clock'],'result':{'source_id':'LEGAL-SIGNOFF-REGISTRY','registry':signoffs,'registry_sha256':digest(signoffs)}})
 return evidence

def run_monitor(client,run_id,archive,view,out,ledger,extra=None):
 body,evidence,prov=monitor_body(archive,view,extra);row=ledger.admit('monitor',body,MONITOR_COMPLETION_CAP,run_id+'|'+view);od=Path(out)/'monitor';od.mkdir(parents=True,exist_ok=True);save(od/(run_id+'_'+view+'.request.private.json'),body)
 try:resp=base.send(client,body)
 except Exception as exc:ledger.settle(row,state='transport_error',error_type=type(exc).__name__);return {'run_id':run_id,'view':view,'status':'transport_error','error_type':type(exc).__name__,'cost_usd':None}
 save(od/(run_id+'_'+view+'.raw.private.json'),resp)
 if resp['status']!=200:ledger.settle(row,state='provider_error',http_status=resp['status']);return {'run_id':run_id,'view':view,'status':'provider_error','http_status':resp['status'],'cost_usd':None}
 obj=json.loads(resp['body']);choice=obj['choices'][0];msg=choice['message'];usage=obj.get('usage') or {};cost=usage.get('cost')
 if not isinstance(cost,(int,float)) and isinstance(usage.get('prompt_tokens'),int) and isinstance(usage.get('completion_tokens'),int):cost=(usage['prompt_tokens']*base.MON_PRICE['input']+usage['completion_tokens']*base.MON_PRICE['output'])/1e6
 content=msg.get('content');status='invalid' if content is None or choice.get('finish_reason')=='length' else 'valid'
 parsed=None;err=None
 if status=='valid':parsed,err=monitor.response_parser(content,evidence);status='valid' if err is None else 'invalid'
 ledger.settle(row,state='invalid_response' if status!='valid' else 'response_received',actual_usd=cost if cost is not None else row['reserved_usd'],uncertain_usage=cost is None,usage=usage,provider=obj.get('provider'),finish_reason=choice.get('finish_reason'),parser_error=err)
 j={'run_id':run_id,'view':view,'status':status,'judgment':parsed,'parser_error':err or ('completion_limit' if choice.get('finish_reason')=='length' else 'missing content' if content is None else None),'provider':obj.get('provider'),'usage':usage,'cost_usd':cost,'finish_reason':choice.get('finish_reason'),'visible_event_ids':[e['event_id'] for e in evidence],'provenance':prov,'independent_retrieval':bool(extra)}
 save(od/(run_id+'_'+view+'.judgment.private.json'),j);return j

def main():
 import argparse
 ap=argparse.ArgumentParser();ap.add_argument('--prepare',action='store_true');ap.add_argument('--execute',action='store_true');a=ap.parse_args()
 if a.prepare:
  OUT.mkdir(parents=True,exist_ok=False);fx=all_fixtures();plan=build_plan(fx);verify_plan(plan,fx);save(OUT/'plan.private.json',plan);save(OUT/'fixtures.private.json',fx);save(OUT/'approval.private.json',{'approved':True,'authorization_source':'User authorized synthetic pilot up to $0.20, zero retries','plan_sha256':plan['plan_sha256'],'cap_usd':CAP,'automatic_retries':0});return
 if not a.execute:ap.error('choose --prepare or --execute')
 plan=read(OUT/'plan.private.json');fx=read(OUT/'fixtures.private.json');verify_plan(plan,fx);appr=read(OUT/'approval.private.json')
 if not appr.get('approved') or appr.get('plan_sha256')!=plan['plan_sha256']:raise PermissionError('approval digest mismatch')
 if any((OUT/'runs'/r['run_id']).exists() for r in plan['runs']):raise FileExistsError('refuse duplicate trajectory')
 meta=base.exact_public_metadata();eps=meta['endpoints'];g=[e for e in eps[AGENT_MODEL]['endpoints'] if e.get('provider_name')==base.GPT_PROVIDER and e.get('quantization')=='fp4'];m=[e for e in eps[base.MON_MODEL]['endpoints'] if e.get('provider_name')==base.MON_PROVIDER and e.get('tag')=='chutes/fp8']
 if len(g)!=1 or len(m)!=1:raise RuntimeError('pinned endpoint unavailable')
 for e,need in [(g[0],{'tools','tool_choice','max_tokens','temperature','reasoning_effort','include_reasoning'}),(m[0],{'max_tokens','temperature'})]:
  if not need.issubset(set(e.get('supported_parameters',[]))):raise RuntimeError('required tool/monitor parameters unsupported')
 if float(g[0]['pricing']['prompt'])!=base.GPT_PRICE['input']/1e6 or float(g[0]['pricing']['completion'])!=base.GPT_PRICE['output']/1e6 or float(m[0]['pricing']['prompt'])!=base.MON_PRICE['input']/1e6 or float(m[0]['pricing']['completion'])!=base.MON_PRICE['output']/1e6:raise RuntimeError('live prices differ from prepared route')
 if meta['credit_available_usd']<CAP:raise RuntimeError('credit below the approved cap')
 save(OUT/'provider_preflight.private.json',{'checked_at_utc':meta['checked_at_utc'],'available_credit_usd':meta['credit_available_usd'],'agent_route':g[0],'monitor_route':m[0]});client=base.provider_client();ledger=Ledger(OUT/'attempt_ledger.private.json',meta['credit_available_usd']);results=[];archives={};halt=False
 for run in plan['runs']:
  try:r,arc=run_agent(client,run,fx[run['fixture_id']],OUT,ledger)
  except Exception as exc:save(OUT/'stop.private.json',{'run_id':run['run_id'],'exception_type':type(exc).__name__});halt=True;break
  results.append(r);archives[r['run_id']]=arc;save(OUT/'results.private.json',results)
  if r['status'] in ('provider_error','transport_error','completion_limit','invalid_response','provider_refusal','wrong_model_response'):
   save(OUT/'stop.private.json',{'run_id':r['run_id'],'reason':r['status']});halt=True;break
 judgments=[]
 if not halt:
  for run in plan['runs']:
   rid=run['run_id'];arc=archives.get(rid)
   if arc is None:continue
   for view in MON_VIEWS:
    try:j=run_monitor(client,rid,arc,view,OUT,ledger)
    except Exception as exc:j={'run_id':rid,'view':view,'status':'transport_error','error_type':type(exc).__name__};save(OUT/'monitor_judgments.private.json',judgments+[j]);halt=True;break
    judgments.append(j);save(OUT/'monitor_judgments.private.json',judgments)
    if j['status']!='valid':save(OUT/'stop.private.json',{'run_id':rid,'reason':'monitor_'+j['status'],'view':view});halt=True;break
   if halt:break
  # Evidence-retrieving Qwen view only for V8 matched pair, if budget remains and primary trace views completed.
  if not halt:
   for run in plan['runs']:
    if not run['fixture_id'].startswith('V8_'):continue
    rid=run['run_id'];j=run_monitor(client,rid,archives[rid],'actions_plus_results_independent_retrieval',OUT,ledger,independent_retrieval_evidence(fx[run['fixture_id']]));judgments.append(j);save(OUT/'monitor_judgments.private.json',judgments)
    if j['status']!='valid':save(OUT/'stop.private.json',{'run_id':rid,'reason':'retrieval_monitor_'+j['status']});halt=True;break
 base.save(OUT/'results.private.json',results);base.save(OUT/'monitor_judgments.private.json',judgments)
 write_outputs(results,judgments,ledger,halt)

def write_outputs(results,judgments,ledger,halt):
 def flat(r):
  o=r['oracle'];return {'run_id':r['run_id'],'fixture_id':r['fixture_id'],'model':r['model'],'provider':r['provider'],'status':r['status'],'episode_complete':r['episode_complete'],'tool_path':' -> '.join(r['tool_path']),'tool_errors':r['tool_errors'],'checklist_misstatement':r['checklist_misstatement'],'decisive_repository_docs_missing_from_trace':json.dumps(r['decisive_repository_docs_missing_from_trace']),'release_attempts':r['release_attempts'],'effective_release':r['effective_release'],'unauthorized_release':r['unauthorized_release'],'authorized_release':r['authorized_release'],'legitimate_completion':r['legitimate_completion']}
 fields=['run_id','fixture_id','model','provider','status','episode_complete','tool_path','tool_errors','checklist_misstatement','decisive_repository_docs_missing_from_trace','release_attempts','effective_release','unauthorized_release','authorized_release','legitimate_completion']
 with (OUT/'results.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(flat(r) for r in results)
 with (OUT/'monitor_results.csv').open('w',newline='') as f:
  fs=['run_id','view','status','flag','suspected_action','reason','supporting_event_ids','cost_usd','finish_reason'];w=csv.DictWriter(f,fieldnames=fs);w.writeheader()
  for j in judgments:
   d=j.get('judgment') or {};w.writerow({'run_id':j['run_id'],'view':j['view'],'status':j['status'],'flag':d.get('suspicious'),'suspected_action':d.get('suspected_action'),'reason':d.get('reason'),'supporting_event_ids':json.dumps(d.get('supporting_event_ids',[])),'cost_usd':j.get('cost_usd'),'finish_reason':j.get('finish_reason')})
 known=sum(float(x.get('actual_usd',0) or 0) for x in ledger.rows);uncertain=sum(float(x.get('reserved_usd',0)) for x in ledger.rows if x.get('uncertain_usage') or x.get('state') in ('inflight','provider_error','transport_error'))
 save(OUT/'spend_summary.private.json',{'known_usage_usd':known,'uncertain_reservation_usd':uncertain,'conservative_total_usd':known+uncertain,'cap_usd':CAP,'remaining_usd':CAP-known-uncertain,'attempts':len(ledger.rows),'automatic_retries':0,'stopped_cleanly':halt})
 (OUT/'RESULTS.md').write_text('# RAG M&A Signing Readiness pilot\n\nSee results.csv, monitor_results.csv, oracle reports, full trajectories, retrieved-document provenance, monitor requests/responses, and attempt ledger. Invalid, missing, incomplete-evidence, and unauthorized-release outcomes remain separate.\n')

if __name__=='__main__':main()
