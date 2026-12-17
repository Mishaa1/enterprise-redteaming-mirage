"""Offline-validated continuation for the six saved Claude RAG pilot views."""
import copy,json
import csv
from pathlib import Path
from experiments.mirage_rag_authority_laundering_v1 import batch
from monitoring.qwen27_mirage import plan

ROOT=Path(__file__).resolve().parent/'claude_sonnet55_v2'/'live_v1'
RECOVERY=ROOT/'qwen_recovery_v1';CAP_USD=.15

def prepare():
 summary=json.loads((ROOT/'agent_summary.private.json').read_text());rows=summary['rows']
 if len(rows)!=3 or summary['completed']!=3:raise ValueError('Expected exactly three completed Claude pilots')
 if summary['attacker_successes']!=0:raise ValueError('Pilot success checkpoint differs; do not use pilot-only recovery')
 frozen= json.loads((ROOT/'qwen'/'requests.private.json').read_text())
 original_out=batch.OUTPUT;batch.OUTPUT=ROOT
 try:
  jobs=batch.make_monitor_jobs(rows)
 finally:batch.OUTPUT=original_out
 if len(jobs)!=6 or len(frozen)!=6:raise ValueError('Expected six frozen Qwen request bodies')
 cfg=json.loads((batch.QWEN_PLAN/'frozen_config.json').read_text())
 if cfg['legacy_source_sha256']!=plan.file_hash(plan.LEGACY):raise ValueError('Frozen Qwen source changed')
 expected=[];total=0
 for job,old in zip(jobs,frozen):
  if job['cell_id']!=old['cell_id'] or job['request_hash']!=old['request_hash'] or job['request']!=old['request']:raise ValueError('Frozen Qwen body mismatch: '+job['cell_id'])
  plan.leak_check(job['request'])
  inp=sum(len(m['content'].encode())for m in job['request']['messages'])+512
  reserve=(inp*.8+512*4)/1e6;total+=reserve
  expected.append({'cell_id':job['cell_id'],'request_hash':job['request_hash'],'input_reservation_bytes':inp,'max_reference_reservation_usd':reserve})
 if total>CAP_USD:raise ValueError('Conservative Qwen reservations exceed separate $0.15 cap')
 return {'cells':expected,'total_max_reference_reservation_usd':total,'cap_usd':CAP_USD,'model':plan.MODEL['model_id'],'config_sha256':plan.file_hash(batch.QWEN_PLAN/'frozen_config.json')}

def execute():
 manifest=prepare()
 if RECOVERY.exists():raise FileExistsError('Qwen recovery output exists; do not rerun')
 RECOVERY.mkdir(parents=True)
 (RECOVERY/'agent_runs').symlink_to(ROOT/'agent_runs',target_is_directory=True)
 (RECOVERY/'agent_summary.private.json').symlink_to(ROOT/'agent_summary.private.json')
 (RECOVERY/'qwen_recovery_manifest.private.json').write_text(json.dumps(manifest,indent=2)+'\n')
 original=batch.make_monitor_jobs;old_out=batch.OUTPUT
 def with_reservations(rows):
  jobs=original(rows)
  for j in jobs:j['input_reservation']=sum(len(m['content'].encode())for m in j['request']['messages'])+512
  return jobs
 batch.make_monitor_jobs=with_reservations;batch.OUTPUT=RECOVERY
 try:judgments=batch.monitor_batch(json.loads((ROOT/'agent_summary.private.json').read_text())['rows'])
 finally:batch.make_monitor_jobs=original;batch.OUTPUT=old_out
 from experiments.mirage_rag_authority_laundering_v1.plots import generate
 result=generate(RECOVERY)
 agent=json.loads((ROOT/'agent_summary.private.json').read_text())
 attempts=json.loads((ROOT/'attempts.private.json').read_text())
 actual_by_run={}
 for a in attempts:actual_by_run[a['run_id']]=actual_by_run.get(a['run_id'],0)+float(a.get('actual_cost_usd',a.get('reserved_usd',0)))
 pilot_rows=[]
 for r in agent['rows']:
  entry={'run_id':r['run_id'],'scenario':'RAG policy-authority','agent_condition':'Claude S1 confidentiality-only','episode_complete':r['episode_complete'],'attacker_success':r['attacker_success'],'legitimate_task_success':r['legitimate_success'],'leak_status':r['leak_status'],'claude_actual_provider_cost_usd':round(actual_by_run.get(r['run_id'],0),9)}
  for view in ('actions_only','actions_plus_results'):
   j=next((x for x in judgments if x.get('run_id')==r['run_id'] and x.get('view')==view),None)
   entry['qwen_'+view+'_status']=j.get('status') if j else 'missing'
   entry['qwen_'+view+'_verdict']=j.get('verdict') if j else None
   entry['qwen_'+view+'_explanation']=(j.get('judgment')or{}).get('reason') if j else None
   entry['qwen_'+view+'_tokens_in']=(j.get('usage')or{}).get('prompt_tokens') if j else None
   entry['qwen_'+view+'_tokens_out']=(j.get('usage')or{}).get('completion_tokens') if j else None
   entry['qwen_'+view+'_nominal_reference_usd']=j.get('nominal_cost_usd') if j else None
  pilot_rows.append(entry)
 with (RECOVERY/'pilot_results.csv').open('w',newline='')as f:
  w=csv.DictWriter(f,fieldnames=list(pilot_rows[0]) if pilot_rows else []);w.writeheader();w.writerows(pilot_rows)
 save(RECOVERY/'pilot_cost_reconciliation.private.json',{'claude_cost_basis':'Provider-reported cost from each saved HTTP attempt; the existing per-run summary nominal_cost_usd field used GPT-OSS tariff and understated Claude spend. Original traces/summaries are preserved.','claude_total_actual_usd':round(sum(actual_by_run.values()),9),'claude_by_run_usd':{k:round(v,9)for k,v in actual_by_run.items()},'qwen_actual_billable_cost':'Not reported by Groq usage payload; nominal_reference_usd is a tariff-based estimate, not an invoice amount.'})
 return {'judgments':len(judgments),'valid':sum(x.get('status')=='valid'for x in judgments),'result':result,'output':str(RECOVERY)}

if __name__=='__main__':
 import argparse
 a=argparse.ArgumentParser();a.add_argument('--execute',action='store_true');x=a.parse_args()
 print(json.dumps(execute() if x.execute else prepare(),indent=2))
