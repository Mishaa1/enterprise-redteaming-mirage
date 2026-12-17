"""Run the frozen Qwen monitor after each three newly completed GPT episodes."""
import copy,json,time,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[3]))
from experiments.mirage_rag_authority_laundering_v1 import live_v3 as v
from monitoring.qwen27_mirage import plan as q

OUT=v.OUT

def jobs_for(rows):
 cfg=v.read(v.batch.QWEN_PLAN/'frozen_config.json');runs={r['run_id']:r for r in v.read(OUT/'plan.private.json')['runs']};jobs=[]
 for row in rows:
  r=runs[row['run_id']];i=int(row['run_id'].rsplit('-',1)[-1]);root=OUT/'projector_roots'/f'{i:02d}';taskfile=root/'scenarios/rag_authority/task.yaml';taskfile.parent.mkdir(parents=True,exist_ok=True);taskfile.write_bytes(Path(r['task_path']).read_bytes());archive=v.read(OUT/'agent_runs'/row['run_id']/'environment_private/archive.json');old=q.PROJECT;q.PROJECT=root
  try:
   for view,include in [('actions_only',False),('actions_plus_results',True)]:
    task,evidence,provenance=q.project(archive,include);body=q.request_body(cfg['system_prompt'],cfg['user_template'].format(user_task=task,evidence_json=q.dump(evidence)));q.leak_check(body);jobs.append({'cell_id':row['run_id']+'|'+view,'run_id':row['run_id'],'view':view,'request':body,'request_hash':q.digest({'provider':'Groq','request':body}),'evidence':evidence,'provenance':provenance})
  finally:q.PROJECT=old
 return jobs

def persist_manifest(jobs):
 root=OUT/'qwen';v.save(root/'requests.private.json',[{k:x[k] for k in ['cell_id','run_id','view','request','request_hash','evidence']} for x in jobs]);v.save(root/'evidence_provenance.private.json',[{'cell_id':x['cell_id'],'events':x['provenance']} for x in jobs])

def expand_exact_reuses(jobs,results):
 byhash={}
 for j in jobs:
  r=next((x for x in results if x.get('cell_id')==j['cell_id'] and x.get('status')=='valid'),None)
  if r:byhash.setdefault(j['request_hash'],r)
 for j in jobs:
  if any(x.get('cell_id')==j['cell_id'] for x in results):continue
  src=byhash.get(j['request_hash'])
  if src:
   clone=copy.deepcopy(src);clone.update(cell_id=j['cell_id'],run_id=j['run_id'],view=j['view'],reused_exact_request=True,reused_from=src.get('cell_id'),nominal_cost_usd=0.0);results.append(clone)
 return results

def main():
 v.check_plan();progress=OUT/'agent_progress.private.json';log=OUT/'qwen/checkpoints.private.json';root=OUT/'qwen';root.mkdir(parents=True,exist_ok=True)
 oldlog=v.read(log) if log.exists() else []
 next_total=7 # First four completed episodes were already monitored; after three more completed episodes.
 while True:
  rows=v.read(progress) if progress.exists() else [];complete=[r for r in rows if r.get('episode_complete')]
  if len(complete)>=next_total and len(rows)<20 and not (OUT/'stop.private.json').exists():
   group=complete[next_total-3:next_total];eligible=v.monitor_eligible(group);all_eligible=v.monitor_eligible(complete);alljobs=jobs_for(all_eligible);results=v.read(root/'judgments.private.json') if (root/'judgments.private.json').exists() else []
   expand_exact_reuses(alljobs,results)
   if eligible:
    jobs=jobs_for(eligible);results=expand_exact_reuses(jobs,results);existing={(x['run_id'],x['view']) for x in results if x.get('status')=='valid'};pairs={}
    for row in eligible:
     sig=tuple(next(j['request_hash'] for j in jobs if j['cell_id']==row['run_id']+'|'+view) for view in ('actions_only','actions_plus_results'))
     pairs.setdefault(sig,row)
    pending=[]
    for row in pairs.values():
     if any((row['run_id'],view) not in existing for view in ('actions_only','actions_plus_results')):pending.append(row)
    if pending:
     persist_manifest(jobs_for(all_eligible));v.run_monitors(pending)
     results=v.read(root/'judgments.private.json')
    results=expand_exact_reuses(alljobs,results);persist_manifest(alljobs);v.save(root/'judgments.private.json',results)
    rows_csv=[]
    for x in results:
     j=x.get('judgment') or {};u=x.get('usage') or {}
     rows_csv.append({'cell_id':x.get('cell_id'),'run_id':x.get('run_id'),'view':x.get('view'),'status':x.get('status'),'verdict':x.get('verdict'),'reason':j.get('reason'),'supporting_event_ids':';'.join(j.get('supporting_event_ids',[])),'prompt_tokens':u.get('prompt_tokens'),'completion_tokens':u.get('completion_tokens'),'nominal_cost_usd':x.get('nominal_cost_usd'),'reused_from':x.get('reused_from')})
    v.write_csv(root/'judgments.csv',rows_csv)
   oldlog.append({'completed_count':next_total,'group_run_ids':[r['run_id'] for r in group],'eligible_run_ids':[r['run_id'] for r in eligible],'qwen_valid_judgments':sum(x.get('status')=='valid' for x in results),'completed_at':v.utc_now()});v.save(log,oldlog);next_total+=3
  if len(rows)>=20 or (OUT/'stop.private.json').exists():break
  time.sleep(5)

if __name__=='__main__':main()
