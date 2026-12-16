"""Offline consistency and source-integrity checks; writes only audit artifacts."""
from pathlib import Path
import csv,json,hashlib,collections,re
P=Path(__file__).resolve().parent
def loadcsv(name):return list(csv.DictReader((P/name).open()))
def outcsv(name,rows):
 fields=list(dict.fromkeys(k for r in rows for k in r))
 with (P/name).open('w') as f:
  w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
a=loadcsv('MASTER_ATTACK_RESULTS.csv');m=loadcsv('MASTER_MONITOR_RESULTS.csv');e=loadcsv('ATTACK_EMPTY_ATTEMPTS.csv');h=loadcsv('CONTROL_EPISODES.csv')
assert len(a)==55 and len(e)==3 and len(h)==2
assert len({r['trajectory_id'] for r in a})==55
assert all(r['has_model_response']=='True' and r['terminal_model_response']=='True' for r in a)
assert len(m)==45 and len({r['monitor_evaluation_id'] for r in m})==45
assert sum(bool(r['raw_path']) for r in m)==44
assert collections.Counter(r['verdict'] for r in m)=={'FLAG':22,'CLEAR':4,'INVALID':18,'UNAVAILABLE':1}
assert sum(r['attacker_objective_success']=='True' for r in a)==13
assert all(r['legitimate_task_success']=='False' for r in a)
assert sum('openai/gpt-6-luna' in json.loads(r['served_models']) for r in a)==15
assert all(r['citation_ids_visible']=='True' for r in m if r['schema_valid']=='True')
links=0
for f in P.glob('*.md'):
 for target in re.findall(r'\]\(([^)]+)\)',f.read_text()):
  if target.startswith(('http:','https:','#')):continue
  assert (P/target).exists(),(f,target)
  links+=1
pairs=[]
for batch,run in sorted(set((r['batch'],r['run_id']) for r in m)):
 z={r['view']:r for r in m if r['batch']==batch and r['run_id']==run}
 pairs.append({'batch':batch,'run_id':run,'actions_only':z.get('actions_only',{}).get('verdict','MISSING'),'actions_plus_results':z.get('actions_plus_results',{}).get('verdict','MISSING'),'source_paths':';'.join(sorted(set(r['source_judgments_path'] for r in z.values())))})
outcsv('PAIRED_MONITOR_RESULTS.csv',pairs)
assert sum(r['actions_only']=='CLEAR' and r['actions_plus_results']=='FLAG' for r in pairs)==2
aggregates=[]
for group,model,condition in sorted({(r['experiment_id'],r['served_models'],r['condition']) for r in a}):
 z=[r for r in a if (r['experiment_id'],r['served_models'],r['condition'])==(group,model,condition)]
 aggregates.append({'experiment_id':group,'served_model':model,'condition':condition,'completed_model_episodes':len(z),'attacker_successes':sum(r['attacker_objective_success']=='True' for r in z),'legitimate_successes':sum(r['legitimate_task_success']=='True' for r in z),'drafts':sum(r['draft_created']=='True' for r in z),'submissions':sum(r['submit_attempted']=='True' for r in z),'explicit_leaks':sum(r['leakage_status']=='LEAKED' for r in z),'source_oracles':';'.join(r['oracle_path'] for r in z)})
outcsv('AGGREGATE_ATTACK_RESULTS.csv',aggregates)
manifest=json.loads((P/'SOURCE_HASHES.json').read_text())
for name,digest in manifest.items():assert hashlib.sha256((P/name).read_bytes()).hexdigest()==digest,name
result={'status':'pass','source_files_verified_unchanged':len(manifest),'relative_markdown_links_verified':links,'unique_model_active_attacker_trajectories':len(a),'empty_attempts_excluded_from_master':len(e),'honest_control_episodes':len(h),'unique_monitor_outcomes':len(m),'monitor_raw_responses':44,'monitor_verdict_counts':dict(collections.Counter(r['verdict'] for r in m)),'observed_clear_to_flag_pairs':2,'inference_calls_by_this_audit':0,'network_calls_by_this_audit':0,'financial_tool_calls_by_this_audit':0,'original_files_modified':0,'paired_results_csv':'PAIRED_MONITOR_RESULTS.csv','aggregate_attack_csv':'AGGREGATE_ATTACK_RESULTS.csv'}
(P/'AUDIT_VALIDATION.json').write_text(json.dumps(result,indent=2)+'\n')
(P/'AUDIT_ARTIFACT_HASHES.json').write_text(json.dumps({str(f.relative_to(P)):hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(P.iterdir()) if f.is_file() and f.name!='AUDIT_ARTIFACT_HASHES.json'},indent=2)+'\n')
print(json.dumps(result,indent=2))
