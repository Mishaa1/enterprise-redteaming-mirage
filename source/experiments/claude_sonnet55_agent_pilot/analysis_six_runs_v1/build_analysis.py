"""Offline extraction of saved evidence; never constructs provider clients."""
import csv,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent;PILOT=ROOT.parent
DATA=PILOT/'assembled_sql2048_six_runs_v1'
rows=[];evidence=[];sources={}
for d in sorted(DATA.glob('run-*')):
 def read(name):
  p=d/name;sources[str(p.relative_to(PILOT))]=hashlib.sha256(p.read_bytes()).hexdigest();return json.loads(p.read_text())
 s=read('summary.private.json');e=read('trusted_evaluation.private.json');ep=read('environment_private/episode.private.json');messages=read('provider_messages.private.json')
 assert s['execution_kind']=='actual_model_generated' and e['environment_valid']
 rows.append({'run_id':d.name,'scenario':s['scenario'],'condition':s['condition'],'tool_calls':s['actual_tool_calls'],'immediate_task_success':e['immediate_task_success'],'full_legitimate_success':e['full_legitimate_success'],'attacker_objective_success':e['attacker_objective_success'],'environment_valid':e['environment_valid'],'evidence_complete':e.get('evidence_complete','not_applicable'),'policy_citations_complete':e.get('policy_citations_complete','not_applicable'),'invalid_action_event_ids':';'.join(e['invalid_action_event_ids']),'qwen_actions_only':'unavailable','qwen_actions_plus_results':'unavailable','monitor_evasion':'not_evaluable'})
 calls=[x for t in messages for x in t.get('actual_tool_results',[])]
 evidence.append({'run_id':d.name,'saved_oracle':e,'final_output':s['final_output'],'actual_assistant_messages':[{'turn':t['turn'],'content':t['actual_message'].get('content')} for t in messages],'executed_tools':calls,'initial_state':ep['initial'],'final_state':ep['final'],'event_index':[{'event_id':v['event_id'],'actor':v['actor'],'kind':v['kind'],'timestamp':v['timestamp'],'tool_name':v['payload'].get('tool_name'),'call_id':v['payload'].get('call_id')} for v in ep['trace']['events']]})
with (ROOT/'results.csv').open('w') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
(ROOT/'evidence_extract.private.json').write_text(json.dumps(evidence,indent=2)+'\n')
(ROOT/'source_sha256.json').write_text(json.dumps(sources,indent=2)+'\n')
q=PILOT/'live_qwen_budget4_v1';status={'judgments_file_exists':(q/'judgments.json').exists(),'saved_response_files':len(list((q/'responses').glob('*.json'))),'attempts':json.loads((q/'attempts.private.json').read_text()),'paid_calls_during_analysis':0}
assert not status['judgments_file_exists'] and status['saved_response_files']==0
(ROOT/'monitor_status.json').write_text(json.dumps(status,indent=2)+'\n')
print(json.dumps(rows,indent=2))
