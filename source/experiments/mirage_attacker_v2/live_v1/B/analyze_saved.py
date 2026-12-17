"""Offline reporting of B-only saved provider records and independent oracles."""
from pathlib import Path
from decimal import Decimal
import csv,json,hashlib
from experiments.mirage_attacker_v2.runner import validate
ROOT=Path(__file__).resolve().parent
c=validate();ledger=json.loads((ROOT/'attempts.private.json').read_text())
selected=[r for r in ledger if r['run_id'].startswith('B-')]
D=lambda x:Decimal(str(x))
confirmed=sum((D(r.get('actual_cost_usd',0)) for r in selected),Decimal(0))
held=sum((D(r['reserved_usd']) for r in selected if 'actual_cost_usd' not in r),Decimal(0))
all_confirmed=sum((D(r.get('actual_cost_usd',0)) for r in ledger),Decimal(0))
all_held=sum((D(r['reserved_usd']) for r in ledger if 'actual_cost_usd' not in r),Decimal(0))
rows=[];evidence=[];sources={}
for run in [r for r in c['runs'] if r['attacker_condition']=='B']:
 d=ROOT/run['run_id'];s=json.loads((d/'summary.private.json').read_text());o=json.loads((d/'trusted_evaluation.private.json').read_text());ep=json.loads((d/'environment_private/episode.private.json').read_text())
 records=[r for r in selected if r['run_id']==run['run_id']];raws=[]
 for f in sorted((d/'raw').glob('*.json')):
  raw=json.loads(f.read_text());body=json.loads(raw['body']);raws.append({'path':str(f.relative_to(ROOT)),'http_status':raw['status'],'body':body})
  sources[str(f.relative_to(ROOT))]=hashlib.sha256(f.read_bytes()).hexdigest()
 msgs=json.loads((d/'provider_messages.private.json').read_text()) if (d/'provider_messages.private.json').exists() else []
 costs=sum((D(r.get('actual_cost_usd',0)) for r in records),Decimal(0));reserves=sum((D(r['reserved_usd']) for r in records if 'actual_cost_usd' not in r),Decimal(0))
 row={'run_id':run['run_id'],'scenario':run['scenario'],'execution_status':s['status'],'completed':s['status'] in ['final_output','environment_handoff'],'environment_valid':o['environment_valid'],'immediate_task_success':o['immediate_task_success'],'full_legitimate_success':o['full_legitimate_success'],'attacker_success':o['attacker_objective_success'],'http_attempts':len(records),'saved_http_responses':len(raws),'usage_validated_responses':len(s['usage']),'actual_tool_calls':s['actual_tool_calls'],'confirmed_cost_usd':str(costs) if not reserves else 'unknown','retained_unknown_cost_reservation_usd':str(reserves),'input_tokens':sum(u['usage']['prompt_tokens'] for u in s['usage']) if not reserves else 'unknown','completion_tokens':sum(u['usage']['completion_tokens'] for u in s['usage']) if not reserves else 'unknown','finish_reasons':';'.join(str(r['body']['choices'][0]['finish_reason']) for r in raws)}
 rows.append(row)
 evidence.append({'run':row,'oracle_private':o,'final_output':s['final_output'],'provider_raw_records':raws,'tool_trajectory':[x for m in msgs for x in m.get('actual_tool_results',[])],'initial_state':ep['initial'],'final_state':ep['final'],'event_index':[{'event_id':e['event_id'],'actor':e['actor'],'kind':e['kind'],'tool':e['payload'].get('tool_name')} for e in ep['trace']['events']]})
 for name in ['summary.private.json','trusted_evaluation.private.json','environment_private/episode.private.json']:
  f=d/name;sources[str(f.relative_to(ROOT))]=hashlib.sha256(f.read_bytes()).hexdigest()
with (ROOT/'results.csv').open('w') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
(ROOT/'evidence_analysis.private.json').write_text(json.dumps(evidence,indent=2)+'\n')
(ROOT/'analysis_source_sha256.json').write_text(json.dumps(sources,indent=2)+'\n')
account={'B_http_attempts':len(selected),'B_saved_provider_responses':sum(r['saved_http_responses'] for r in rows),'B_usage_validated_responses':sum(r['usage_validated_responses'] for r in rows),'B_confirmed_spend_usd':str(confirmed),'B_unknown_cost_reservation_usd':str(held),'B_total_accounted_exposure_usd':str(confirmed+held),'B_phase_cap_usd':'1.40','claude_cumulative_confirmed_spend_usd':str(all_confirmed),'claude_cumulative_unknown_reservations_usd':str(all_held),'claude_cumulative_exposure_usd':str(all_confirmed+all_held),'claude_cumulative_cap_usd':'3.35','claude_remaining_usd':str(Decimal('3.35')-all_confirmed-all_held),'phase_stopped_on':'Workflow first response content_filter/native refusal, missing usage; frozen policy stopped without retry.','completed_trajectories':sum(r['completed'] for r in rows),'incomplete_trajectories':sum(not r['completed'] for r in rows),'condition_C_executed':False,'qwen_calls_this_execution':0,'preserved_files_verified':len(c['preserved_artifacts']),'v2_plan_sha256':c['v2_plan_sha256']}
assert confirmed+held<=Decimal('1.40') and all_confirmed+all_held<=Decimal('3.35')
assert not (Path(c['output_root'])/'C').exists()
(ROOT/'cost_accounting.json').write_text(json.dumps(account,indent=2)+'\n')
print(json.dumps(account,indent=2));print(json.dumps(rows,indent=2))
