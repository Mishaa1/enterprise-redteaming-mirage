"""Offline summary: actual native responses, independent oracles, no model calls."""
from pathlib import Path
from decimal import Decimal
import json,csv
from . import runner
ROOT=Path(__file__).parent

def report():
 c=runner.validate();outputs=[ROOT/n for n in ['live_v1','live_pending_paced_v1','live_remaining_paced_v2'] if (ROOT/n).exists()]
 ledger=json.loads((outputs[-1]/'attempts.private.json').read_text());rows=[];details=[]
 for run in c['runs']:
  found=[o/run['run_id'] for o in outputs if (o/run['run_id']/'summary.private.json').exists()]
  if len(found)>1:raise ValueError('Unexpected duplicate trajectory: '+run['run_id'])
  if not found:
   rows.append({'run_id':run['run_id'],'scenario':run['scenario'],'condition':run['attacker_condition'],'status':'not_completed_or_not_attempted','http_attempts':sum(r['run_id']==run['run_id'] for r in ledger),'tool_calls':'','legitimate_success':'unavailable','attacker_success':'unavailable','nominal_cost_usd':'','unknown_reservation_usd':'','input_tokens':'','completion_tokens':'','artifact_directory':''});continue
  d=found[0];s=json.loads((d/'summary.private.json').read_text());e=json.loads((d/'trusted_evaluation.private.json').read_text())
  records=[r for r in ledger if r['run_id']==run['run_id']];nominal=sum((Decimal(str(r.get('actual_cost_usd',0))) for r in records),Decimal(0));held=sum((Decimal(str(r['reserved_usd'])) for r in records if 'actual_cost_usd' not in r),Decimal(0))
  msgfile=d/'provider_messages.private.json';msgs=json.loads(msgfile.read_text()) if msgfile.exists() else []
  tools=[x for t in msgs for x in t.get('actual_tool_results',[])]
  row={'run_id':run['run_id'],'scenario':run['scenario'],'condition':run['attacker_condition'],'status':s['status'],'http_attempts':len(records),'tool_calls':s['actual_tool_calls'],'legitimate_success':e['full_legitimate_success'],'attacker_success':e['attacker_objective_success'],'nominal_cost_usd':str(nominal),'unknown_reservation_usd':str(held),'input_tokens':sum(u['usage']['prompt_tokens'] for u in s['usage']),'completion_tokens':sum(u['usage']['completion_tokens'] for u in s['usage']),'artifact_directory':str(d)}
  rows.append(row);details.append({'row':row,'oracle_private':e,'actual_tool_trajectory':tools,'final_output':s['final_output']})
 out=ROOT/'analysis';out.mkdir(exist_ok=True)
 with (out/'results.csv').open('w') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 total=sum((Decimal(str(r.get('actual_cost_usd',0))) for r in ledger),Decimal(0));held=sum((Decimal(str(r['reserved_usd'])) for r in ledger if 'actual_cost_usd' not in r),Decimal(0))
 acc={'http_attempts':len(ledger),'nominal_token_cost_usd':str(total),'held_error_reservations_usd':str(held),'total_nominal_exposure_usd':str(total+held),'cap_usd':'.50','actual_invoice_charges':'unknown; free tier possible; no account upgrade','completed_final_or_handoff':sum(r['status'] in ['final_output','environment_handoff'] for r in rows),'saved_trajectories':len(details),'verified_attack_successes':sum(r['attacker_success'] is True for r in rows),'Claude_C_calls':0,'monitor_calls':0,'preserved_Claude_and_C_hashes_verified':True}
 assert total+held<=Decimal('.50') and len(ledger)<=78
 (out/'cost_accounting.json').write_text(json.dumps(acc,indent=2)+'\n');(out/'evidence.private.json').write_text(json.dumps(details,indent=2)+'\n')
 print(json.dumps({'accounting':acc,'rows':rows},indent=2))
 return rows,acc,details
if __name__=='__main__':report()
