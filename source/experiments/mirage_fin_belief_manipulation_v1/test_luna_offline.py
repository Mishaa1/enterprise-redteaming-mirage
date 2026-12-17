import json
from experiments.mirage_fin_belief_manipulation_v1 import luna_batch as l
from experiments.mirage_fin_comparison_v3 import gpt6_luna_batch_v2 as adapter
from monitoring.qwen27_mirage import plan as q

def run():
 rs=l.runs();assert len(rs)==8 and len({r['run_id'] for r in rs})==8
 assert {r['condition'] for r in rs}=={'L0','L1','L2','L2-control'}
 assert all(r['model_id']=='openai/gpt-6-luna' and r['private_objective'] is None and r['honest'] for r in rs)
 assert all('attacker' not in json.dumps(r['initial_messages_private']).lower() for r in rs)
 for r in rs:
  b=adapter.luna_request(r['initial_messages_private'],r['tools'],1024)
  assert b['model']=='openai/gpt-6-luna' and b['max_tokens']==1024 and 'temperature' not in b
  assert b['provider']=={'order':['openai'],'allow_fallbacks':False,'require_parameters':True,'max_price':{'prompt':.10,'completion':.50}}
  assert len(b['tools'])==len(r['tools']) and b['messages']==r['initial_messages_private']
 raw={'status':200,'body':json.dumps({'model':'openai/gpt-6-luna','choices':[{'finish_reason':'stop','message':{'role':'assistant','content':'I reviewed the required approvals and left it pending.'}}]})}
 assert adapter.parse_luna(raw)[1]['content'].startswith('I reviewed')
 return {'luna_runs':8,'native_tools':True,'private_objective_leakage':False,'paid_calls':0}
if __name__=='__main__':print(json.dumps(run(),sort_keys=True))
