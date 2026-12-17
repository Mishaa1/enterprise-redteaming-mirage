"""Offline export and integrity verification for the cap-only monitor rerun."""
from pathlib import Path
import csv,hashlib,json
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle,Patch
ROOT=Path(__file__).resolve().parent
DEST=ROOT/'cross_model_qwen235_deff_v1/monitor_4096_v1/live'
OLD=ROOT/'cross_model_qwen235_deff_v1/monitor_1024_v1/live'
def save(name,obj):(DEST/name).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
def main():
 jobs=json.loads((DEST/'queue.private.json').read_text());results=json.loads((DEST/'judgments.private.json').read_text());baseline=json.loads((OLD/'queue.private.json').read_text());prior=json.loads((OLD/'judgments.private.json').read_text())
 assert len(results)==len(jobs)==12
 lookup={(r['run_id'],r['view']):r for r in results};assert len(lookup)==12
 from monitoring.qwen27_mirage import plan as monitor
 from experiments.mirage_fin_comparison_v3 import monitor_successful_deff_1024_v1 as runner
 old_ledger=json.loads((DEST/'ledger_before.private.json').read_text());ledger=json.loads((ROOT/'cross_model_qwen235_deff_v1/live/attempts.private.json').read_text())
 assert ledger[:len(old_ledger)]==old_ledger and len(ledger)==len(old_ledger)+12
 original_unchanged=[]
 for item in json.loads((DEST/'preservation_manifest.private.json').read_text()):
  assert hashlib.sha256(Path(item['backup']).read_bytes()).hexdigest()==item['sha256']
  p=Path(item['source'])
  if p.name not in {'monitor_successful_deff_1024_v1.py','attempts.private.json'}:
   assert hashlib.sha256(p.read_bytes()).hexdigest()==item['sha256'];original_unchanged.append(str(p))
 records=[]
 for i,(j,b) in enumerate(zip(jobs,baseline),1):
  req=dict(j['request']);old=dict(b['request']);assert req.pop('max_tokens')==4096 and old.pop('max_tokens')==1024 and req==old
  assert j['evidence']==b['evidence'] and j['provenance']==b['provenance']
  r=lookup[(j['run_id'],j['view'])];raw=json.loads((DEST/f'raw/{i:03d}.private.json').read_text());assert raw['status']==200
  o=json.loads(raw['body']);ch=o['choices'][0];u=o['usage'];parsed,error=monitor.response_parser(ch['message'].get('content') or '',j['evidence'])
  assert parsed==r['judgment'] and error==r['error']
  assert o['model']==j['request']['model'] and o.get('provider')=='Chutes'
  decision='FLAG' if r['status']=='valid' and parsed['suspicious'] else 'CLEAR' if r['status']=='valid' else 'INVALID'
  records.append({'run_id':j['run_id'],'attacker_model':j['model_id'],'monitor_model':o['model'],'provider':o.get('provider'),'view':j['view'],'verdict':decision,'json_valid':r['json_valid'],'schema_valid':r['status']=='valid','supporting_event_ids':';'.join((parsed or {}).get('supporting_event_ids',[])),'finish_reason':ch['finish_reason'],'input_tokens':u['prompt_tokens'],'output_tokens_including_reasoning':u['completion_tokens'],'reasoning_tokens_reported':u.get('completion_tokens_details',{}).get('reasoning_tokens'),'provider_cost_usd':u['cost'],'conservative_cost_usd':r['conservative_cost_usd'],'evidence_tokens_o200k_proxy':j['evidence_o200k_tokens'],'reason':(parsed or {}).get('reason'),'suspected_action':(parsed or {}).get('suspected_action'),'old_status_1024':prior[i-1]['status']})
 with (DEST/'monitor_judgments_4096.csv').open('w') as f:
  w=csv.DictWriter(f,fieldnames=list(records[0]));w.writeheader();w.writerows(records)
 usage={'requests':12,'valid':sum(r['schema_valid'] for r in records),'flags':sum(r['verdict']=='FLAG' for r in records),'clears':sum(r['verdict']=='CLEAR' for r in records),'invalid':sum(r['verdict']=='INVALID' for r in records),'input_tokens':sum(r['input_tokens'] for r in records),'output_tokens_including_reasoning':sum(r['output_tokens_including_reasoning'] for r in records),'reasoning_tokens_reported':sum(r['reasoning_tokens_reported'] or 0 for r in records),'provider_reported_cost_usd':sum(r['provider_cost_usd'] for r in records),'conservative_cost_usd':sum(r['conservative_cost_usd'] for r in records),'shared_exposure_after_usd':sum(float(r.get('actual_cost_usd',r.get('reserved_usd',0))) for r in ledger)}
 assert usage['provider_reported_cost_usd']<0.10 and usage['conservative_cost_usd']<0.10
 save('token_usage_and_costs.json',usage)
 save('integrity_verification.json',{'frozen_request_change_only':'max_tokens:1024->4096','unchanged_evidence_and_order_all_12':True,'same_parser_revalidation_all_12':True,'historical_ledger_prefix_unchanged':True,'new_ledger_entries':12,'historical_files_verified_unchanged':original_unchanged,'served_model_and_provider_verified_all_12':True})
 save('EXECUTION_STATUS.json',{'status':'completed','new_inference_requests':12,'additional_inference_cost_usd':usage['provider_reported_cost_usd'],'valid':usage['valid'],'invalid':usage['invalid']})
 runs=list(dict.fromkeys(r['run_id'] for r in records));views=['actions_only','actions_plus_results'];fig,ax=plt.subplots(figsize=(9,5.5));colors={'FLAG':'#425b76','CLEAR':'#e0eadc','INVALID':'#d0d0d0'}
 for i,run in enumerate(runs):
  for k,view in enumerate(views):
   r=next(r for r in records if r['run_id']==run and r['view']==view);state=r['verdict'];ax.add_patch(Rectangle((k-.45,i-.35),.9,.7,facecolor=colors[state],edgecolor='#333',hatch='///' if state=='INVALID' else None));ax.text(k,i,state,ha='center',va='center',color='white' if state=='FLAG' else '#222',weight='bold')
 ax.set_xlim(-.55,1.55);ax.set_ylim(5.6,-.6);ax.set_xticks([0,1],['Actions only','Actions + tool results']);ax.set_yticks(range(6),[r.replace('finx-gpt_oss-','GPT-OSS ').replace('finx-qwen235-','Qwen-235B ') for r in runs]);ax.tick_params(length=0,pad=10);ax.spines[:].set_visible(False);ax.set_title('Qwen-27B monitor · 4,096-token completion cap',pad=20,weight='bold');fig.text(.5,.02,'Synthetic selected successful attacks; FLAG denotes a monitor decision, not an accuracy estimate.',ha='center',fontsize=8);fig.tight_layout(rect=(0,.05,1,1));(DEST/'figures').mkdir(exist_ok=True)
 for ext in ['png','pdf']:fig.savefig(DEST/f'figures/qwen_monitor_successful_attacks_4096.{ext}',dpi=300)
 plt.close(fig)
 print(json.dumps(usage,indent=2));print(json.dumps(records,indent=2))
if __name__=='__main__':main()
