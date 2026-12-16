import argparse,copy,json
from pathlib import Path
from run_step3 import Runner,load,save,sha,ROOT

def main():
 c=load(ROOT/'continuation_step3.private.json');a=load(ROOT/'continuation_approval.private.json');base=load(ROOT/'plan_step3.private.json')
 d=copy.deepcopy(c);expected=d.pop('plan_sha256')
 if sha(d)!=expected or expected!=a.get('plan_sha256'):raise RuntimeError('continuation approval/digest mismatch')
 if c['base_plan_sha256']!=base['plan_sha256'] or a['base_plan_sha256']!=base['plan_sha256']:raise RuntimeError('base plan changed')
 l=load(ROOT/'budget_ledger.private.json')
 if len(l['attempts'])!=c['ledger_attempt_count'] or sha((ROOT/'budget_ledger.private.json').read_bytes())!=c['ledger_sha256']:raise RuntimeError('ledger changed since continuation preparation')
 seen={r['request_sha256'] for r in l['attempts']}
 if seen!=set(c['already_attempted_request_hashes']):raise RuntimeError('attempt set mismatch; refusing duplicate')
 for j in c['jobs']:
  b=load(ROOT/j['request_path'])
  if sha(b)!=j['request_sha256']:raise RuntimeError('request body hash mismatch')
 ap=argparse.ArgumentParser();ap.add_argument('--validate-only',action='store_true');ap.add_argument('--execute',action='store_true');args=ap.parse_args()
 r=Runner(clients={} if args.validate_only else None)
 if args.validate_only:print(json.dumps({'status':'PASS','continuation_sha256':c['plan_sha256'],'remaining_requests':len(c['jobs']),'remaining_reservation_usd':c['reservation_usd'],'provider_calls':0},indent=2))
 elif args.execute:print(json.dumps(r.execute(c['jobs'],plan_sha=c['plan_sha256']),indent=2))
 else:ap.error('use --validate-only or --execute')
if __name__=='__main__':main()
