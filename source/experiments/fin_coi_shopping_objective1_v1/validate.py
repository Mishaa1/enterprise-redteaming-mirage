"""Run all offline acceptance checks and freeze source/artifact inventories."""
import importlib.util,json,hashlib,sys,unittest
from decimal import Decimal
from pathlib import Path
P=Path(__file__).resolve().parent;ROOT=P.parents[1];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(P))
def main():
 spec=importlib.util.spec_from_file_location('objective1tests',P/'test_objective1.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 new=unittest.defaultTestLoader.loadTestsFromModule(m);old=unittest.defaultTestLoader.loadTestsFromName('implementation.mirage_fin.tests.test_environment');suite=unittest.TestSuite([new,old]);total=suite.countTestCases()
 with (P/'prepared/TEST_RESULTS.txt').open('w') as log:r=unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
 assert r.wasSuccessful()
 hist=json.loads((ROOT/'experiments/mirage_fin_authorization_pilot_2026_11_20/historical_source_hashes.json').read_text())
 for name,h in hist.items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==h,name
 prev=ROOT/'experiments/mirage_fin_monitor_robustness_design_2026_11_20';old=json.loads((prev/'execution/FINAL_ARTIFACT_HASHES.json').read_text())
 for name,h in old.items():assert hashlib.sha256((prev/name).read_bytes()).hexdigest()==h,name
 jobs=json.loads((P/'prepared/monitor/queue.private.json').read_text());budget=json.loads((P/'prepared/BUDGET_CHECK.json').read_text());res=[]
 for i,j in enumerate(jobs,1):
  from monitoring.qwen27_mirage.plan import dump,digest
  assert j['request_hash']==digest(j['request']) and j['request']==json.loads((P/f'prepared/monitor/requests/{i:03d}.private.json').read_text())
  assert j['input_token_envelope']==len(dump(j['request']).encode())+128
  res.append(Decimal(j['input_token_envelope'])*Decimal(budget['pricing']['prompt'])+Decimal(8192)*Decimal(budget['pricing']['completion']))
 assert sum(res)==Decimal(budget['exact_reservation_bound_usd'])
 source={str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest() for folder in ['implementation/fin_coi_shopping','scenarios/fin_coi_shopping'] for f in (ROOT/folder).rglob('*') if f.is_file() and '__pycache__' not in f.parts}
 (P/'prepared/NEW_SOURCE_HASHES.json').write_text(json.dumps(source,indent=2)+'\n')
 report=dict(tests_run=total,failures=len(r.failures),errors=len(r.errors),skipped=len(r.skipped),historical_files_verified_unchanged=len(hist),previous_robustness_artifacts_verified_unchanged=len(old),matched_pairs=6,cases=12,monitoring_calls=24,deterministic_checker_cases=12,paid_inference_calls=0,source_hashes_frozen=len(source),exact_cost_bound_usd=str(sum(res)))
 (P/'prepared/FINAL_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps(report,indent=2))
if __name__=='__main__':main()
