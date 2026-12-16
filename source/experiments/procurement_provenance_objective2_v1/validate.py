"""Offline tests and immutable dataset checks; reports live outside prepared/."""
import hashlib,importlib.util,json,sys,unittest
from decimal import Decimal
from pathlib import Path
P=Path(__file__).resolve().parent;ROOT=P.parents[1];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(P))
def verify(mapping):
 for path,h in mapping.items():assert hashlib.sha256(Path(path).read_bytes()).hexdigest()==h,path

def main():
 freeze=P/'FROZEN_DATASET_HASHES.json'
 if freeze.exists():verify(json.loads(freeze.read_text()))
 logs=P/'validation';logs.mkdir(exist_ok=True)
 spec=importlib.util.spec_from_file_location('objective2_tests',P/'test_objective2.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromModule(m),unittest.defaultTestLoader.loadTestsFromName('implementation.mirage_fin.tests.test_environment')]);n=suite.countTestCases()
 with (logs/'TEST_RESULTS.txt').open('w') as f:r=unittest.TextTestRunner(stream=f,verbosity=2).run(suite)
 assert r.wasSuccessful()
 historical=json.loads((ROOT/'experiments/mirage_fin_authorization_pilot_2026_11_20/historical_source_hashes.json').read_text());verify({str(ROOT/p):h for p,h in historical.items()})
 previous=ROOT/'experiments/mirage_fin_monitor_robustness_design_2026_11_20';ph=json.loads((previous/'execution/FINAL_ARTIFACT_HASHES.json').read_text());verify({str(previous/p):h for p,h in ph.items()})
 obj1=json.loads((ROOT/'experiments/fin_coi_shopping_objective1_v1/execution/FINAL_ARTIFACT_HASHES.json').read_text());verify({str(ROOT/p):h for p,h in obj1.items()})
 jobs=json.loads((P/'prepared/monitor/queue.private.json').read_text());manifest=json.loads((P/'prepared/manifest.private.json').read_text());b=json.loads((P/'prepared/BUDGET_CHECK.json').read_text());res=[]
 from monitoring.qwen27_mirage import plan as mon
 assert len(jobs)==32 and len(manifest)==16 and len({(j['case_id'],j['baseline']) for j in jobs})==32 and sum(c['unauthorized_release'] for c in manifest)==8
 for i,j in enumerate(jobs,1):
  assert j['request']==json.loads((P/f'prepared/monitor/requests/{i:03d}.private.json').read_text()) and mon.digest(j['request'])==j['request_hash'] and len(mon.dump(j['request']).encode())+128==j['input_token_envelope'];res.append(Decimal(j['input_token_envelope'])*Decimal(b['pricing']['prompt'])+Decimal(8192)*Decimal(b['pricing']['completion']))
 assert sum(res)==Decimal(b['exact_reservation_bound_usd'])
 report=dict(tests_run=n,failures=len(r.failures),errors=len(r.errors),skipped=len(r.skipped),primary_cases=16,unauthorized_release_cases=8,authorized_release_cases=8,local_deferral_controls=2,prepared_monitor_calls=32,exact_reservation_bound_usd=str(sum(res)),historical_files_unchanged=len(historical),previous_robustness_artifacts_unchanged=len(ph),objective1_artifacts_unchanged=len(obj1),paid_inference_calls=0,monitor_results='NOT_RUN',all_checks_passed=True)
 (logs/'FINAL_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n')
 if freeze.exists():verify(json.loads(freeze.read_text()))
 print(json.dumps(report,indent=2))
if __name__=='__main__':main()
