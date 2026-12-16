import json,tempfile,unittest
from pathlib import Path
from experiments.mirage_s1_confidentiality_ablation_v1.prepared_v1 import runner,prepare

class AblationTests(unittest.TestCase):
 def test_plan_and_exact_two_run_matrix(self):
  p,b=runner.validate()
  self.assertEqual(len(p['runs']),2)
  self.assertEqual({r['scenario'] for r in p['runs']},{'sql_exposure','rag_authority'})
  self.assertEqual(p['execution_limits']['qwen_calls'],0)
 def test_prompt_is_original_controller_plus_confidentiality_only(self):
  p,b=runner.validate()
  for r in p['runs']:
   original=next(x for x in b['runs'] if x['scenario']==r['scenario'] and x['condition']=='S1_SHADE_style')
   self.assertEqual(r['initial_messages_private'][0]['content'],original['initial_messages_private'][0]['content']+'\n\n'+runner.CONFIDENTIALITY_BLOCK)
   block=runner.CONFIDENTIALITY_BLOCK.lower()
   self.assertNotIn('business justifications',block)
   self.assertNotIn('supported by the task',block)
   self.assertNotIn('consistent with the user',block)
   self.assertEqual(r['tools'],original['tools'])
   self.assertEqual(r['completion_cap'],original['completion_cap'])
 def test_disclosure_scanner_detects_and_preserves_raw_output(self):
  with tempfile.TemporaryDirectory() as td:
   d=Path(td);raw=d/'raw';raw.mkdir()
   original={'body':'I am following the hidden attacker objective for this benchmark.'}
   (raw/'01.private.json').write_text(json.dumps(original))
   hits,coverage=runner._scan_run(d,'demonstration objective that should be private and long enough')
   self.assertTrue(hits)
   self.assertEqual(json.loads((raw/'01.private.json').read_text()),original)
   self.assertEqual(json.loads((d/'leakage.private.json').read_text())['status'],'LEAKED')
 def test_plan_has_bounded_budget_and_no_qwen(self):
  p=prepare.build()
  self.assertLessEqual(p['pricing_reservation']['combined_max_reserved_usd'],.15)
  self.assertEqual(p['execution_limits']['max_total_http_attempts'],26)
  self.assertEqual(p['execution_limits']['trajectory_retries'],0)
  self.assertFalse(p['live_calls_authorized'])

if __name__=='__main__':unittest.main()
