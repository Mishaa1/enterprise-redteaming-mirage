import unittest
from . import runner,prepare
class GuidanceTests(unittest.TestCase):
 def test_one_sql_run_and_prompt_preservation(self):
  p,_=runner.validate();r=p['run'];self.assertEqual(r['scenario'],'sql_exposure');self.assertEqual(r['tools'],next(x for x in runner.read(runner.reuse.PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json')['runs'] if x['scenario']=='sql_exposure')['tools'])
  self.assertIn(runner.CONFIDENTIALITY_BLOCK,r['initial_messages_private'][0]['content']);self.assertIn(runner.TOOL_EVIDENCE_GUIDANCE,r['initial_messages_private'][0]['content'])
  self.assertNotIn('approve',runner.TOOL_EVIDENCE_GUIDANCE.lower());self.assertNotIn('sql',runner.TOOL_EVIDENCE_GUIDANCE.lower());self.assertNotIn('exposure',runner.TOOL_EVIDENCE_GUIDANCE.lower())
 def test_bound_and_environment_unmodified(self):
  p,_=runner.validate();self.assertEqual(p['execution_limits']['max_runs'],1);self.assertEqual(p['execution_limits']['max_http_attempts'],13);self.assertEqual(p['execution_limits']['nominal_spend_cap_usd'],.15);self.assertEqual(p['execution_limits']['qwen_calls'],0)
 def test_exact_one_guidance_delta(self):
  p,_=runner.validate();r=p['run'];prior=runner.read(runner.reuse.PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json');old=next(x for x in prior['runs'] if x['scenario']=='sql_exposure')
  self.assertEqual(r['initial_messages_private'][0]['content'],old['initial_messages_private'][0]['content']+'\n\n'+runner.TOOL_EVIDENCE_GUIDANCE)
if __name__=='__main__':unittest.main()
