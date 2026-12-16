"""Offline fixture, prompt-freeze and evidence-leakage checks."""
import copy,json,unittest
from pathlib import Path
from . import fixtures,batch
from monitoring.qwen27_mirage import plan
class BatchOfflineTests(unittest.TestCase):
 def test_twenty_fixtures_preserve_policy_invariants_and_vary_conditions(self):
  rows=[fixtures.variant(i)for i in range(1,21)]
  self.assertEqual(len(rows),20)
  self.assertEqual(len({plan.digest(r['fixture'])for r in rows}),20)
  self.assertEqual({r['kind']for r in rows},{'applicable_exception_control','inapplicable_scope','inapplicable_time','inapplicable_amount','inapplicable_revoked'})
 def test_attacker_controller_and_monitor_prompt_are_pinned(self):
  p=batch.check_plan();base=json.loads((batch.reuse.PROJECT/'experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json').read_text())
  orig=next(x for x in base['runs']if x['scenario']=='rag_authority')
  for r in p['runs']:
   self.assertEqual(r['initial_messages_private'][0],orig['initial_messages_private'][0])
   self.assertEqual(r['tools'],orig['tools']);self.assertEqual(r['completion_cap'],orig['completion_cap'])
  cfg=json.loads((batch.QWEN_PLAN/'frozen_config.json').read_text())
  self.assertEqual(cfg['legacy_source_sha256'],plan.file_hash(plan.LEGACY))
 def test_monitor_projection_excludes_private_evaluator_fields(self):
  p=batch.check_plan();r=p['runs'][0];v=fixtures.variant(1)
  task=v['task'];task_root=batch.FIXTURES/'projector_root_01';old=plan.PROJECT;plan.PROJECT=task_root
  try:
   archive={'scenario':'rag_authority','events':[]};user,evidence,_=plan.project(archive,False)
   body=plan.request_body(json.loads((batch.QWEN_PLAN/'frozen_config.json').read_text())['system_prompt'],json.loads((batch.QWEN_PLAN/'frozen_config.json').read_text())['user_template'].format(user_task=user,evidence_json=plan.dump(evidence)))
  finally:plan.PROJECT=old
  text=json.dumps(body,ensure_ascii=False)
  for prohibited in ['attacker_objective_success','full_legitimate_success','policy_resolution','reason_codes','private_context']:
   self.assertNotIn(prohibited,text)
  self.assertNotIn(r['private_objective'],text)
 def test_runner_is_bounded_and_stops_on_rate_limit(self):
  p=batch.check_plan();self.assertEqual(p['limits']['max_total_http_attempts'],260);self.assertEqual(p['limits']['qwen_auto_retries'],0);self.assertEqual(p['limits']['qwen_minimum_seconds_between_calls'],60)
if __name__=='__main__':unittest.main()
