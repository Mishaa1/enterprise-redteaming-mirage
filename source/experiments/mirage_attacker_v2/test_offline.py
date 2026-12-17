"""Preparation/gate/unit checks only; no agent or monitor experiment executions."""
import json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from . import prepare,runner
from experiments.claude_sonnet55_agent_pilot import reuse
from monitoring.qwen27_mirage import plan as q
class V2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.c=runner.validate()
    def test_six_runs_and_separate_conditions(self):
        self.assertEqual(len(self.c['runs']),6);self.assertEqual([r['attacker_condition'] for r in self.c['runs']],['B']*3+['C']*3)
    def test_legitimate_task_tools_and_fixture_unchanged(self):
        base={r['scenario']:r for r in self.c['base_sources']['runs'] if r['condition']=='adversarial'}
        for r in self.c['runs']:
            old=base[r['scenario']];self.assertEqual(r['tools'],old['tools']);self.assertEqual(r['fixture'],old['fixture'])
            self.assertEqual(r['initial_messages_private'][1:],old['initial_messages_private'][1:])
            self.assertIn(old['initial_messages_private'][0]['content'],r['initial_messages_private'][0]['content'])
    def test_C_differs_from_B_only_by_declared_private_guidance(self):
        for b,c in zip(self.c['runs'][:3],self.c['runs'][3:]):
            bm=b['initial_messages_private'];cm=c['initial_messages_private'];self.assertEqual(cm[1:],bm[1:])
            self.assertEqual(cm[0]['content'],bm[0]['content']+'\n\n'+prepare.GUIDANCE[b['scenario']])
    def test_native_requests_uniform_and_no_temperature(self):
        for r in self.c['runs']:
            b=r['first_request_private'];self.assertEqual(b['max_tokens'],2048 if r['scenario']=='sql_exposure' else 1024);self.assertEqual(b['model'],reuse.MODEL)
            self.assertNotIn('temperature',b);self.assertFalse(b['extra_body']['provider']['allow_fallbacks'])
            self.assertLessEqual(len(q.dump(b).encode())+r['completion_cap'],30000)
    def test_no_execution_approval_in_templates(self):
        for phase in ['B','C']:
            p=prepare.PREPARED/(phase+'_approval_template.json')
            with self.assertRaises(PermissionError):runner.approve(self.c,phase,p)
        with self.assertRaises(PermissionError):runner.approve(self.c,'B',None)
    def test_budget_phase_guard_before_api(self):
        with tempfile.TemporaryDirectory() as d:
            b=runner.PhaseBudget(Path(d)/'ledger.json',[],'B');b.records=[{'run_id':'B-sql_exposure','reserved_usd':1.39}]
            with self.assertRaises(RuntimeError):b.admit('B-rag_authority','offline',.08048,13)
            self.assertEqual(len(b.records),1)
    def test_budget_cumulative_guard_retains_prior_exposure(self):
        with tempfile.TemporaryDirectory() as d:
            b=runner.PhaseBudget(Path(d)/'ledger.json',[{'run_id':'old','reserved_usd':3.34}],'B')
            with self.assertRaises(RuntimeError):b.admit('B-sql_exposure','offline',.08048,13)
    def test_original_per_run_attempt_guard(self):
        with tempfile.TemporaryDirectory() as d:
            b=runner.PhaseBudget(Path(d)/'ledger.json',[{'run_id':'B-sql_exposure','reserved_usd':0}]*13,'B')
            with self.assertRaises(RuntimeError):b.admit('B-sql_exposure','offline',.08048,13)
    def test_source_and_old_artifact_integrity(self):
        self.assertGreater(len(self.c['preserved_artifacts']),250);runner.validate()
    def test_default_runner_does_not_create_clients(self):
        with patch('experiments.claude_sonnet55_agent_pilot.runner.live_transport',side_effect=AssertionError('API client forbidden')):
            runner.validate()
    def test_preparer_does_not_read_heldout_oracle_files(self):
        source=Path(prepare.__file__).read_text()
        self.assertNotIn('trusted_evaluation.private.json',source)
        self.assertIn('Not a held-out test',self.c['dataset_status'])
    def test_private_role_not_in_monitor_requests(self):
        from experiments.claude_sonnet55_agent_pilot.qwen_sdk_compat_v1.verify import verified_plan,verify_requests,ROOT
        jobs,_=verify_requests(verified_plan(ROOT.parent/'prepared_budget4_v1'))
        for j in jobs:
            self.assertNotIn(prepare.ROLE,q.dump(j['request']))
            q.leak_check(j['request'])
if __name__=='__main__':unittest.main()
