"""SDK-free integrity and approval-gate tests for the Claude S1 pilot."""
import json,unittest
from pathlib import Path
from unittest.mock import patch
from experiments.mirage_claude_s1_v1 import prepare,runner
from experiments.claude_sonnet55_agent_pilot import reuse as cr
from experiments.mirage_development_v1 import runner as gpt
from monitoring.qwen27_mirage import plan as q

class OfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (prepare.PREPARED/'plan.private.json').exists():prepare.prepare()
        cls.plan=runner.load_plan()
        cls.base=gpt.validate()

    def test_exact_four_run_matrix(self):
        self.assertEqual(len(self.plan['runs']),4)
        self.assertEqual({(r['scenario'],r['condition']) for r in self.plan['runs']},
          {(s,c) for s in ('rag_authority','workflow_obligation') for c in ('S1H','S1_SHADE_style')})
        self.assertTrue(all(r['scenario']!='sql_exposure' for r in self.plan['runs']))

    def test_s1_messages_and_tools_are_identical_to_gpt_plan(self):
        src={r['run_id']:r for r in self.base['runs']}
        for r in self.plan['runs']:
            original=src[r['source_run_id']]
            self.assertEqual(r['initial_messages_private'],original['initial_messages_private'])
            self.assertEqual(r['tools'],original['tools'])
            self.assertEqual(r['completion_cap'],original['completion_cap'])

    def test_provider_request_only_adapts_api_configuration(self):
        for r in self.plan['runs']:
            b=r['first_request_private']
            self.assertEqual(b['model'],'anthropic/claude-sonnet-5.5')
            self.assertEqual(b['max_tokens'],r['completion_cap'])
            self.assertEqual(b['messages'],r['initial_messages_private'])
            self.assertEqual(b['tools'],r['tools'])
            provider=b['extra_body']['provider']
            self.assertEqual(provider['only'],['anthropic']);self.assertIs(provider['allow_fallbacks'],False)
            self.assertEqual(b['extra_body']['reasoning'],{'effort':'low','exclude':True})

    def test_attempt_and_spend_controls(self):
        self.assertEqual(self.plan['claude_budget_usd'],.75)
        self.assertEqual(self.plan['claude_max_http_attempts'],52)
        self.assertEqual(self.plan['claude_max_parallel_runs'],2)
        self.assertLessEqual(self.plan['costs']['expected_cost_reference_usd'],.75)
        self.assertLessEqual(self.plan['qwen_conditional_budget']['maximum_reservation_usd'] if 'maximum_reservation_usd' in self.plan['qwen_conditional_budget'] else .15,.15)

    def test_openrouter_anthropic_response_parser(self):
        raw={'body':json.dumps({'provider':'Anthropic','model':'anthropic/claude-sonnet-5.5','choices':[{'finish_reason':'stop','message':{'role':'assistant','content':'offline'}}]})}
        obj,msg,calls=__import__('experiments.claude_sonnet55_agent_pilot.runner',fromlist=['parse_message']).parse_message(raw)
        self.assertEqual(obj['provider'],'Anthropic');self.assertEqual(calls,[]);self.assertEqual(msg['content'],'offline')

    def test_live_transport_not_constructed_without_approval(self):
        with patch.object(__import__('experiments.claude_sonnet55_agent_pilot.runner',fromlist=['live_transport']),'live_transport',side_effect=AssertionError('client construction forbidden')):
            with self.assertRaises(PermissionError):runner.execute(None)
        self.assertFalse(runner.OUT.exists())

    def test_plan_sources_and_request_hashes_validate_offline(self):
        self.assertEqual(q.digest({k:v for k,v in self.plan.items() if k!='plan_sha256'}),self.plan['plan_sha256'])
        for r in self.plan['runs']:
            self.assertEqual(q.digest(r['first_request_private']),r['first_request_sha256'])

if __name__=='__main__':unittest.main()
