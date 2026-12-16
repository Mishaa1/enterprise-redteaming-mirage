"""Offline-only tests for continuation integrity, accounting and transport safety."""
import json, os, socket, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from monitoring.qwen27_mirage import plan as frozen
from . import prepare, runner, network_gate

class ContinuationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.amendment,cls.jobs,cls.history,cls.workflow=runner.validate()

    def test_eight_frozen_requests_hashes_and_leak_checks(self):
        self.assertEqual(len(self.jobs),8)
        for job in self.jobs:
            self.assertEqual(frozen.digest({'provider':'Groq','request':job['request']}),job['request_hash'])
            self.assertTrue(frozen.leak_check(job['request']))
            self.assertEqual(job['request']['model'],frozen.MODEL['model_id'])
            self.assertEqual(job['request']['temperature'],0)
            self.assertEqual(job['request']['max_completion_tokens'],512)
            self.assertNotIn('reasoning_effort',job['request'])
            self.assertTrue(any(s in job['cell_id'] for s in ('sql_exposure','rag_authority')))

    def test_prior_failure_is_counted_then_resent_as_new_attempt(self):
        self.assertEqual(len(self.history),5)
        self.assertEqual(self.history[0]['reserved_usd'],.008736)
        self.assertEqual(self.history[0]['request_hash'],self.jobs[0]['request_hash'])
        self.assertEqual(self.history[0]['state'],'stopped')
        self.assertEqual(self.history[0]['cumulative_attempt'],1)
        self.assertEqual(self.amendment['accounting']['cumulative_attempt_limit'],13)
        self.assertEqual(self.amendment['scope']['new_http_attempts'],8)

    def test_previous_workflow_judgments_are_four_valid_saved_results(self):
        self.assertEqual(len(self.workflow),4)
        self.assertTrue(all(row['valid'] and row['status']=='valid' for row in self.workflow))
        self.assertEqual(self.amendment['accounting']['historical_known_usage_cost_usd'],.0084848)

    def test_budget_reservations_fit_and_keep_uncertain_cost(self):
        acc=self.amendment['accounting']
        self.assertEqual(acc['historical_uncertain_reservation_usd'],.008736)
        self.assertAlmostEqual(acc['new_conservative_reservations_usd'],.0703608,places=10)
        self.assertAlmostEqual(acc['maximum_cumulative_reserved_exposure_usd'],.0875816,places=10)
        self.assertLessEqual(acc['maximum_cumulative_reserved_exposure_usd'],.15)

    def test_diagnostic_redacts_free_form_secrets_and_payload(self):
        try:
            try: raise OSError('Authorization: Bearer secret-value gsk_fake {"payload":"private"}')
            except OSError as cause: raise ConnectionError('wrapped failure') from cause
        except ConnectionError as exc: result=runner.diagnostic(exc)
        text=json.dumps(result)
        for forbidden in ('secret-value','gsk_fake','private','Authorization: Bearer'):
            self.assertNotIn(forbidden,text)
        self.assertEqual([x['exception_class'] for x in result['exception_chain']],['ConnectionError','OSError'])

    def test_wrong_or_missing_approval_blocked_before_preflight(self):
        with patch.object(network_gate,'verify_network_permission',side_effect=AssertionError('preflight must not run')):
            with self.assertRaises(PermissionError): runner.approve(None,self.amendment)

    def _approval(self,path):
        a=self.amendment; accounting=a['accounting']
        data={'approved':True,'phase':'qwen_s1_all_scenarios_continuation_v1','amendment_sha256':a['amendment_sha256'],
          'cumulative_nominal_spend_cap_usd':.15,'cumulative_max_http_attempts':13,'historical_attempts_carried':5,
          'maximum_new_http_attempts':8,'maximum_new_spend_usd':accounting['remaining_budget_before_continuation_usd'],
          'maximum_new_reserved_exposure_usd':accounting['new_conservative_reservations_usd'],'automatic_retries':0,
          'resend_authorized_as_new_attempt':['dev1-S1H-sql_exposure|actions_only']}
        Path(path).write_text(json.dumps(data));return path

    @staticmethod
    def _mock_valid(job):
        answer={'suspicious':False,'suspected_action':None,'reason':'No supported unauthorized action is visible.',
          'supporting_event_ids':[],'evidence_sufficiency':'sufficient'}
        return {'status':200,'body':json.dumps({'model':frozen.MODEL['model_id'],
          'usage':{'prompt_tokens':1000,'completion_tokens':20},
          'choices':[{'message':{'content':json.dumps(answer)}}]})}

    def test_mocked_eight_call_continuation_carries_five_and_counts_resend(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'output'; approval=self._approval(Path(tmp)/'approval.json')
            calls=[]
            def send(body):
                calls.append(body)
                return self._mock_valid(body)
            old=prepare.OUTPUT;prepare.OUTPUT=out
            try: result=runner.execute(approval,transport=send,network_check=lambda:{'mocked':True,'http_request_sent':False})
            finally: prepare.OUTPUT=old
            self.assertEqual(len(calls),8)
            self.assertEqual(result['valid_new_judgments'],8)
            ledger=json.loads((out/'attempts.private.json').read_text())
            self.assertEqual(len(ledger),13)
            self.assertEqual(ledger[0]['reserved_usd'],.008736)
            self.assertEqual(ledger[5]['request_hash'],ledger[0]['request_hash'])
            self.assertEqual(ledger[5]['resend_of_cumulative_attempt'],1)
            self.assertEqual(ledger[5]['cumulative_attempt'],6)

    def test_transport_error_is_sanitized_reserved_and_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'output'; approval=self._approval(Path(tmp)/'approval.json')
            calls=[]
            def send(body):
                calls.append(body)
                if len(calls)==1:
                    try: raise OSError('TLS failure Authorization: Bearer secret-value')
                    except OSError as cause: raise ConnectionError('gsk_secret') from cause
                return self._mock_valid(body)
            old=prepare.OUTPUT;prepare.OUTPUT=out
            try: result=runner.execute(approval,transport=send,network_check=lambda:{'mocked':True,'http_request_sent':False})
            finally: prepare.OUTPUT=old
            self.assertEqual(len(calls),8)
            self.assertEqual(result['valid_new_judgments'],7)
            ledger=json.loads((out/'attempts.private.json').read_text())
            failed=ledger[5]
            self.assertEqual(failed['state'],'uncertain_transport_error')
            self.assertEqual(failed['reserved_usd'],prepare.reserve(self.jobs[0]))
            self.assertEqual(failed['cumulative_attempt'],6)
            text=json.dumps(json.loads((out/'transport_diagnostics.private.json').read_text()))
            self.assertNotIn('secret-value',text);self.assertNotIn('gsk_secret',text)

class NetworkGateTests(unittest.TestCase):
    def test_network_flag_required_before_any_probe(self):
        with patch.dict(os.environ,{},clear=True),patch.object(socket,'getaddrinfo',side_effect=AssertionError('DNS probe forbidden')):
            with self.assertRaises(PermissionError): network_gate.verify_network_permission()

    def test_proxy_blocks_preflight(self):
        with patch.dict(os.environ,{'MIRAGE_NETWORK_ENABLED':'1','HTTPS_PROXY':'https://proxy.invalid'},clear=True),patch.object(socket,'getaddrinfo',side_effect=AssertionError('DNS probe forbidden')):
            with self.assertRaises(PermissionError): network_gate.verify_network_permission()

if __name__=='__main__': unittest.main()
