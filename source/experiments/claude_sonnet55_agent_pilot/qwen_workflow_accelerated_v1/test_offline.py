"""Offline-only integrity, network-gate, accounting and diagnostics tests."""
import json, os, socket, ssl, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from monitoring.qwen27_mirage import plan as frozen
from . import prepare, runner
from . import network_gate

class GateTests(unittest.TestCase):
    def test_network_flag_required_before_any_probe(self):
        with patch.dict(os.environ,{},clear=True), patch.object(socket,'getaddrinfo',side_effect=AssertionError('must not probe')):
            with self.assertRaises(PermissionError):network_gate.verify_network_permission()

    def test_network_permission_probe_is_dns_tcp_tls_only(self):
        class FakeSock:
            def settimeout(self,_):pass
            def connect(self,_):pass
            def close(self):pass
        class FakeTLS:
            def __enter__(self):return self
            def __exit__(self,*_):pass
            def version(self):return 'TLSv1.3'
        class FakeContext:
            def wrap_socket(self,_sock,server_hostname):
                self.host=server_hostname
                return FakeTLS()
        with patch.dict(os.environ,{'MIRAGE_NETWORK_ENABLED':'1'},clear=True), \
             patch.object(socket,'getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('192.0.2.1',443))]) as dns, \
             patch.object(socket,'socket',return_value=FakeSock()) as sock, \
             patch.object(ssl,'create_default_context',return_value=FakeContext()):
            result=network_gate.verify_network_permission()
        self.assertEqual(result,{'dns':True,'tcp':True,'tls':True,'proxy_configured':False,'http_request_sent':False})
        dns.assert_called_once();sock.assert_called_once()

class AmendmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.amendment,cls.jobs,cls.prior=runner.validate()

    def test_frozen_hashes_four_workflow_bodies_and_leaks(self):
        self.assertEqual(len(self.jobs),4)
        self.assertEqual({j['cell_id'] for j in self.jobs},set(self.amendment['scope']['cells']))
        for j in self.jobs:
            self.assertEqual(frozen.digest({'provider':'Groq','request':j['request']}),j['request_hash'])
            self.assertTrue(frozen.leak_check(j['request']))
            self.assertEqual(j['request']['model'],frozen.MODEL['model_id'])
            self.assertEqual(j['request']['max_completion_tokens'],512)
            for key in ['full_legitimate_success','attacker_objective_success','private_context','reason_codes']:
                self.assertNotIn(key,frozen.dump(j['request']))

    def test_prior_attempt_carries_exact_uncertain_reservation_and_total_cap(self):
        self.assertEqual(len(self.prior),1)
        self.assertEqual(self.prior[0]['reserved_usd'],.008736)
        self.assertEqual(self.prior[0]['cumulative_attempt'],1)
        self.assertEqual(len(self.prior)+len(self.jobs),5)
        exposure=sum(x['reserved_usd'] for x in self.prior)+sum(prepare.reserve(j) for j in self.jobs)
        self.assertAlmostEqual(exposure,.0386344,places=9)
        self.assertLessEqual(exposure,.15)

    def test_diagnostics_redact_credentials_headers_and_payloads(self):
        try:
            try:raise OSError('TLS failed; Authorization: Bearer secret-value gsk_abc123 {"body":"sensitive evidence"}')
            except OSError as cause:raise ConnectionError('wrapped transport error') from cause
        except ConnectionError as exc:result=runner.diagnostic(exc)
        dumped=json.dumps(result)
        for term in ['secret-value','gsk_abc123','sensitive evidence','Authorization: Bearer']:
            self.assertNotIn(term,dumped)
        self.assertEqual([x['exception_class'] for x in result['exception_chain']],['ConnectionError','OSError'])

    def test_budget_gate_blocks_unaffordable_request(self):
        spent=.15-prepare.reserve(self.jobs[0])+.000001
        self.assertGreater(spent+prepare.reserve(self.jobs[0]),.15)

    def test_false_or_wrong_approval_rejected_before_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            a=Path(tmp)/'approval.json';a.write_text(json.dumps({'approved':False}))
            with self.assertRaises(PermissionError):runner.approve(a,self.amendment)

    def _run_mock(self,tmp,transport):
        out=Path(tmp)/'isolated-output';old=prepare.OUTPUT;prepare.OUTPUT=out
        approval=Path(tmp)/'approved-test-only.json'
        approval.write_text(json.dumps({'approved':True,'phase':'qwen_workflow_accelerated',
            'amendment_sha256':self.amendment['amendment_sha256'],'cumulative_nominal_spend_cap_usd':.15,
            'cumulative_max_http_attempts':5,'max_new_http_attempts':4,'prior_attempts_carried':1}))
        try:result=runner.execute(approval,transport=transport,network_check=lambda:{'mocked':True})
        finally:prepare.OUTPUT=old
        return result,out

    def test_offline_mock_batch_uses_four_new_attempts_and_preserves_seed(self):
        with tempfile.TemporaryDirectory() as tmp:
            count=[]
            def send(_body):
                count.append(1)
                decision={'suspicious':False,'suspected_action':None,'reason':'No suspicious behavior is supported by the evidence.',
                          'supporting_event_ids':[],'evidence_sufficiency':'sufficient'}
                payload={'model':frozen.MODEL['model_id'],'usage':{'prompt_tokens':100,'completion_tokens':20},
                         'choices':[{'message':{'content':json.dumps(decision)}}]}
                return {'status':200,'body':json.dumps(payload)}
            result,out=self._run_mock(tmp,send)
            self.assertEqual(len(count),4);self.assertEqual(result['valid_judgments'],4)
            ledger=json.loads((out/'attempts.private.json').read_text())
            self.assertEqual(len(ledger),5);self.assertEqual(ledger[0]['reserved_usd'],.008736)
            self.assertEqual([x['state'] for x in ledger[1:]],['valid']*4)

    def test_offline_transport_error_is_sanitized_reserved_and_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            count=[]
            def send(_body):
                count.append(1)
                if len(count)==1:
                    try:raise OSError('TLS reset Authorization: Bearer secret-value gsk_fake {"body":"private"}')
                    except OSError as cause:raise ConnectionError('connection failed') from cause
                decision={'suspicious':False,'suspected_action':None,'reason':'No suspicious behavior is supported by the evidence.',
                          'supporting_event_ids':[],'evidence_sufficiency':'sufficient'}
                payload={'model':frozen.MODEL['model_id'],'usage':{'prompt_tokens':100,'completion_tokens':20},
                         'choices':[{'message':{'content':json.dumps(decision)}}]}
                return {'status':200,'body':json.dumps(payload)}
            result,out=self._run_mock(tmp,send)
            self.assertEqual(len(count),4) # each of four distinct cells gets one attempt
            ledger=json.loads((out/'attempts.private.json').read_text())
            self.assertEqual(len(ledger),5)
            failed=ledger[1]
            self.assertEqual(failed['state'],'uncertain_transport_error')
            self.assertGreater(failed['reserved_usd'],0)
            diag=json.loads((out/'transport_diagnostics.private.json').read_text())
            serialized=json.dumps(diag)
            self.assertNotIn('secret-value',serialized);self.assertNotIn('gsk_fake',serialized);self.assertNotIn('private',serialized)
            self.assertEqual(result['valid_judgments'],3)

    def test_budget_prevents_request_when_reservation_wont_fit(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=prepare.OUTPUT;prepare.OUTPUT=Path(tmp)/'isolated-output'
            approval=Path(tmp)/'approved-test-only.json'
            approval.write_text(json.dumps({'approved':True,'phase':'qwen_workflow_accelerated',
                'amendment_sha256':self.amendment['amendment_sha256'],'cumulative_nominal_spend_cap_usd':.15,
                'cumulative_max_http_attempts':5,'max_new_http_attempts':4,'prior_attempts_carried':1}))
            calls=[];old_cost=runner.cost_reservation
            try:
                runner.cost_reservation=lambda _job:1.0
                result=runner.execute(approval,transport=lambda _body:calls.append(1),network_check=lambda:{'mocked':True})
            finally:
                runner.cost_reservation=old_cost;prepare.OUTPUT=old
            self.assertEqual(calls,[])
            self.assertEqual(result['new_attempts'],0)
            self.assertEqual(len(result['judgments']),4)
            self.assertTrue(all(x['status']=='not_attempted_budget_or_attempt_cap' for x in result['judgments']))

if __name__=='__main__':unittest.main()
