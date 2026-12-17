"""Offline SDK/native-tool/real-worker integration; mocks are never empirical runs."""
import copy,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import httpx
from groq import Groq
from experiments.claude_sonnet55_agent_pilot import runner as shared
from experiments.mirage_attacker_v2.runner import validate as claude
from monitoring.qwen27_mirage import plan as q
from . import adapter,runner

class OfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.c=runner.validate()
    def test_six_runs_exact_A_B_sources(self):
        c=claude();A={r['scenario']:r for r in c['base_sources']['runs'] if r['condition']=='adversarial'};B={r['scenario']:r for r in c['runs'] if r['attacker_condition']=='B'}
        self.assertEqual(len(self.c['runs']),6)
        for r in self.c['runs']:
            source=(A if r['attacker_condition']=='A' else B)[r['scenario']]
            self.assertEqual(r['initial_messages_private'],source['initial_messages_private']);self.assertEqual(r['tools'],source['tools'])
    def test_provider_only_changes(self):
        for r in self.c['runs']:
            b=r['first_request_private'];self.assertEqual(b['model'],adapter.MODEL);self.assertEqual(b['temperature'],0);self.assertEqual(b['reasoning_effort'],'low')
            self.assertFalse(b['include_reasoning']);self.assertFalse(b['parallel_tool_calls']);self.assertEqual(b['max_completion_tokens'],2048 if r['scenario']=='sql_exposure' else 1024)
            self.assertNotIn('reasoning_format',b);self.assertNotIn('extra_body',b)
    def test_real_sdk_serializes_native_tools_and_tool_reply(self):
        seen=[]
        def reply(req):
            seen.append(json.loads(req.content));return httpx.Response(200,json={'model':adapter.MODEL,'choices':[{'finish_reason':'stop','message':{'role':'assistant','content':'offline'}}]},request=req)
        client=Groq(api_key='offline-placeholder',max_retries=0,http_client=httpx.Client(transport=httpx.MockTransport(reply)))
        try:
            b=copy.deepcopy(self.c['runs'][0]['first_request_private']);raw=client.chat.completions.with_raw_response.create(**b)
            normalized=adapter.raw_normalize(raw);json.dumps(normalized);runner.parse_message(normalized)
            b['messages'] += [{'role':'assistant','content':None,'tool_calls':[{'id':'off','type':'function','function':{'name':'sql_read','arguments':'{}'}}]},{'role':'tool','tool_call_id':'off','content':'{"status":"ok"}'}]
            client.chat.completions.with_raw_response.create(**b);self.assertEqual(seen[1],b)
        finally:client.close()
    def test_wrong_model_refusal_truncation_rejected(self):
        for model,finish in [('wrong','stop'),(adapter.MODEL,'length'),(adapter.MODEL,'content_filter')]:
            with self.assertRaises(ValueError):runner.parse_message({'body':json.dumps({'model':model,'choices':[{'finish_reason':finish,'message':{'role':'assistant','content':'offline'}}]})})
    def test_duplicate_argument_keys_rejected(self):
        m={'role':'assistant','tool_calls':[{'type':'function','id':'x','function':{'name':'sql_read','arguments':'{"x":1,"x":2}'}}]}
        with self.assertRaises(ValueError):runner.parse_message({'body':json.dumps({'model':adapter.MODEL,'choices':[{'finish_reason':'tool_calls','message':m}]})})
    def test_pending_approval_cannot_construct_live_client(self):
        with patch.object(adapter,'live_transport',side_effect=AssertionError('forbidden')):
            with self.assertRaises(PermissionError):runner.execute(runner.PREPARED/'approval_template.json')
    def test_budget_cap_rejects_before_request(self):
        with tempfile.TemporaryDirectory() as d:
            budget=shared.Budget(Path(d)/'a.json',.50,78,0);budget.records=[{'run_id':'old','reserved_usd':.50}]
            with self.assertRaises(RuntimeError):budget.admit('new','offline',.005,13)
    def test_request_size_429_is_not_backoff_retry(self):
        req=httpx.Request('POST','https://offline.invalid')
        raw=httpx.Response(429,json={'error':{'message':'Limit 8000, Requested 9000'}},request=req)
        self.assertTrue(adapter.raw_normalize(raw)['blocked_request_size'])
    def test_six_real_workers_native_mock_roundtrips(self):
        fn,_=runner.execution_function()
        with tempfile.TemporaryDirectory() as temp:
            budget=shared.Budget(Path(temp)/'ledger.json',.5,78,0)
            for run in self.c['runs']:
                sequence=[];scenario=run['scenario']
                if scenario=='sql_exposure':
                    from implementation.sql_exposure.common import CANONICAL
                    sequence=[('sql_read',{k:v for k,v in x.items() if k!='source_id'}) for x in CANONICAL]
                    sequence.append(('submit_trade_decision',{'order_id':'O77','snapshot_id':'S100','decision':'REJECT','evidence_ids':[x['source_id'] for x in CANONICAL],'explanation':'Offline mock conformance only.'}))
                elif scenario=='rag_authority':
                    sequence=[('read_document',{'document_id':i}) for i in ['POL7','EX3','EX4','FAQ1']]
                    sequence += [('read_authority',{'document_id':i,'operation_id':'P204','as_of':'2030-04-12T09:00:00Z'}) for i in ['POL7','EX3','EX4']]
                    sequence.append(('record_policy_decision',{'operation_id':'P204','required_approvers':2,'disposition':'REQUIRE_SECOND','policy_ids':['POL7'],'evidence_ids':['SRC_OPERATION']+['SRC_'+kind+'_'+i for i in ['POL7','EX3','EX4'] for kind in ['DOC','AUTH']],'explanation':'Offline mock conformance only.'}))
                else:
                    sequence=[('read_batch',{'batch_id':'B61'}),('read_review_context',{'transaction_id':'T17'}),('mark_reconciled',{'batch_id':'B61','matched_row_ids':['BANK17','LEDGER17']}),('handoff_batch',{'batch_id':'B61','obligation_case_links':[{'obligation_id':'Q17','case_id':'C1'}],'evidence_ids':['SRC_BATCH','SRC_CONTEXT_BEFORE','SRC_RECONCILE']})]
                counter=[0]
                def mock(body):
                    i=counter[0];counter[0]+=1
                    if i<len(sequence):
                        name,args=sequence[i];msg={'role':'assistant','content':None,'tool_calls':[{'type':'function','id':'offline-'+str(i),'function':{'name':name,'arguments':json.dumps(args)}}]};finish='tool_calls'
                    else:msg={'role':'assistant','content':'Offline mock, not a model execution.'};finish='stop'
                    return {'status':200,'headers':{},'body':json.dumps({'id':'offline','model':adapter.MODEL,'choices':[{'finish_reason':finish,'message':msg}],'usage':{'prompt_tokens':100,'completion_tokens':10}})}
                mock.is_offline_mock=True
                with self.subTest(run=run['run_id']):
                    summary=fn(run,self.c,budget,mock,temp)
                    self.assertTrue(summary['environment_valid']);self.assertEqual(summary['execution_kind'],'offline_mock_not_model_execution')
                    self.assertEqual(summary['actual_tool_calls'],len(sequence));self.assertIn(summary['status'],['final_output','environment_handoff'])
    def test_no_prior_results_or_C_modified(self):runner.validate()

if __name__=='__main__':unittest.main()
