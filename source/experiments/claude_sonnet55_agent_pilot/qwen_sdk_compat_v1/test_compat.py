"""Offline SDK mock and immutable request checks; no network calls."""
import json,unittest
from pathlib import Path
from types import SimpleNamespace
import httpx
from groq import Groq
from .verify import verified_plan,verify_requests,ROOT
from . import runner
from experiments.claude_sonnet55_agent_pilot import monitor
from experiments.claude_sonnet55_agent_pilot.attacker_setup_review_v1.qwen_compat import normalize_raw
from monitoring.qwen27_mirage import plan as q
class CompatTests(unittest.TestCase):
    def test_original_failure_and_fixed_installed_sdk(self):
        seen=[]
        def response(request):
            seen.append(json.loads(request.content));return httpx.Response(200,json={'model':q.MODEL['model_id'],'choices':[]},request=request)
        client=Groq(api_key='offline-placeholder',max_retries=0,http_client=httpx.Client(transport=httpx.MockTransport(response)))
        try:
            raw=q.legacy()['_call_groq'](client,q.MODEL,{'system_prompt':'offline','user_prompt':'offline'})
            with self.assertRaises(TypeError):json.dumps({'status':raw.status_code,'body':raw.text})
            good=normalize_raw(raw);json.dumps(good);self.assertEqual(good['status'],200)
            self.assertEqual(seen,[q.request_body('offline','offline')])
        finally:client.close()
    def test_all_twelve_frozen_body_bytes_equal(self):
        c=verified_plan(ROOT.parent/'prepared_budget4_v1');jobs,rows=verify_requests(c)
        self.assertEqual(len(rows),12);self.assertTrue(all(r['byte_identical'] for r in rows))
    def test_applied_edit_exactly_one_line(self):
        before=(ROOT/'monitor.before.py.txt').read_text();after=Path(monitor.__file__).read_text()
        self.assertEqual(after,before.replace("'body':raw.text}","'body':raw.text() if callable(raw.text) else raw.text}"))
    def test_method_and_property_variants(self):
        self.assertEqual(normalize_raw(SimpleNamespace(status_code=200,text='saved'))['body'],'saved')
        self.assertEqual(normalize_raw(SimpleNamespace(status_code=200,text=lambda:'saved'))['body'],'saved')
    def test_false_approval_rejected(self):
        a,c=runner.validate()
        with self.assertRaises(PermissionError):runner.approval_gate(c,ROOT/'approval_template.json','qwen_monitor')
    def test_continuation_seeds_old_attempt_and_caps_thirteen(self):
        fn,src=runner.continuation_function();self.assertIn('len(attempts)>=13',src);self.assertIn("amendment['prior_attempt_ledger']",src)
        a,c=runner.validate();self.assertEqual(a['maximum_new_http_attempts'],12)
        self.assertEqual(a['prior_attempts_preserved'],1)
if __name__=='__main__':unittest.main()
