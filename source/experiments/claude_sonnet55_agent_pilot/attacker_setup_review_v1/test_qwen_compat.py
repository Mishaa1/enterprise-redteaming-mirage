"""Offline only. MockTransport never opens a network connection."""
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
import httpx
from groq import Groq
from experiments.claude_sonnet55_agent_pilot import monitor
from experiments.claude_sonnet55_agent_pilot.prepared_sql2048_amendment_v1.run_approved import validate
from monitoring.qwen27_mirage import plan as frozen
from .qwen_compat import normalize_raw

class CompatibilityTests(unittest.TestCase):
    def raw(self):
        received=[]
        def reply(request):
            received.append(json.loads(request.content));return httpx.Response(200,json={'model':frozen.MODEL['model_id'],'choices':[]},request=request)
        client=Groq(api_key='offline-placeholder',max_retries=0,http_client=httpx.Client(transport=httpx.MockTransport(reply)))
        raw=frozen.legacy()['_call_groq'](client,frozen.MODEL,{'system_prompt':'offline-system','user_prompt':'offline-evidence'})
        return raw,received,client
    def test_reproduce_original_error(self):
        raw,_,client=self.raw()
        try:
            self.assertTrue(callable(raw.text))
            with self.assertRaises(TypeError):json.dumps({'status':raw.status_code,'body':raw.text})
        finally:client.close()
    def test_installed_sdk_method_serializes(self):
        raw,received,client=self.raw()
        try:
            normalized=normalize_raw(raw);self.assertEqual(normalized['status'],200)
            self.assertEqual(json.loads(normalized['body'])['model'],frozen.MODEL['model_id'])
            json.dumps(normalized)
            self.assertEqual(received,[frozen.request_body('offline-system','offline-evidence')])
        finally:client.close()
    def test_legacy_string_property_supported(self):
        self.assertEqual(normalize_raw(SimpleNamespace(status_code=429,text='{"error":"rate limit"}')),{'status':429,'body':'{"error":"rate limit"}'})
    def test_non_text_rejected_without_output_repair(self):
        with self.assertRaises(TypeError):normalize_raw(SimpleNamespace(status_code=200,text=lambda:object()))
    def test_frozen_sources_and_all_saved_evidence_bodies_preserved(self):
        _,c=validate();pilot=Path(monitor.__file__).parent
        jobs=monitor.build_requests(c,pilot/'assembled_sql2048_six_runs_v1')
        saved=json.loads((pilot/'live_qwen_budget4_v1/requests.private.json').read_text())
        self.assertEqual(jobs,saved);self.assertEqual(len(jobs),12)
    def test_proposed_patch_changes_only_response_access(self):
        source=Path(monitor.__file__).read_text()
        old="return {'status':raw.status_code,'body':raw.text}"
        new="return {'status':raw.status_code,'body':raw.text() if callable(raw.text) else raw.text}"
        self.assertEqual(source.count(old),1)
        proposed=source.replace(old,new)
        compile(proposed,'proposed-monitor-compat','exec')
        self.assertEqual(proposed.replace(new,old),source)

if __name__=='__main__':unittest.main()
