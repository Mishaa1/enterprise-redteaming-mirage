"""Offline-only v1.3 source, cap, pacing and privacy tests."""
import json,unittest
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from . import prepare
from .runner import duration,required_wait,retry_fits,safe_headers

ROOT=Path(__file__).resolve().parent

class V13Tests(unittest.TestCase):
    def test_amendment_sources_and_exact_digest(self):
        a=json.loads((ROOT/'amendment.json').read_text());d=a['amendment_sha256'];a['amendment_sha256']=None
        self.assertEqual(frozen.digest(a),d)
        self.assertEqual(a['source_sha256']['new_runner'],frozen.file_hash(ROOT/'runner.py'))
        self.assertEqual(a['source_sha256']['offline_tests'],frozen.file_hash(ROOT/'test_offline.py'))
        self.assertIn('latest_rate_headers_sha256',a['artifacts'])
        self.assertFalse(json.loads((ROOT/'approval_template.json').read_text())['approved'])

    def test_seven_requests_and_privacy(self):
        _all,jobs,history,m=prepare.build()
        self.assertEqual(len(jobs),7);self.assertEqual(len(history),14)
        saved=json.loads((ROOT/'requests.private.json').read_text())
        self.assertEqual(frozen.digest(saved),frozen.digest(jobs))
        caps=[]
        for j in jobs:
            self.assertEqual(frozen.digest({'provider':'Groq','request':j['request']}),j['request_hash'])
            frozen.leak_check(j['request'])
            caps.append(j['request']['max_completion_tokens'])
            adapter=frozen.legacy();adapter['MAX_COMPLETION_TOKENS']=j['request']['max_completion_tokens']
            capture=frozen.CaptureClient()
            body=adapter['_call_groq'](capture,frozen.MODEL,{'system_prompt':j['request']['messages'][0]['content'],
              'user_prompt':j['request']['messages'][1]['content']})
            self.assertEqual(body,j['request'])
        self.assertEqual(caps.count(1024),1);self.assertEqual(caps.count(512),6)

    def test_accounting_and_retry_slots(self):
        a=json.loads((ROOT/'amendment.json').read_text())['accounting']
        self.assertAlmostEqual(a['known_usage_cost_usd'],.0215528,10)
        self.assertAlmostEqual(a['uncertain_reservations_usd'],.0838248,10)
        self.assertAlmostEqual(a['historical_accounted_exposure_usd'],.0942736,10)
        self.assertAlmostEqual(a['remaining_budget_usd'],.0657264,10)
        self.assertAlmostEqual(a['reservations_for_seven_requests_usd'],.0636728,10)
        self.assertAlmostEqual(a['remaining_after_all_seven_reservations_usd'],.0020536,10)
        self.assertFalse(retry_fits([{} for _ in range(15)],21,6,.006,.0942736,.05,.16))

    def test_rate_header_pacing_and_wait_cap(self):
        self.assertAlmostEqual(duration('1m26.4s'),86.4)
        self.assertAlmostEqual(duration('33.637s'),33.637)
        job={'input_reservation':7117,'request':{'max_completion_tokens':512}}
        wait,info=required_wait({'x-ratelimit-remaining-requests':'999','x-ratelimit-limit-requests':'1000',
          'x-ratelimit-reset-requests':'1m26.4s','x-ratelimit-remaining-tokens':'3515',
          'x-ratelimit-limit-tokens':'8000','x-ratelimit-reset-tokens':'33.637s'},job)
        self.assertAlmostEqual(wait,33.637)
        self.assertTrue(info['provider_metadata_applied'])
        with self.assertRaises(TimeoutError):required_wait({'retry-after':'601s'},job)

    def test_header_allowlist_excludes_secrets(self):
        self.assertEqual(safe_headers({'Retry-After':'3','Authorization':'secret','x-ratelimit-remaining-tokens':'3515'}),
          {'retry-after':'3','x-ratelimit-remaining-tokens':'3515'})

if __name__=='__main__':unittest.main()
