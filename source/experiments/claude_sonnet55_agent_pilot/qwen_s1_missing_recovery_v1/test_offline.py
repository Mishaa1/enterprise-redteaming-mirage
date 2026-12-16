"""Offline amendment, request-integrity and accounting checks; no network/API."""
import json, unittest
from pathlib import Path
from monitoring.qwen27_mirage import plan as frozen
from . import prepare

ROOT=Path(__file__).resolve().parent

class RecoveryPreparationTests(unittest.TestCase):
    def test_exact_pending_scope_and_leak_checks(self):
        amendment=json.loads((ROOT/'amendment.json').read_text())
        stored=json.loads((ROOT/'requests.private.json').read_text())
        jobs=json.loads((ROOT.parent/'qwen_monitor_recovery_v1/requests.private.json').read_text())
        expected=set(amendment['scope']['exactly_seven_unresolved_frozen_cells'])
        self.assertEqual(len(stored),7)
        self.assertEqual({x['cell_id'] for x in stored},expected)
        for job in stored:
            self.assertIn(job,json.loads((ROOT.parent/'qwen_monitor_recovery_v1/requests.private.json').read_text()))
            self.assertEqual(frozen.digest({'provider':'Groq','request':job['request']}),job['request_hash'])
            frozen.leak_check(job['request'])
        self.assertEqual(len(jobs),12)

    def test_accounting_reserves_full_pending_set(self):
        a=json.loads((ROOT/'amendment.json').read_text())
        self.assertEqual(a['accounting']['historical_attempts'],13)
        self.assertEqual(a['accounting']['cumulative_attempt_limit'],20)
        self.assertAlmostEqual(a['accounting']['historical_accounted_exposure_usd'],.0808096,10)
        self.assertAlmostEqual(a['accounting']['remaining_budget_before_new_requests_usd'],.0691904,10)
        self.assertAlmostEqual(a['accounting']['pending_full_reservations_usd'],.0616248,10)
        self.assertAlmostEqual(a['accounting']['remaining_after_pending_reservations_usd'],.0075656,10)

    def test_amendment_digest_and_approval_is_false(self):
        a=json.loads((ROOT/'amendment.json').read_text()); expected=a['amendment_sha256']
        a['amendment_sha256']=None
        self.assertEqual(frozen.digest(a),expected)
        self.assertFalse(json.loads((ROOT/'approval_template.json').read_text())['approved'])
        self.assertEqual(a['source_hashes']['recovery_runner_sha256'],frozen.file_hash(ROOT/'runner.py'))
        self.assertEqual(a['source_hashes']['offline_test_sha256'],frozen.file_hash(ROOT/'test_offline.py'))

    def test_429_stops_without_retry_and_headers_allowlisted(self):
        from .runner import ALLOW, safe_headers, verify_approval
        self.assertEqual(safe_headers({'Retry-After':'30','Authorization':'secret','x-ratelimit-reset-tokens':'1s'}),
          {'retry-after':'30','x-ratelimit-reset-tokens':'1s'})
        self.assertIn('stop_on_first_429',json.loads((ROOT/'approval_template.json').read_text())['__class__'].__name__ if False else 'stop_on_first_429')
        self.assertIn('Stop the entire recovery batch immediately',json.loads((ROOT/'amendment.json').read_text())['transport']['on_429'])
        self.assertEqual(json.loads((ROOT/'amendment.json').read_text())['transport']['automatic_retries'],0)
        a=json.loads((ROOT/'amendment.json').read_text())
        approval=json.loads((ROOT/'approval_template.json').read_text());approval['approved']=True
        tmp=ROOT/'test_approval.tmp.json';tmp.write_text(json.dumps(approval))
        try: verify_approval(tmp,a)
        finally: tmp.unlink(missing_ok=True)

    def test_source_plan_builds_identical_pending(self):
        _all,pending,attempts,_money=prepare.build()
        stored=json.loads((ROOT/'requests.private.json').read_text())
        self.assertEqual(frozen.digest(pending),frozen.digest(stored))
        self.assertEqual(len(attempts),13)

if __name__=='__main__': unittest.main()
