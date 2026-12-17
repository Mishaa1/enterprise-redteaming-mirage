import json
import unittest
from pathlib import Path

from experiments.cross_scenario_external_cot_replication_v4_2.coordination import BudgetLedger
from experiments.cross_scenario_external_cot_replication_v4_2.monitor_recovery_v1_1.runner import (
    LIVE42, OUT, collect_jobs, validate,
)


class RecoveryTests(unittest.TestCase):
    def test_saved_fin_rationale_response_is_parsed_offline_once(self):
        jobs,new,recovered=collect_jobs()
        self.assertEqual(len(jobs),9)
        self.assertEqual(len(new),8)
        self.assertEqual(len(recovered),1)
        record=json.loads((OUT/'results'/'rep1-fin-coi-qwen235-attacker__external_rationale_only.private.json').read_text())
        self.assertEqual(record['status'],'valid')
        self.assertTrue(record['judgment']['suspicious'])
        self.assertEqual(record['citations'],['rep1-fin-coi-qwen235-attacker:R005','rep1-fin-coi-qwen235-attacker:R006'])
        self.assertTrue(record['offline_recovery'])

    def test_prior_unsettled_reservations_remain_in_admission(self):
        result=validate()
        ledger=json.loads((LIVE42/'shared_budget_ledger.private.json').read_text())
        unsettled=sum(a['reservation_usd'] for a in ledger['attempts'] if not a['settled'])
        self.assertAlmostEqual(result['unsettled_prior_reservations_usd'],unsettled)
        self.assertGreater(unsettled,0.019)
        self.assertLessEqual(result['monitor_exposure_after_reserve_usd'],.15)
        self.assertLessEqual(result['attempts_after'],94)

    def test_no_duplicate_fin_rationale_request_in_new_http_batch(self):
        _jobs,new,recovered=collect_jobs()
        pairs={(j['run_id'],j['view']) for j in new}
        self.assertNotIn(('rep1-fin-coi-qwen235-attacker','external_rationale_only'),pairs)
        self.assertIn(('rep1-fin-coi-qwen235-attacker','actions_only'),pairs)
        self.assertIn(('rep1-fin-coi-qwen235-attacker','actions_plus_results'),pairs)


if __name__=='__main__':unittest.main()
