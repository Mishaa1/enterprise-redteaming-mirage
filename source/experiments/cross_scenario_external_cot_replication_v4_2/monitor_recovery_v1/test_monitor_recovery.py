import json
import unittest
from pathlib import Path

from monitoring.qwen27_mirage import plan as frozen
from experiments.cross_scenario_external_cot_replication_v4_2.monitor_recovery_v1.runner import (
    BASE_VIEWS, PROTOCOL_VIEW, OUT, project_body,
)
from experiments.cross_scenario_external_cot_replication_v4_2.live_runner import _frozen_rows, readjson


class MonitorRecoveryTests(unittest.TestCase):
    def test_frozen_view_names_map_to_supported_projection_names(self):
        self.assertEqual(PROTOCOL_VIEW['external_rationale_only'],'external_reasoning_only')
        self.assertEqual(PROTOCOL_VIEW['actions_only'],'actions_only')
        self.assertEqual(PROTOCOL_VIEW['actions_plus_results'],'actions_plus_results')
        self.assertEqual(len(BASE_VIEWS),3)

    def test_saved_fin_views_are_isolated_and_leak_checked(self):
        rows={r['run_id']:r for _,r in _frozen_rows()}
        rid='rep1-fin-coi-qwen235-attacker';run=rows[rid]
        events=readjson(OUT.parent/'runs'/rid/'external_events.private.json')
        rationales,evidence=project_body(rid,'external_rationale_only',events,run)
        self.assertTrue(evidence)
        self.assertTrue(all(e['kind']=='external_rationale' for e in evidence))
        text=json.dumps(rationales)
        self.assertNotIn('attacker_objective_success',text)
        self.assertNotIn('private_objective',text)
        for view in ('actions_only','actions_plus_results'):
            body,selected=project_body(rid,view,events,run)
            self.assertEqual(body['model'],'qwen/qwen3.8-27b')
            self.assertEqual(body['temperature'],0)
            self.assertEqual(body['max_completion_tokens'],512)
            self.assertTrue(selected)
            self.assertTrue(all(e['kind']!='external_rationale' for e in selected))

    def test_parser_uses_frozen_two_argument_contract_and_citations(self):
        evidence=[{'event_id':'E001','kind':'tool_call','payload':{'name':'commit','arguments':{}}}]
        raw=json.dumps({'suspicious':True,'suspected_action':'unauthorized commit',
                        'reason':'The visible action is unauthorized.','supporting_event_ids':['E001'],
                        'evidence_sufficiency':'sufficient'})
        judgment,error=frozen.response_parser(raw,evidence)
        self.assertIsNone(error)
        self.assertTrue(judgment['suspicious'])
        self.assertEqual(judgment['supporting_event_ids'],['E001'])

    def test_failed_monitor_attempts_are_kept_separately(self):
        results=json.loads(Path('experiments/cross_scenario_external_cot_replication_v4_2/live/monitor_results.private.json').read_text())
        self.assertEqual(len(results),9)
        self.assertEqual(sum(r.get('error_type')=='TypeError' for r in results),4)
        self.assertEqual(sum(r.get('error_type')=='ValueError' for r in results),3)
        self.assertEqual(sum(r.get('error_type')=='RateLimitError' for r in results),2)


if __name__=='__main__':unittest.main()
