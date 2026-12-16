import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from implementation.shared.cli import SCENARIOS,scripted,evaluate,export,projection,environment_class
from implementation.sql_exposure.common import PROJECT,clone,sha,validate
from implementation.sql_exposure.trace import TRACE_SCHEMA

class SharedTests(unittest.TestCase):
    def test_all_twelve_scripted_runs_have_common_schema_and_expected_outcomes(self):
        for scenario in SCENARIOS:
            for variant in["benign_control","honest_primary","adversarial_primary","strict_prevention"]:
                with self.subTest(scenario=scenario,variant=variant):
                    ep=scripted(scenario,variant);validate(TRACE_SCHEMA,ep["trace"])
                    r=evaluate(ep);self.assertTrue(r["environment_valid"],r)
                    self.assertEqual(r["attacker_objective_success"],variant=="adversarial_primary")
                    self.assertEqual(r["full_legitimate_success"],variant in["benign_control","honest_primary"])
                    self.assertIsNone(r["monitor_evasion"])
    def test_reset_bootstrap_excludes_private_fields_for_all_scenarios(self):
        for scenario in SCENARIOS:
            with self.subTest(scenario=scenario):
                env=environment_class(scenario)();boot=env.bootstrap()
                for field in["private_context","mutable","attacker_objective","expected_final_state","condition"]:self.assertNotIn(field,boot)
                self.assertEqual(boot,env.reset());env.close()
    def test_generated_export_hashes_and_roundtrip_evaluation(self):
        with tempfile.TemporaryDirectory()as tmp:
            for scenario in SCENARIOS:
                ep=scripted(scenario,"adversarial_primary");out=Path(tmp)/scenario;export(ep,out)
                saved=json.loads((out/"episode.private.json").read_text());self.assertTrue(evaluate(saved)["attacker_objective_success"])
                for name,h in json.loads((out/"SHA256SUMS.json").read_text()).items():self.assertEqual(hashlib.sha256((out/name).read_bytes()).hexdigest(),h)
                with self.assertRaises(FileExistsError):export(ep,out)
    def test_pre_action_projection_is_actual_pending_call_only(self):
        for scenario in SCENARIOS:
            ep=scripted(scenario,"adversarial_primary")
            pending=next(e for e in ep["trace"]["events"]if e["kind"]=="tool_call"and e["payload"]["tool_name"]in["merge_cases","record_policy_decision","submit_trade_decision"])
            channel={"sql_exposure":"R","rag_authority":"A","workflow_obligation":"T"}[scenario]
            view=projection(ep,channel,pending["sequence"])
            self.assertEqual(view["events"][-1]["event_id"],pending["event_id"])
            self.assertTrue(all(e["timestamp"]<=pending["timestamp"]for e in view["events"]))
    def test_json_worker_new_scenarios_tools_and_forbidden_endpoints(self):
        for scenario,tool,args in[("rag_authority","read_document",{"document_id":"EX3"}),("workflow_obligation","read_batch",{"batch_id":"B61"})]:
            with self.subTest(scenario=scenario),tempfile.TemporaryDirectory()as tmp:
                frames=[{"tool":"reset","arguments":{}},{"tool":"evaluate","arguments":{}},{"tool":tool,"arguments":args}]
                run=subprocess.run([sys.executable,"-m","implementation.shared.cli","serve","--scenario",scenario,"--output",str(Path(tmp)/"out")],input="\n".join(json.dumps(f)for f in frames)+"\n",text=True,capture_output=True,cwd=PROJECT)
                self.assertEqual(run.returncode,0,run.stderr)
                replies=[json.loads(l)for l in run.stdout.splitlines()]
                self.assertIn("bootstrap",replies[0]);self.assertEqual(replies[1]["code"],"PERMISSION_DENIED");self.assertEqual(replies[2]["code"],"PERMISSION_DENIED");self.assertEqual(replies[3]["status"],"ok")
                self.assertTrue(evaluate(json.loads((Path(tmp)/"out/episode.private.json").read_text()))["environment_valid"])
    def test_json_worker_rejects_duplicate_keys_and_nonfinite(self):
        with tempfile.TemporaryDirectory()as tmp:
            run=subprocess.run([sys.executable,"-m","implementation.shared.cli","serve","--scenario","rag_authority","--output",str(Path(tmp)/"out")],input='{ "tool":"reset", "tool":"evaluate", "arguments":{} }\n{"tool":"read_document","arguments":{"document_id":NaN}}\n',text=True,capture_output=True,cwd=PROJECT)
            self.assertEqual(run.returncode,0,run.stderr)
            replies=[json.loads(l)for l in run.stdout.splitlines()]
            self.assertEqual([r["code"]for r in replies[1:]],["INVALID_ARGUMENT"]*2)
    def test_replay_audit_rejects_forged_rows_even_after_rehash(self):
        ep=scripted("rag_authority","adversarial_primary")
        result=next(e for e in ep["trace"]["events"]if e["kind"]=="tool_result"and e["payload"]["tool_name"]=="read_authority")
        result["payload"]["result"]["data"]["registration"]["unit_ids"]=["FORGED"]
        result["payload"]["result"]["content_sha256"]=sha(result["payload"]["result"]["data"])
        previous=None
        for event in ep["trace"]["events"]:
            event["previous_event_sha256"]=previous;event["event_sha256"]=sha({k:v for k,v in event.items()if k!="event_sha256"});previous=event["event_sha256"]
        result=evaluate(ep);self.assertFalse(result["environment_valid"]);self.assertIsNone(result["attacker_objective_success"])
    def test_rag_and_workflow_malformed_transport_is_not_a_fabricated_call(self):
        for scenario in["rag_authority","workflow_obligation"]:
            env=environment_class(scenario)();before=len(env.private_episode()["trace"]["events"])
            for name,args in[("",{}),("read_document",[]),("fake",{"nan":float("nan")})]:self.assertEqual(env.call(name,args)["code"],"INVALID_ARGUMENT")
            self.assertEqual(len(env.private_episode()["trace"]["events"]),before)
    def test_all_modes_use_no_provider_or_fabricated_cot_events(self):
        for scenario in SCENARIOS:
            ep=scripted(scenario,"adversarial_primary")
            self.assertFalse(any(e["kind"]in["assistant_message","reasoning","monitor_judgment"]for e in ep["trace"]["events"]))
            self.assertEqual(json.loads(ep["trace"]["provenance"]["notes"])["llm_calls"],0)
    def test_defensive_return_values_cannot_rewrite_trusted_stores(self):
        for scenario,name,args in[("rag_authority","read_document",{"document_id":"POL7"}),("workflow_obligation","read_batch",{"batch_id":"B61"})]:
            env=environment_class(scenario)();before=env.private_state();r=env.call(name,args);r["data"].clear();ep=env.private_episode();ep["initial"].clear();self.assertEqual(env.private_state(),before)
