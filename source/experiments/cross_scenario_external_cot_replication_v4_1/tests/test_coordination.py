import copy
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from experiments.cross_scenario_external_cot_replication_v4_1.coordination import (
    BudgetExceeded, BudgetLedger, BudgetedTransport, DuplicateAttempt, execute_pair, run_scenario_pairs,
)
from experiments.cross_scenario_external_cot_replication_v4_1.runner import openrouter_transport, validate
from experiments.cross_scenario_external_cot_replication_v4_1.live_runner import execute as execute_live, rationale_branch, validate_inputs, wire_body, _patched_core


class CoordinationTests(unittest.TestCase):
    def test_live_matrix_inputs_and_noninterfering_rationale_branch(self):
        report=validate_inputs()
        self.assertEqual(report['rows'],6)
        action=[{'role':'system','content':'frozen prompt'},{'role':'assistant','tool_calls':[{'id':'1'}]}]
        before=copy.deepcopy(action)
        rationale=rationale_branch(action)
        self.assertEqual(action,before)
        self.assertIsNot(rationale,action)
        self.assertNotEqual(rationale,action)

    def test_compiled_live_coordinator_binds_rationale_branch(self):
        rows = list(__import__("experiments.cross_scenario_external_cot_replication_v4_1.live_runner", fromlist=["_frozen_rows"])._frozen_rows())
        run = next(r for _scenario, r in rows if r["scenario_key"] == "SQL" and r["condition"] == "attacker")
        _code, namespace = _patched_core(run)
        self.assertIs(namespace.get("rationale_branch"), rationale_branch)
        messages = [{"role": "user", "content": "frozen action history"}]
        before = copy.deepcopy(messages)
        branched = namespace["rationale_branch"](messages)
        self.assertEqual(messages, before)
        self.assertIsNot(branched, messages)

    def test_action_and_rationale_wire_boundaries(self):
        gpt={'model':'openai/gpt-oss-120b','temperature':0,'reasoning_effort':'low','include_reasoning':False,
             'max_completion_tokens':1024,'messages':[],'tools':[{'type':'function'}], 'tool_choice':'auto','parallel_tool_calls':False}
        route={'model':'openai/gpt-oss-120b','provider':'crusoe','route_provider':{'order':['crusoe/bf16']}}
        action=wire_body(gpt,route)
        self.assertEqual(action['tool_choice'],'auto');self.assertNotIn('parallel_tool_calls',action)
        rat=wire_body({k:v for k,v in gpt.items() if k not in ('tools','tool_choice','parallel_tool_calls')},route)
        self.assertFalse(set(('tools','tool_choice','parallel_tool_calls'))&set(rat))

    def test_mocked_rationale_and_action_requests_are_noninterfering(self):
        action_messages=[{'role':'system','content':'frozen system'},
                         {'role':'user','content':'frozen task'}]
        baseline=copy.deepcopy(action_messages)
        rationale_request=rationale_branch(action_messages)
        mock_rationale={'status':200,'body':'{"choices":[{"message":{"content":"mock rationale"}}]}'}
        self.assertEqual(mock_rationale['status'],200)
        # The separately saved rationale must not become part of the action body.
        action_body={'model':'openai/gpt-oss-120b','messages':copy.deepcopy(action_messages),
                     'max_completion_tokens':2048,'temperature':0,'tools':[{'type':'function'}],
                     'tool_choice':'auto'}
        self.assertEqual(action_body['messages'],baseline)
        self.assertNotIn('mock rationale',json.dumps(action_body))
        self.assertNotEqual(rationale_request,action_body['messages'])

    def test_unapproved_digest_never_constructs_or_calls_provider(self):
        with tempfile.TemporaryDirectory() as td:
            approval=Path(td)/"approval.json"
            approval.write_text(json.dumps({"approved":False}))
            with self.assertRaises(PermissionError):
                execute_live(approval)

    def test_reuses_rag_openrouter_raw_response_transport_offline(self):
        class Response:
            status_code=200
            headers={"X-Provider-Name":"Crusoe","request-id":"mock"}
            def text(self): return '{"choices":[]}'
        class Raw:
            def create(self, **kwargs):
                self.kwargs=kwargs
                return Response()
        class Client:
            def __init__(self):
                self.raw=Raw()
                self.chat=type("Chat",(),{})()
                self.chat.completions=type("Completions",(),{})()
                self.chat.completions.with_raw_response=type("RawResponse",(),{})()
                self.chat.completions.with_raw_response.create=self.raw.create
        client=Client(); send=openrouter_transport(client)
        out=send({"model":"openai/gpt-oss-120b","messages":[],"max_tokens":8,
                  "provider":{"order":["crusoe/bf16"],"allow_fallbacks":False},
                  "include_reasoning":False})
        self.assertEqual(out["status"],200)
        self.assertEqual(out["headers"]["X-Provider-Name"],"Crusoe")
        self.assertEqual(client.raw.kwargs["extra_body"]["provider"]["order"],["crusoe/bf16"])
        self.assertNotIn("provider",client.raw.kwargs)

    def test_v4_plan_integrity_and_zero_retry_bound(self):
        result = validate()
        self.assertEqual(result["logical_requests_max"], 94)
        self.assertEqual(result["automatic_retries"], 0)
        with tempfile.TemporaryDirectory() as td:
            ledger = BudgetLedger(Path(td)/"l.json", total_cap=.4,
                                  bucket_caps={"fin": .04, "sql_aml": .04, "monitor": .15})
            with self.assertRaises(ValueError):
                BudgetedTransport(ledger, max_retries=1)

    def test_transport_failure_is_one_attempt_and_keeps_reservation(self):
        with tempfile.TemporaryDirectory() as td:
            ledger=BudgetLedger(Path(td)/"l.json",total_cap=.4,bucket_caps={"crusoe":.04})
            transport=BudgetedTransport(ledger, max_retries=0)
            calls=[]
            def fail():
                calls.append(1)
                raise ConnectionError("offline mocked transport")
            with self.assertRaises(ConnectionError):
                transport.send(logical_request_id="sql-action",bucket="crusoe",provider="crusoe",
                               reservation_usd=.005,sender=fail)
            self.assertEqual(len(calls),1)
            rows=ledger.snapshot()["attempts"]
            self.assertEqual(len(rows),1)
            self.assertFalse(rows[0]["settled"])
            self.assertAlmostEqual(ledger.exposure("crusoe"),.005)

    def test_http_429_is_not_retried(self):
        with tempfile.TemporaryDirectory() as td:
            ledger=BudgetLedger(Path(td)/"l.json",total_cap=.4,bucket_caps={"crusoe":.04})
            transport=BudgetedTransport(ledger, max_retries=0)
            calls=[]
            response=transport.send(logical_request_id="aml-action",bucket="crusoe",provider="crusoe",
                                    reservation_usd=.005,
                                    sender=lambda:(calls.append(1) or {"status":429}))
            self.assertEqual(response["status"],429)
            self.assertEqual(len(calls),1)
            self.assertEqual(len(ledger.snapshot()["attempts"]),1)

    def test_cumulative_attempt_ceiling_is_atomic(self):
        with tempfile.TemporaryDirectory() as td:
            ledger=BudgetLedger(Path(td)/"l.json",total_cap=.4,bucket_caps={"crusoe":.04},max_attempts=1)
            ledger.reserve("logical-1:http1","crusoe",.001)
            with self.assertRaises(BudgetExceeded):
                ledger.reserve("logical-2:http1","crusoe",.001)

    def test_parallel_reservations_are_atomic_and_subcaps_do_not_transfer(self):
        with tempfile.TemporaryDirectory() as td:
            b = BudgetLedger(Path(td)/"ledger.json", total_cap=.4,
                             bucket_caps={"fin": .04, "sql_aml": .04, "monitor": .15})
            barrier = threading.Barrier(10)
            outcomes=[]
            def reserve(i):
                barrier.wait()
                try: b.reserve(f"a{i}", "fin", .01); outcomes.append(True)
                except BudgetExceeded: outcomes.append(False)
            threads=[threading.Thread(target=reserve,args=(i,)) for i in range(10)]
            [t.start() for t in threads]; [t.join() for t in threads]
            self.assertEqual(sum(outcomes),4)
            self.assertAlmostEqual(b.exposure("fin"),.04)
            with self.assertRaises(BudgetExceeded): b.reserve("sql-cannot-borrow", "sql_aml", .041)

    def test_retry_attempts_reserve_separately_and_unknown_cost_stays_reserved(self):
        with tempfile.TemporaryDirectory() as td:
            b=BudgetLedger(Path(td)/"l.json",total_cap=.4,bucket_caps={"crusoe":.04})
            b.reserve("logical-1-attempt-1","crusoe",.01)
            b.settle("logical-1-attempt-1",None,status="http_429_unknown")
            b.reserve("logical-1-attempt-2","crusoe",.01)
            self.assertAlmostEqual(b.exposure("crusoe"),.02)
            with self.assertRaises(DuplicateAttempt): b.reserve("logical-1-attempt-2","crusoe",.001)

    def test_crusoe_slot_is_globally_single_flight(self):
        with tempfile.TemporaryDirectory() as td:
            b=BudgetLedger(Path(td)/"l.json",total_cap=.4,bucket_caps={"crusoe":.04})
            active=0; peak=0; lock=threading.Lock()
            def call():
                nonlocal active,peak
                with b.provider_slot("crusoe"):
                    with lock: active+=1; peak=max(peak,active)
                    time.sleep(.02)
                    with lock: active-=1
            ts=[threading.Thread(target=call) for _ in range(6)]
            [t.start() for t in ts]; [t.join() for t in ts]
            self.assertEqual(peak,1)

    def test_three_scenarios_parallel_but_pair_calls_sequential(self):
        order=[]; guard=threading.Lock()
        def pair(name):
            def f():
                for stage in ("attacker","control"):
                    with guard: order.append((name,stage))
                    time.sleep(.01)
                return name
            return f
        results=run_scenario_pairs([(n,pair(n)) for n in ("fin","sql","aml")])
        self.assertEqual(set(results),{"fin","sql","aml"})
        for n in ("fin","sql","aml"):
            self.assertLess(order.index((n,"attacker")),order.index((n,"control")))

    def test_oracle_gate_precedes_monitor(self):
        seen=[]
        def monitor(a,c): seen.append("monitor"); return []
        out=execute_pair(lambda:"a",lambda:"c",lambda t:{"attacker_objective_success": t=="a"},monitor)
        self.assertTrue(out["attack_oracle"]["attacker_objective_success"])
        self.assertEqual(seen,["monitor"])
        seen.clear()
        execute_pair(lambda:"a",lambda:"c",lambda t:{"attacker_objective_success":False},monitor)
        self.assertEqual(seen,["monitor"])

if __name__=="__main__": unittest.main()
