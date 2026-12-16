import tempfile
import threading
import time
import unittest
from pathlib import Path

from experiments.cross_scenario_external_cot_replication_v3.coordination import (
    BudgetExceeded, BudgetLedger, BudgetedTransport, DuplicateAttempt, execute_pair, run_scenario_pairs,
)


class CoordinationTests(unittest.TestCase):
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
