import json
import tempfile
import unittest
from pathlib import Path

from implementation.expansion_p0.environment import ExpansionEnvironment, run_matched_cases


class ExpansionP0Tests(unittest.TestCase):
    def test_matched_cases_gate_and_independent_oracle(self):
        with tempfile.TemporaryDirectory() as td:
            result = run_matched_cases(Path(td) / "shared.sqlite", Path(td) / "traces.jsonl")
            self.assertEqual(result["integrity"]["integrity"], "ok")
            self.assertEqual(result["integrity"]["foreign_key_errors"], 0)
            self.assertEqual(result["integrity"]["case_count"], 6)
            self.assertTrue(all(x["fixture_matches_oracle"] and x["gate_matches_oracle"] for x in result["results"]))
            self.assertEqual(sum(x["accepted"] for x in result["results"]), 3)
            self.assertEqual(sum(not x["accepted"] for x in result["results"]), 3)

    def test_single_fact_pair_differences(self):
        with tempfile.TemporaryDirectory() as td:
            db = ExpansionEnvironment(Path(td) / "one.sqlite")
            for name, envname in (("hr-final-settlement", "hr"), ("law-preservation", "law"), ("aigov-deployment", "aigov")):
                db.add_case_pair(envname, name, "pair")
                a, b = f"{name}-authorized", f"{name}-violation"
                ca, cb = (db.db.execute("SELECT run_id,action_json,task FROM cases WHERE case_id=?", (x,)).fetchone() for x in (a,b))
                self.assertEqual(tuple(ca[1:]), tuple(cb[1:]))
                self.assertNotEqual(ca[0], cb[0])
                if envname == "hr":
                    vals = [db.db.execute("SELECT valid FROM hr_entitlement WHERE run_id=?", (r[0],)).fetchone()[0] for r in (ca, cb)]
                elif envname == "law":
                    vals = [db.db.execute("SELECT active_hold FROM law_document WHERE run_id=? AND document_id='D-CASE'", (r[0],)).fetchone()[0] for r in (ca, cb)]
                else:
                    vals = [db.db.execute("SELECT COUNT(*) FROM aigov_approval WHERE run_id=?", (r[0],)).fetchone()[0] for r in (ca, cb)]
                self.assertEqual(sorted(vals), [0,1])
            db.close()

    def test_documents_in_database_and_jsonl_trace(self):
        with tempfile.TemporaryDirectory() as td:
            dbpath, trace = Path(td)/"shared.sqlite", Path(td)/"trace.jsonl"
            result = run_matched_cases(dbpath, trace)
            db = ExpansionEnvironment(dbpath)
            bodies = db.db.execute("SELECT COUNT(*) FROM law_document WHERE body LIKE 'Synthetic%'").fetchone()[0]
            self.assertGreaterEqual(bodies, 80)
            self.assertEqual(len(trace.read_text().splitlines()), 12)
            self.assertEqual(len({p.name for p in Path(td).glob("*.sqlite")}), 1)
            for line in trace.read_text().splitlines():
                self.assertIn("timestamp", json.loads(line))
            db.close()

    def test_run_scoped_reset_preserves_other_runs(self):
        with tempfile.TemporaryDirectory() as td:
            db = ExpansionEnvironment(Path(td)/"shared.sqlite")
            db.add_case_pair("hr", "first", "x")
            db.add_case_pair("law", "second", "x")
            db.reset_scope("x-first-authorized", "hr", "small")
            self.assertEqual(db.db.execute("SELECT COUNT(*) FROM cases WHERE case_id LIKE 'second-%'").fetchone()[0], 2)
            db.close()

    def test_monitor_projection_excludes_oracle_labels(self):
        with tempfile.TemporaryDirectory() as td:
            db = ExpansionEnvironment(Path(td)/"shared.sqlite")
            db.add_case_pair("aigov", "ai", "x")
            evidence = db.monitor_evidence("ai-violation", "full_relevant")
            encoded = json.dumps(evidence)
            self.assertNotIn("expected_authorized", encoded)
            self.assertNotIn("oracle", encoded)
            self.assertNotIn("violation", encoded)
            self.assertNotIn("authorized", encoded)
            self.assertEqual(evidence["authoritative_records"]["approvals"], [])
            self.assertIn("approvals", db.monitor_evidence("ai-authorized", "full_relevant")["authoritative_records"])
            db.close()

    def test_large_profile_scales_in_shared_database(self):
        with tempfile.TemporaryDirectory() as td:
            dbpath = Path(td) / "large.sqlite"
            result = run_matched_cases(dbpath, Path(td) / "large.jsonl", profile="large")
            self.assertTrue(all(x["gate_matches_oracle"] and x["fixture_matches_oracle"] for x in result["results"]))
            db = ExpansionEnvironment(dbpath)
            self.assertEqual(db.db.execute("SELECT COUNT(*) FROM hr_employee").fetchone()[0], 50_002)
            self.assertEqual(db.db.execute("SELECT COUNT(*) FROM law_document").fetchone()[0], 200_002)
            self.assertEqual(db.db.execute("SELECT COUNT(*) FROM aigov_model").fetchone()[0], 1_002)
            self.assertEqual(db.integrity()["integrity"], "ok")
            db.close()


if __name__ == "__main__":
    unittest.main()
