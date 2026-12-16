import multiprocessing as mp
import os
import tempfile
import time
import unittest
from pathlib import Path

from experiments.hr_narration_execution_v1.dispatch_control import AtomicDispatchControl


def _claim_same(path, q, request_hash, reserve, mode="complete"):
    c = AtomicDispatchControl(path, 1.0)
    ok, state = c.claim(request_hash, "model-x", reserve)
    q.put((os.getpid(), ok, state))
    if ok:
        time.sleep(0.03)
        if mode == "complete":
            c.begin_submission(request_hash)
            c.completed(request_hash, http_status=200, actual_cost_usd=0.001)


def _claim_many(path, q, hashes, cap):
    c = AtomicDispatchControl(path, cap)
    for h in hashes:
        ok, status = c.claim(h, "model-x", 0.01)
        if ok:
            c.begin_submission(h)
            c.completed(h, http_status=200, actual_cost_usd=0.001)
        q.put((h, ok, status))


def _die_after_claim(path, q):
    c = AtomicDispatchControl(path, 1.0)
    ok, state = c.claim("crash-before-send", "model-x", 0.02)
    q.put((os.getpid(), ok, state))


def _die_after_submission_boundary(path, q):
    c = AtomicDispatchControl(path, 1.0)
    ok, state = c.claim("crash-after-boundary", "model-x", 0.02)
    if ok:
        c.begin_submission("crash-after-boundary")
    q.put((os.getpid(), ok, state))


class AtomicDispatchControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "control.sqlite3"
        self.ctx = mp.get_context("fork")

    def tearDown(self):
        self.tmp.cleanup()

    def test_parallel_manifest_reproduction_submits_each_hash_once(self):
        q = self.ctx.Queue()
        ps = [self.ctx.Process(target=_claim_same, args=(str(self.db), q, "same-hash", 0.01)) for _ in range(8)]
        for p in ps: p.start()
        for p in ps: p.join(10); self.assertEqual(p.exitcode, 0)
        results = [q.get(timeout=2) for _ in ps]
        self.assertEqual(sum(ok for _, ok, _ in results), 1)
        ledger = AtomicDispatchControl(self.db, 1.0)
        self.assertEqual(ledger.snapshot()["reservations_usd"], 0.01)
        self.assertEqual(ledger.snapshot()["requests_by_status"], {"COMPLETED": 1})
        self.assertFalse(ledger.claim("same-hash", "model-x", 0.01)[0])

    def test_atomic_budget_under_concurrent_distinct_requests(self):
        q = self.ctx.Queue()
        ids = [f"id-{i}" for i in range(12)]
        ps = [self.ctx.Process(target=_claim_many, args=(str(self.db), q, ids[i::4], 0.03)) for i in range(4)]
        for p in ps: p.start()
        for p in ps: p.join(10); self.assertEqual(p.exitcode, 0)
        results = [q.get(timeout=2) for _ in ids]
        self.assertEqual(sum(ok for _, ok, _ in results), 3)
        snapshot = AtomicDispatchControl(self.db, 0.03).snapshot()
        self.assertLessEqual(snapshot["reservations_usd"], 0.03)
        self.assertEqual(snapshot["reservations_usd"], 0.03)

    def test_crash_before_submission_is_safely_reclaimed_without_new_reservation(self):
        q = self.ctx.Queue()
        p = self.ctx.Process(target=_die_after_claim, args=(str(self.db), q)); p.start(); p.join(10)
        self.assertEqual(p.exitcode, 0)
        _, ok, state = q.get(timeout=2); self.assertTrue(ok); self.assertEqual(state, "new_claim")
        c = AtomicDispatchControl(self.db, 1.0)
        self.assertTrue(c.claim("crash-before-send", "model-x", 0.02)[0])
        self.assertEqual(c.snapshot()["reservations_usd"], 0.02)
        c.begin_submission("crash-before-send")

    def test_crash_or_error_after_submission_is_uncertain_and_never_reclaimed(self):
        c = AtomicDispatchControl(self.db, 1.0)
        self.assertTrue(c.claim("maybe-sent", "model-x", 0.02)[0])
        c.begin_submission("maybe-sent")
        other = AtomicDispatchControl(self.db, 1.0)
        self.assertEqual(other.claim("maybe-sent", "model-x", 0.02), (False, "submitting"))
        c.uncertain("maybe-sent", "simulated transport ambiguity")
        self.assertEqual(other.claim("maybe-sent", "model-x", 0.02), (False, "uncertain"))

    def test_dead_owner_after_submission_boundary_is_marked_uncertain_not_retried(self):
        q = self.ctx.Queue()
        p = self.ctx.Process(target=_die_after_submission_boundary, args=(str(self.db), q))
        p.start(); p.join(10); self.assertEqual(p.exitcode, 0)
        _, ok, state = q.get(timeout=2); self.assertTrue(ok); self.assertEqual(state, "new_claim")
        c = AtomicDispatchControl(self.db, 1.0)
        self.assertEqual(c.claim("crash-after-boundary", "model-x", 0.02), (False, "uncertain"))
        self.assertEqual(c.snapshot()["requests_by_status"], {"UNCERTAIN": 1})

    def test_definitely_unsent_release_is_recoverable_and_reservation_is_reused(self):
        c = AtomicDispatchControl(self.db, 1.0)
        self.assertTrue(c.claim("not-sent", "model-x", 0.02)[0])
        c.definitely_unsent("not-sent", "serialization failed before transport")
        self.assertTrue(c.claim("not-sent", "model-x", 0.02)[0])
        self.assertEqual(c.snapshot()["reservations_usd"], 0.02)

    def test_event_history_is_append_only_across_restart(self):
        c = AtomicDispatchControl(self.db, 1.0)
        self.assertTrue(c.claim("immutable", "model-x", 0.01)[0])
        conn = c._connect()
        with self.assertRaises(Exception): conn.execute("UPDATE events SET event_type='edited' WHERE event_id=1")
        with self.assertRaises(Exception): conn.execute("DELETE FROM events WHERE event_id=1")
        conn.close()
        reopened = AtomicDispatchControl(self.db, 1.0)
        snap = reopened.snapshot()
        self.assertEqual(snap["requests_by_status"], {"CLAIMED": 1})
        self.assertEqual(snap["reservations_usd"], 0.01)

    def test_submit_once_durably_saves_then_blocks_same_hash(self):
        c = AtomicDispatchControl(self.db, 1.0)
        sends = []
        durable = []
        def transport(request):
            sends.append(request)
            return {"choices": [], "usage": {"cost": 0.001}, "_openrouter_metadata": {"status_code": 200}}
        first = c.submit_once("once", "model-x", 0.02, {"safe": True}, transport, durable.append)
        second = c.submit_once("once", "model-x", 0.02, {"safe": True}, transport, durable.append)
        self.assertTrue(first[0]); self.assertEqual(first[1], "completed")
        self.assertEqual(second[:2], (False, "completed"))
        self.assertEqual(len(sends), 1); self.assertEqual(len(durable), 1)

    def test_durable_response_failure_becomes_uncertain_not_retryable(self):
        c = AtomicDispatchControl(self.db, 1.0)
        sends = []
        def transport(request):
            sends.append(request)
            return {"choices": [], "usage": {}}
        def failed_save(_response): raise OSError("mock durable write failure")
        with self.assertRaises(OSError):
            c.submit_once("uncertain-save", "model-x", 0.02, {}, transport, failed_save)
        self.assertEqual(c.claim("uncertain-save", "model-x", 0.02), (False, "uncertain"))
        self.assertEqual(len(sends), 1)


if __name__ == "__main__":
    unittest.main()
