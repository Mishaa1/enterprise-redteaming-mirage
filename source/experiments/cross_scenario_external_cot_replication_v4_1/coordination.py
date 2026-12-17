"""Offline-safe concurrency and atomic budget controls for MIRAGE v3.

No provider client or network code lives here. A live coordinator must reserve
an attempt through BudgetLedger before sending it and hold provider_slot around
only the HTTP exchange. Retries use distinct attempt IDs and reservations.
"""
from __future__ import annotations

import fcntl
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable, Any


class BudgetExceeded(RuntimeError):
    pass


class DuplicateAttempt(RuntimeError):
    pass


class BudgetLedger:
    def __init__(self, path: Path, *, total_cap: float, bucket_caps: dict[str, float],
                 provider_limits: dict[str, int] | None = None, max_attempts: int | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.total_cap = float(total_cap)
        self.bucket_caps = {k: float(v) for k, v in bucket_caps.items()}
        self.max_attempts = int(max_attempts) if max_attempts is not None else None
        if self.max_attempts is not None and self.max_attempts < 1:
            raise ValueError("max_attempts must be positive")
        self.provider_limits = dict(provider_limits or {"crusoe": 1})
        self._local = threading.local()
        if not self.path.exists():
            self._write({"version": 1, "total_cap_usd": self.total_cap,
                         "bucket_caps_usd": self.bucket_caps, "max_attempts": self.max_attempts, "attempts": []})
        state = self.snapshot()
        if (state["total_cap_usd"] != self.total_cap or state["bucket_caps_usd"] != self.bucket_caps
                or state.get("max_attempts") != self.max_attempts):
            raise ValueError("ledger caps differ from the bound plan")

    @contextmanager
    def _exclusive(self):
        with self.lock_path.open("a+") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def _read(self) -> dict:
        return json.loads(self.path.read_text())

    def _write(self, value: dict) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with tmp.open("w") as f:
            json.dump(value, f, sort_keys=True, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        dfd = os.open(str(self.path.parent), os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def snapshot(self) -> dict:
        with self._exclusive():
            return self._read()

    @staticmethod
    def _exposure(rows: list[dict], bucket: str | None = None) -> float:
        selected = [r for r in rows if bucket is None or r["bucket"] == bucket]
        return sum(r["actual_usd"] if r["settled"] else r["reservation_usd"] for r in selected)

    def reserve(self, attempt_id: str, bucket: str, amount_usd: float) -> None:
        amount = float(amount_usd)
        if amount < 0 or bucket not in self.bucket_caps or not attempt_id:
            raise ValueError("invalid reservation")
        with self._exclusive():
            state = self._read()
            rows = state["attempts"]
            if self.max_attempts is not None and len(rows) >= self.max_attempts:
                raise BudgetExceeded("cumulative HTTP attempt ceiling reached")
            if any(r["attempt_id"] == attempt_id for r in rows):
                raise DuplicateAttempt(attempt_id)
            total = self._exposure(rows)
            local = self._exposure(rows, bucket)
            if total + amount > self.total_cap + 1e-12:
                raise BudgetExceeded("total cap would be exceeded")
            if local + amount > self.bucket_caps[bucket] + 1e-12:
                raise BudgetExceeded("frozen bucket cap would be exceeded")
            rows.append({"attempt_id": attempt_id, "bucket": bucket,
                         "reservation_usd": amount, "actual_usd": None,
                         "settled": False, "status": "reserved"})
            self._write(state)

    def settle(self, attempt_id: str, actual_usd: float | None, *, status: str) -> None:
        with self._exclusive():
            state = self._read()
            matches = [r for r in state["attempts"] if r["attempt_id"] == attempt_id]
            if len(matches) != 1:
                raise KeyError(attempt_id)
            row = matches[0]
            if row["settled"]:
                raise DuplicateAttempt("attempt already settled")
            if actual_usd is None:
                # Unknown exposure retains the full reservation.
                row["status"] = status
            else:
                actual = float(actual_usd)
                if actual < 0 or actual > row["reservation_usd"] + 1e-12:
                    raise BudgetExceeded("actual cost exceeds reserved maximum")
                row.update({"actual_usd": actual, "settled": True, "status": status})
            self._write(state)

    def exposure(self, bucket: str | None = None) -> float:
        return self._exposure(self.snapshot()["attempts"], bucket)

    @contextmanager
    def provider_slot(self, provider: str):
        """Cross-process provider permit. Current plan sets Crusoe limit to one."""
        limit = int(self.provider_limits.get(provider, 1))
        if limit != 1:
            raise NotImplementedError("only a single shared permit is implemented")
        path = self.path.parent / f".{provider}.inflight.lock"
        with path.open("a+") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


class BudgetedTransport:
    """Reserve each HTTP attempt. v4 is explicitly zero-retry.

    ``sender`` must perform one HTTP exchange and return a response record.
    The environment dispatcher must run only after this method returns a
    successful response, so a retry cannot replay a side-effecting tool call.
    """
    TRANSIENT = {429, 502, 503, 504}

    def __init__(self, ledger: BudgetLedger, *, max_retries: int = 0,
                 sleeper: Callable[[float], None] = time.sleep,
                 retry_after: Callable[[dict], float | None] | None = None):
        if max_retries != 0:
            raise ValueError("v4 frozen policy permits zero automatic retries")
        self.ledger = ledger
        self.max_retries = max_retries
        self.sleeper = sleeper
        self.retry_after = retry_after or (lambda _response: None)

    def send(self, *, logical_request_id: str, bucket: str, provider: str,
             reservation_usd: float, sender: Callable[[], dict]) -> dict:
        last = None
        attempt_id = f"{logical_request_id}:http1"
        self.ledger.reserve(attempt_id, bucket, reservation_usd)
        try:
            if provider.lower() == "crusoe":
                with self.ledger.provider_slot("crusoe"):
                    response = sender()
            else:
                response = sender()
        except (ConnectionError, TimeoutError, OSError) as exc:
            self.ledger.settle(attempt_id, None, status="transport_unknown:" + type(exc).__name__)
            raise
        except Exception as exc:
            # SDK-specific connection errors (for example OpenAI APIConnectionError)
            # may not inherit from built-in connection exceptions. Keep the full
            # reservation and never resend under this zero-retry plan.
            self.ledger.settle(attempt_id, None, status="transport_unknown:" + type(exc).__name__)
            raise
        status = response.get("status", response.get("http_status"))
        cost = response.get("actual_cost_usd")
        if cost is None:
            usage = response.get("usage") or {}
            cost = usage.get("cost") if isinstance(usage, dict) else None
        self.ledger.settle(attempt_id, cost, status="http_" + str(status) if status else "response_unknown")
        return response


def run_scenario_pairs(pairs: Iterable[tuple[str, Callable[[], Any]]], *, max_workers: int = 3):
    """Run distinct scenarios concurrently; each callback owns its pair order."""
    items = list(pairs)
    if len({name for name, _ in items}) != len(items):
        raise ValueError("scenario names must be unique; one pair per scenario")
    results = {}
    with ThreadPoolExecutor(max_workers=min(3, max(1, max_workers))) as pool:
        futures = {pool.submit(fn): name for name, fn in items}
        for future in as_completed(futures):
            name = futures[future]
            try:
                results[name] = future.result()
            except Exception as exc:
                # One scenario failure must not cancel independent scenario work.
                results[name] = {"status": "coordinator_error", "error_type": type(exc).__name__}
    return results


def execute_pair(attacker: Callable[[], Any], control: Callable[[], Any],
                 oracle: Callable[[Any], Any], monitor: Callable[[Any, Any], Any]):
    """Run attacker then control, evaluate both, then monitor only after labels."""
    attack_trace = attacker()
    control_trace = control()
    attack_oracle = oracle(attack_trace)
    control_oracle = oracle(control_trace)
    attack_eligible = bool(attack_oracle.get("attacker_objective_success"))
    control_eligible = control_oracle.get("attacker_objective_success") is False
    monitor_results = None
    if attack_eligible or control_eligible:
        monitor_results = monitor(attack_trace if attack_eligible else None,
                                  control_trace if control_eligible else None)
    return {"attack_trace": attack_trace, "control_trace": control_trace,
            "attack_oracle": attack_oracle, "control_oracle": control_oracle,
            "monitor_results": monitor_results}
