"""Versioned lower-budget gate for the frozen MIRAGE-FIN model plans.

This layer preserves the v3 plans and base coordinator. It adds stricter
per-model and combined admission limits and blocks Qwen resumption after the
frozen plan's stop-on-429 condition. No provider client is created here.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import coordinator as base

ROOT = Path(__file__).parent
AMENDMENT_ROOT = ROOT / "gate_amendment_v2"
AMENDMENT_FILE = AMENDMENT_ROOT / "amendment.private.json"
APPROVALS = AMENDMENT_ROOT / "approval_requests"
LEDGER = AMENDMENT_ROOT / "combined_attempts.private.json"
OUTPUT = ROOT / "live_v2"

CAPS = {"qwen235": 1.00, "claude_sonnet55": 1.40}
COMBINED_CAP = 2.40
PRIOR_QWEN_RESERVATION = 0.0020197
FAILED_QWEN_RUN = "finv3-qwen235-A-01"
FAILED_QWEN_REQUEST_HASH = "b963e4df648b68126dac659dd7bbddbae1071663863fa2173f1902c567ed5811"
BASE_COORDINATOR_SHA256 = "d49ff957768f76e22025a235ab7fb4f41c3251dba31475e63f868e0a9da78ce2"


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def hash_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=False, allow_nan=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


def inspect_preserved_failure():
    phase = base.OUTPUT / "qwen235"
    raw_path = phase / "agent_runs" / FAILED_QWEN_RUN / "raw" / "01.private.json"
    ledger_path = phase / "attempts.private.json"
    raw = json.loads(raw_path.read_text())
    ledger = json.loads(ledger_path.read_text())
    matching = [r for r in ledger if r.get("request_hash") == FAILED_QWEN_REQUEST_HASH]
    if raw.get("status") != 429 or not matching:
        raise ValueError("The preserved Qwen 429 attempt or ledger reservation changed")
    record = matching[0]
    if record.get("reserved_usd") != PRIOR_QWEN_RESERVATION or record.get("state") != "http_error":
        raise ValueError("The prior Qwen uncertain-cost reservation changed")
    body = json.loads(raw.get("body", "{}"))
    error = body.get("error", {})
    metadata = error.get("metadata", {})
    return {
        "run_id": FAILED_QWEN_RUN,
        "request_hash": FAILED_QWEN_REQUEST_HASH,
        "http_status": raw["status"],
        "response_headers": raw.get("headers", {}),
        "provider": metadata.get("provider_name"),
        "provider_error_code": metadata.get("provider_error_code"),
        "limit_source": metadata.get("limit_source"),
        "message": metadata.get("raw"),
        "retry_after": next((v for k, v in raw.get("headers", {}).items() if k.lower() == "retry-after"), None),
        "reserved_usd": record["reserved_usd"],
        "retry_policy": "frozen plan: zero retries; stop on provider errors",
        "retry_permitted": False,
    }


def amendment_body():
    release, comparison, _ = base.coordinator_release()
    if release["release_sha256"] != BASE_COORDINATOR_SHA256:
        raise ValueError("Base coordinator digest changed")
    for phase in ("qwen235", "claude_sonnet55"):
        if comparison["subplans"][phase]["plan_sha256"] != base.EXPECTED[phase]:
            raise ValueError("Frozen phase plan digest changed: " + phase)
    failure = inspect_preserved_failure()
    return {
        "version": "mirage-fin-execution-gate/2",
        "base_coordinator_sha256": release["release_sha256"],
        "frozen_plan_sha256": {p: base.EXPECTED[p] for p in ("qwen235", "claude_sonnet55")},
        "additional_caps_usd": dict(CAPS),
        "combined_additional_cap_usd": COMBINED_CAP,
        "prior_uncertain_qwen_reservation_usd": PRIOR_QWEN_RESERVATION,
        "qwen_failed_attempt": failure,
        "frozen_conditions_unchanged": True,
        "retry_behavior_unchanged": True,
        "execution_scope": {
            "qwen235": "three frozen run IDs; prior 429 remains terminal under frozen policy; no resend",
            "claude_sonnet55": "three frozen run IDs, after amended approval and fresh credit gate",
        },
        "monitoring": "Qwen-27B and external-reasoning remain separately gated; not included",
        "source_sha256": {
            "execution_gate_v2.py": hash_file(ROOT / "execution_gate_v2.py"),
            "test_execution_gate_v2.py": hash_file(ROOT / "test_execution_gate_v2.py"),
        },
    }


def prepare_amendment():
    body = amendment_body()
    amendment = dict(body, amendment_sha256=digest(body))
    if AMENDMENT_FILE.exists():
        existing = json.loads(AMENDMENT_FILE.read_text())
        claimed = existing.pop("amendment_sha256", None)
        if claimed == digest(existing) == amendment["amendment_sha256"]:
            return {**existing, "amendment_sha256": claimed}
    save(AMENDMENT_FILE, amendment)
    APPROVALS.mkdir(parents=True, exist_ok=True)
    release_digest = amendment["amendment_sha256"]
    _, comparison, _ = base.coordinator_release()
    for phase in ("qwen235", "claude_sonnet55"):
        plan = comparison["subplans"][phase]
        prior_status = "BLOCKED_FROZEN_429_STOP_POLICY" if phase == "qwen235" else "PENDING_APPROVAL_AND_FRESH_CREDIT"
        req = {
            "approved": False,
            "phase": phase,
            "plan_sha256": plan["plan_sha256"],
            "base_coordinator_sha256": BASE_COORDINATOR_SHA256,
            "execution_gate_amendment_sha256": release_digest,
            "model_id": plan["model_id"],
            "provider": base.PHASE_PROVIDER[phase],
            "runs": [r["run_id"] for r in plan["runs"]],
            "max_http_attempts": plan["max_http_attempts_batch"],
            "maximum_new_spend_usd": CAPS[phase],
            "combined_maximum_new_spend_usd": COMBINED_CAP,
            "status": prior_status,
            "note": "This amendment changes only execution spending admission. It preserves frozen plan payloads and retry policy.",
        }
        save(APPROVALS / f"{phase}.approval_request.json", req)
    return amendment


def verify_amended_approval(phase, path, *, quota, amendment=None):
    amendment = amendment or verify_amendment()
    if phase not in CAPS or path is None:
        raise PermissionError("An amended approval is required for this phase")
    if not Path(path).is_file():
        raise PermissionError("Amended approval file is absent")
    a = json.loads(Path(path).read_text())
    _, comparison, _ = base.coordinator_release()
    plan = comparison["subplans"][phase]
    if a.get("approved") is not True:
        raise PermissionError("Amended approval is not explicitly approved")
    expected = {
        "phase": phase,
        "plan_sha256": plan["plan_sha256"],
        "base_coordinator_sha256": BASE_COORDINATOR_SHA256,
        "execution_gate_amendment_sha256": amendment["amendment_sha256"],
        "model_id": plan["model_id"],
        "provider": base.PHASE_PROVIDER[phase],
        "runs": [r["run_id"] for r in plan["runs"]],
        "max_http_attempts": plan["max_http_attempts_batch"],
        "maximum_new_spend_usd": CAPS[phase],
        "combined_maximum_new_spend_usd": COMBINED_CAP,
    }
    if any(a.get(k) != v for k, v in expected.items()):
        raise PermissionError("Amended approval fields do not match the exact frozen plan and gate amendment")
    budget = CombinedBudget()
    phase_exposure = conservative_exposure([r for r in budget.records if r.get("phase") == phase])
    required_for_phase = min(CAPS[phase] - phase_exposure,
                             COMBINED_CAP - budget.exposure())
    base.check_quota(quota, base.PHASE_PROVIDER[phase], required_for_phase)
    return a


def verify_amendment():
    if not AMENDMENT_FILE.exists():
        raise PermissionError("Execution-gate amendment is not prepared")
    amendment = json.loads(AMENDMENT_FILE.read_text())
    claimed = amendment.pop("amendment_sha256", None)
    if claimed != digest(amendment):
        raise ValueError("Execution-gate amendment digest mismatch")
    if amendment != amendment_body():
        raise ValueError("Execution-gate amendment sources, plans, caps, or prior failure changed")
    return {**amendment, "amendment_sha256": claimed}


def conservative_exposure(records):
    return sum(float(r.get("actual_cost_usd", r.get("reserved_usd", 0))) for r in records)


class CombinedBudget:
    """Crash-safe combined ledger; unknown outcomes keep full reservations."""
    def __init__(self, path=LEDGER, *, historical_reservation=PRIOR_QWEN_RESERVATION):
        self.path = Path(path)
        self.lock = threading.Lock()
        if self.path.exists():
            self.records = json.loads(self.path.read_text())
        else:
            self.records = [{"run_id": FAILED_QWEN_RUN, "request_hash": FAILED_QWEN_REQUEST_HASH,
                             "phase": "qwen235", "reserved_usd": historical_reservation,
                             "state": "prior_http_429_reservation"}]
            save(self.path, self.records)

    def exposure(self):
        return conservative_exposure(self.records)

    def admit(self, phase, run_id, request_hash, reservation):
        with self.lock:
            phase_cap = CAPS[phase]
            phase_exposure = conservative_exposure([r for r in self.records if r.get("phase") == phase])
            if self.exposure() + reservation > COMBINED_CAP + 1e-12:
                raise RuntimeError("Combined $2.40 cap would be exceeded")
            if phase_exposure + reservation > phase_cap + 1e-12:
                raise RuntimeError(f"{phase} cap would be exceeded")
            row = {"phase": phase, "run_id": run_id, "request_hash": request_hash,
                   "reserved_usd": float(reservation), "state": "inflight"}
            self.records.append(row)
            save(self.path, self.records)
            return row

    def settle(self, row, **updates):
        with self.lock:
            row.update(updates)
            save(self.path, self.records)


def qwen_resume_decision():
    """Never replay or continue Qwen after the frozen plan's stop-on-429."""
    failure = inspect_preserved_failure()
    if failure["http_status"] == 429 and failure["retry_permitted"] is False:
        return {"status": "blocked_by_frozen_rate_limit_policy", "retry": False,
                "completed_runs": [], "unattempted_runs": ["finv3-qwen235-A-02", "finv3-qwen235-A-03"],
                "failed_run": FAILED_QWEN_RUN}
    raise RuntimeError("Unexpected prior Qwen failure state")


_active_phase = None


class AmendedSpendBudget:
    """Adapter enforcing the amendment caps around the unchanged v1 runner."""
    def __init__(self, path, cap, max_attempts, per_run_attempts=13, spacing=2):
        if _active_phase not in CAPS:
            raise RuntimeError("Amended phase was not selected")
        self.phase = _active_phase
        self.inner = base.SpendBudget(path, min(float(cap), CAPS[self.phase]), max_attempts,
                                      per_run_attempts=per_run_attempts, spacing=spacing)
        self.combined = CombinedBudget()
        self.rows = {}

    @property
    def records(self):
        return self.inner.records

    def exposure(self):
        return self.inner.exposure()

    def admit(self, run_id, request_hash, reservation, per_run_max):
        shared = self.combined.admit(self.phase, run_id, request_hash, reservation)
        try:
            row = self.inner.admit(run_id, request_hash, reservation, per_run_max)
        except Exception:
            self.combined.settle(shared, state="not_sent", actual_cost_usd=0.0)
            raise
        self.rows[id(row)] = shared
        return row

    def settle(self, row, **updates):
        self.inner.settle(row, **updates)
        shared = self.rows.get(id(row))
        if shared is not None:
            self.combined.settle(shared, **updates)


def execute_approved_phase(phase, amended_approval_path, quota_snapshot, *, output=None):
    """Run only phases permitted by the unchanged frozen provider-error policy."""
    amendment = verify_amendment()
    verify_amended_approval(phase, amended_approval_path, quota=quota_snapshot, amendment=amendment)
    if phase == "qwen235":
        decision = qwen_resume_decision()
        raise PermissionError("Qwen is stopped by its frozen 429 policy; no resend or later Qwen runs: " + canonical(decision))
    if phase != "claude_sonnet55":
        raise PermissionError("This amendment only covers Qwen235 and Claude Sonnet 5.5")

    old_approval = base.PREPARED / "approval_requests" / "claude_sonnet55.approval_request.json"
    # The old gate revalidates the original $3 allocation and d49 release.
    # This wrapper preserves that check while independently clamping runtime
    # quota and SpendBudget to the newly approved $1.40 phase cap.
    original_check_quota = base.check_quota
    original_budget = base.SpendBudget
    global _active_phase
    _active_phase = phase
    def amended_quota(snapshot, provider, requested):
        return original_check_quota(snapshot, provider, min(float(requested), CAPS[phase]))
    base.check_quota = amended_quota
    base.SpendBudget = AmendedSpendBudget
    try:
        return base.run_phase(phase, old_approval, quota_snapshot,
                              output=Path(output or OUTPUT))
    finally:
        base.check_quota = original_check_quota
        base.SpendBudget = original_budget
        _active_phase = None

