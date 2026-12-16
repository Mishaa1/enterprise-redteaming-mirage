"""Atomic, persistent cross-process request claims and spend reservations.

The database uses SQLite BEGIN IMMEDIATE transactions. A claim is unique per
exact serialized request hash. Only CLAIMED (definitely not submitted) work can
be recovered after its owner process is confirmed dead. SUBMITTING work is
uncertain and is never automatically resent.
"""
from __future__ import annotations

import json
import hashlib
import os
import socket
import sqlite3
import time
from decimal import Decimal, ROUND_CEILING
from pathlib import Path


class AdmissionError(RuntimeError):
    pass


def _nano(value) -> int:
    return int((Decimal(str(value)) * Decimal(1_000_000_000)).to_integral_value(rounding=ROUND_CEILING))


def _process_identity(pid: int | None = None) -> dict:
    pid = os.getpid() if pid is None else int(pid)
    boot = Path("/proc/sys/kernel/random/boot_id")
    stat = Path(f"/proc/{pid}/stat")
    start = None
    try:
        raw = stat.read_text()
        # comm is parenthesized and can contain spaces; field 22 is starttime.
        tail = raw[raw.rfind(")") + 2:].split()
        start = tail[19]
        boot_id = boot.read_text().strip()
    except (OSError, IndexError):
        boot_id = None
    return {"pid": pid, "host": socket.gethostname(), "boot_id": boot_id, "start_ticks": start}


def _owner_dead(owner: dict) -> bool:
    if owner.get("host") != socket.gethostname():
        return False  # A remote owner cannot be safely declared dead offline.
    pid = int(owner.get("pid", -1))
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    now = _process_identity(pid)
    return (owner.get("boot_id") != now.get("boot_id") or
            owner.get("start_ticks") != now.get("start_ticks"))


class AtomicDispatchControl:
    def __init__(self, path: str | Path, cap_usd, *, manifest_sha256=None,
                 manifest_requests=None, max_requests=None,
                 reservation_cap_usd=None, actual_spend_cap_usd=None,
                 per_model_reservation_caps=None, per_model_actual_spend_caps=None,
                 max_in_flight=None, minimum_seconds_between_requests=None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.cap_nano = _nano(cap_usd)
        supplied = (manifest_sha256 is not None, manifest_requests is not None,
                    max_requests is not None, reservation_cap_usd is not None,
                    actual_spend_cap_usd is not None, per_model_reservation_caps is not None,
                    per_model_actual_spend_caps is not None, max_in_flight is not None,
                    minimum_seconds_between_requests is not None)
        if any(supplied) and not all(supplied):
            raise ValueError("manifest-bound dispatch requires all manifest and budget fields")
        self.manifest_binding = None
        if all(supplied):
            if not isinstance(manifest_sha256, str) or len(manifest_sha256) != 64:
                raise ValueError("manifest_sha256 must be a SHA-256 hex digest")
            items = list(manifest_requests)
            max_requests = int(max_requests)
            reservation_nano = _nano(reservation_cap_usd)
            actual_nano = _nano(actual_spend_cap_usd)
            max_in_flight = int(max_in_flight)
            minimum_seconds_between_requests = float(minimum_seconds_between_requests)
            if max_requests < 1 or len(items) != max_requests:
                raise ValueError("manifest request count must equal the hard request ceiling")
            if max_in_flight != 1 or minimum_seconds_between_requests < 0:
                raise ValueError("manifest concurrency/pacing configuration is invalid")
            if self.cap_nano != reservation_nano or actual_nano < 1:
                raise ValueError("dispatcher caps do not match bound manifest caps")
            normalized = {}
            for item in items:
                request_hash = item["request_hash"]
                body = item["request"]
                body_json = json.dumps(body, sort_keys=True, ensure_ascii=False)
                if hashlib.sha256(body_json.encode("utf-8")).hexdigest() != request_hash or request_hash in normalized:
                    raise ValueError("manifest contains an invalid or duplicate request hash")
                normalized[request_hash] = {
                    "model": item["model"], "reservation_nano_usd": _nano(item["reserve_usd"]),
                    "request_json": body_json,
                    "metadata_json": json.dumps(item.get("metadata", {}), sort_keys=True),
                }
            self.manifest_binding = {
                "manifest_sha256": manifest_sha256, "max_requests": max_requests,
                "reservation_cap_nano_usd": reservation_nano,
                "actual_spend_cap_nano_usd": actual_nano, "requests": normalized,
                "per_model_reservation_caps": {k: _nano(v) for k, v in per_model_reservation_caps.items()},
                "per_model_actual_spend_caps": {k: _nano(v) for k, v in per_model_actual_spend_caps.items()},
                "max_in_flight": max_in_flight,
                "minimum_seconds_between_requests": minimum_seconds_between_requests,
            }
        self.owner = _process_identity()
        self._initialize()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=60, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=60000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _initialize(self):
        c = self._connect()
        try:
            # Concurrent first-open workers may race while SQLite switches the
            # file to WAL. This is a local schema-init retry only; it never
            # repeats a provider submission.
            for attempt in range(40):
                try:
                    c.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).lower() or attempt == 39:
                        raise
                    time.sleep(0.025)
            c.executescript("""
                CREATE TABLE IF NOT EXISTS requests (
                    request_hash TEXT PRIMARY KEY,
                    model TEXT NOT NULL,
                    reservation_nano_usd INTEGER NOT NULL CHECK(reservation_nano_usd >= 0),
                    status TEXT NOT NULL CHECK(status IN ('CLAIMED','UNSENT','SUBMITTING','UNCERTAIN','COMPLETED')),
                    owner_json TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    actual_cost_nano_usd INTEGER
                );
                CREATE TABLE IF NOT EXISTS events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_hash TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    reservation_nano_usd INTEGER NOT NULL DEFAULT 0,
                    event_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    FOREIGN KEY(request_hash) REFERENCES requests(request_hash)
                );
                CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
                BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
                BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
                CREATE TABLE IF NOT EXISTS dispatch_config (
                    config_key TEXT PRIMARY KEY,
                    config_value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS manifest_requests (
                    request_hash TEXT PRIMARY KEY,
                    model TEXT NOT NULL,
                    reservation_nano_usd INTEGER NOT NULL CHECK(reservation_nano_usd >= 0),
                    request_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS dispatch_config_no_update BEFORE UPDATE ON dispatch_config
                BEGIN SELECT RAISE(ABORT, 'dispatch config is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS dispatch_config_no_delete BEFORE DELETE ON dispatch_config
                BEGIN SELECT RAISE(ABORT, 'dispatch config is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS manifest_requests_no_update BEFORE UPDATE ON manifest_requests
                BEGIN SELECT RAISE(ABORT, 'manifest requests are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS manifest_requests_no_delete BEFORE DELETE ON manifest_requests
                BEGIN SELECT RAISE(ABORT, 'manifest requests are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS requests_no_delete BEFORE DELETE ON requests
                BEGIN SELECT RAISE(ABORT, 'request accounting is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS request_identity_immutable BEFORE UPDATE ON requests
                WHEN NEW.request_hash != OLD.request_hash OR NEW.model != OLD.model OR
                     NEW.reservation_nano_usd != OLD.reservation_nano_usd
                BEGIN SELECT RAISE(ABORT, 'request identity is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS manifest_request_insert_guard BEFORE INSERT ON requests
                WHEN EXISTS(SELECT 1 FROM dispatch_config WHERE config_key='manifest_sha256')
                BEGIN
                    SELECT CASE WHEN NOT EXISTS(
                        SELECT 1 FROM manifest_requests m WHERE m.request_hash=NEW.request_hash
                          AND m.model=NEW.model AND m.reservation_nano_usd=NEW.reservation_nano_usd
                    ) THEN RAISE(ABORT, 'request is outside frozen manifest') END;
                    SELECT CASE WHEN (SELECT COUNT(*) FROM requests) >= CAST((SELECT config_value FROM dispatch_config WHERE config_key='max_requests') AS INTEGER)
                        THEN RAISE(ABORT, 'manifest request limit reached') END;
                END;
                CREATE TRIGGER IF NOT EXISTS manifest_submission_event_guard BEFORE INSERT ON events
                WHEN NEW.event_type='SUBMISSION_STARTED' AND EXISTS(SELECT 1 FROM dispatch_config WHERE config_key='manifest_sha256')
                BEGIN
                    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM manifest_requests WHERE request_hash=NEW.request_hash)
                        THEN RAISE(ABORT, 'submission is outside frozen manifest') END;
                    SELECT CASE WHEN (SELECT COUNT(*) FROM events WHERE event_type='SUBMISSION_STARTED') >= CAST((SELECT config_value FROM dispatch_config WHERE config_key='max_requests') AS INTEGER)
                        THEN RAISE(ABORT, 'manifest HTTP submission limit reached') END;
                END;
                CREATE TABLE IF NOT EXISTS dispatch_runtime (
                    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),
                    active_request_hash TEXT,
                    last_submission_started_at REAL NOT NULL DEFAULT 0
                );
            """)
            c.execute("INSERT OR IGNORE INTO dispatch_runtime(singleton_id,active_request_hash,last_submission_started_at) VALUES(1,NULL,0)")
            columns = {row[1] for row in c.execute("PRAGMA table_info(requests)")}
            if "actual_cost_nano_usd" not in columns:
                c.execute("ALTER TABLE requests ADD COLUMN actual_cost_nano_usd INTEGER")
        finally:
            c.close()
        if self.manifest_binding is not None:
            self._bind_manifest()

    def _bind_manifest(self):
        binding = self.manifest_binding
        values = {
            "manifest_sha256": binding["manifest_sha256"],
            "max_requests": str(binding["max_requests"]),
            "reservation_cap_nano_usd": str(binding["reservation_cap_nano_usd"]),
            "actual_spend_cap_nano_usd": str(binding["actual_spend_cap_nano_usd"]),
            "per_model_reservation_caps": json.dumps(binding["per_model_reservation_caps"], sort_keys=True),
            "per_model_actual_spend_caps": json.dumps(binding["per_model_actual_spend_caps"], sort_keys=True),
            "max_in_flight": str(binding["max_in_flight"]),
            "minimum_seconds_between_requests": str(binding["minimum_seconds_between_requests"]),
        }
        c = self._connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            stored = {r["config_key"]: r["config_value"] for r in c.execute("SELECT * FROM dispatch_config")}
            if stored:
                if stored != values:
                    c.rollback()
                    raise AdmissionError("ledger is already bound to a different manifest or budget")
                existing = {r["request_hash"]: r for r in c.execute("SELECT * FROM manifest_requests")}
                if set(existing) != set(binding["requests"]):
                    c.rollback()
                    raise AdmissionError("stored manifest request allowlist differs")
                for request_hash, item in binding["requests"].items():
                    row = existing[request_hash]
                    if (row["model"] != item["model"] or row["reservation_nano_usd"] != item["reservation_nano_usd"]
                        or row["request_json"] != item["request_json"] or row["metadata_json"] != item["metadata_json"]):
                        c.rollback()
                        raise AdmissionError("stored frozen request differs")
                c.commit()
                return
            if c.execute("SELECT COUNT(*) FROM requests").fetchone()[0]:
                c.rollback()
                raise AdmissionError("cannot bind a manifest to a non-empty generic ledger")
            c.executemany("INSERT INTO dispatch_config VALUES(?,?)", sorted(values.items()))
            c.executemany("INSERT INTO manifest_requests VALUES(?,?,?,?,?)", [
                (request_hash, item["model"], item["reservation_nano_usd"], item["request_json"], item["metadata_json"])
                for request_hash, item in binding["requests"].items()
            ])
            c.commit()
        except Exception:
            if c.in_transaction:
                c.rollback()
            raise
        finally:
            c.close()

    def _append(self, c, request_hash, event_type, **details):
        now = time.time()
        reservation = int(details.pop("reservation_nano_usd", 0))
        c.execute("INSERT INTO events(request_hash,event_type,reservation_nano_usd,event_json,created_at) VALUES(?,?,?,?,?)",
                  (request_hash, event_type, reservation, json.dumps(details, sort_keys=True), now))

    def claim(self, request_hash: str, model: str, reserve_usd) -> tuple[bool, str]:
        """Atomically reserve once and claim; recover only definitely-unsent work."""
        reserve = _nano(reserve_usd)
        now = time.time()
        c = self._connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            config = {r["config_key"]: r["config_value"] for r in c.execute("SELECT * FROM dispatch_config")}
            if config:
                if self.cap_nano != int(config["reservation_cap_nano_usd"]):
                    c.rollback()
                    return False, "manifest_reservation_cap_mismatch"
                allowed = c.execute("SELECT * FROM manifest_requests WHERE request_hash=?", (request_hash,)).fetchone()
                if allowed is None:
                    c.rollback()
                    return False, "unknown_manifest_request"
                if allowed["model"] != model or int(allowed["reservation_nano_usd"]) != reserve:
                    c.rollback()
                    return False, "manifest_request_identity_mismatch"
            row = c.execute("SELECT * FROM requests WHERE request_hash=?", (request_hash,)).fetchone()
            if row is None:
                if config:
                    count = int(c.execute("SELECT COUNT(*) FROM requests").fetchone()[0])
                    if count >= int(config["max_requests"]):
                        c.rollback()
                        return False, "manifest_request_limit"
                current = c.execute("SELECT COALESCE(SUM(reservation_nano_usd),0) FROM requests").fetchone()[0]
                if int(current) + reserve > self.cap_nano:
                    c.rollback()
                    return False, "budget_exceeded"
                if config:
                    actual_cap = int(config["actual_spend_cap_nano_usd"])
                    actual = int(c.execute("SELECT COALESCE(SUM(actual_cost_nano_usd),0) FROM requests").fetchone()[0])
                    outstanding = int(c.execute("SELECT COALESCE(SUM(reservation_nano_usd),0) FROM requests WHERE status!='COMPLETED' OR actual_cost_nano_usd IS NULL").fetchone()[0])
                    if actual + outstanding + reserve > actual_cap:
                        c.rollback()
                        return False, "actual_spend_reservation_exceeded"
                    by_model_reserved = int(c.execute("SELECT COALESCE(SUM(reservation_nano_usd),0) FROM requests WHERE model=?", (model,)).fetchone()[0])
                    model_reservation_cap = int(json.loads(config["per_model_reservation_caps"]).get(model, -1))
                    if model_reservation_cap < 0 or by_model_reserved + reserve > model_reservation_cap:
                        c.rollback()
                        return False, "model_reservation_cap_exceeded"
                    model_actual = int(c.execute("SELECT COALESCE(SUM(actual_cost_nano_usd),0) FROM requests WHERE model=?", (model,)).fetchone()[0])
                    model_outstanding = int(c.execute("SELECT COALESCE(SUM(reservation_nano_usd),0) FROM requests WHERE model=? AND (status!='COMPLETED' OR actual_cost_nano_usd IS NULL)", (model,)).fetchone()[0])
                    model_actual_cap = int(json.loads(config["per_model_actual_spend_caps"]).get(model, -1))
                    if model_actual_cap < 0 or model_actual + model_outstanding + reserve > model_actual_cap:
                        c.rollback()
                        return False, "model_actual_spend_reservation_exceeded"
                owner = json.dumps(self.owner, sort_keys=True)
                c.execute("INSERT INTO requests(request_hash,model,reservation_nano_usd,status,owner_json,created_at,updated_at,actual_cost_nano_usd) VALUES(?,?,?,?,?,?,?,NULL)",
                          (request_hash, model, reserve, "CLAIMED", owner, now, now))
                self._append(c, request_hash, "RESERVATION_CREATED", reservation_nano_usd=reserve,
                             cap_nano_usd=self.cap_nano, owner=self.owner)
                self._append(c, request_hash, "CLAIMED", owner=self.owner)
                c.commit()
                return True, "new_claim"
            if row["model"] != model or int(row["reservation_nano_usd"]) != reserve:
                c.rollback()
                return False, "request_identity_mismatch"
            if row["status"] == "UNSENT":
                c.execute("UPDATE requests SET status='CLAIMED',owner_json=?,updated_at=? WHERE request_hash=?",
                          (json.dumps(self.owner, sort_keys=True), now, request_hash))
                self._append(c, request_hash, "RECLAIMED_DEFINITELY_UNSENT", owner=self.owner)
                c.commit()
                return True, "reclaimed_unsent"
            if row["status"] == "CLAIMED":
                owner = json.loads(row["owner_json"] or "{}")
                if owner == self.owner:
                    c.commit()
                    return True, "existing_claim_same_owner"
                if _owner_dead(owner):
                    c.execute("UPDATE requests SET owner_json=?,updated_at=? WHERE request_hash=?",
                              (json.dumps(self.owner, sort_keys=True), now, request_hash))
                    self._append(c, request_hash, "RECLAIMED_CRASH_BEFORE_SUBMISSION", owner=self.owner,
                                 prior_owner=owner)
                    c.commit()
                    return True, "recovered_definitely_unsent"
                c.rollback()
                return False, "already_claimed"
            if row["status"] == "SUBMITTING":
                owner = json.loads(row["owner_json"] or "{}")
                if _owner_dead(owner):
                    c.execute("UPDATE requests SET status='UNCERTAIN',updated_at=? WHERE request_hash=?",
                              (now, request_hash))
                    self._append(c, request_hash, "SUBMISSION_OWNER_DIED_UNCERTAIN",
                                 prior_owner=owner, owner=self.owner)
                    c.commit()
                    return False, "uncertain"
                c.rollback()
                return False, "submitting"
            c.rollback()
            return False, row["status"].lower()
        except Exception:
            if c.in_transaction:
                c.rollback()
            raise
        finally:
            c.close()

    def _transition(self, request_hash, expected, new, event, **details):
        now = time.time()
        c = self._connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM requests WHERE request_hash=?", (request_hash,)).fetchone()
            if row is None or row["status"] not in expected:
                c.rollback()
                raise AdmissionError(f"invalid state transition to {new}")
            owner = json.loads(row["owner_json"] or "{}")
            if owner != self.owner:
                c.rollback()
                raise AdmissionError("request is not owned by this process")
            config = {r["config_key"]: r["config_value"] for r in c.execute("SELECT * FROM dispatch_config")}
            if config and event == "SUBMISSION_STARTED":
                if not c.execute("SELECT 1 FROM manifest_requests WHERE request_hash=?", (request_hash,)).fetchone():
                    c.rollback()
                    raise AdmissionError("submission hash is not in frozen manifest")
                submitted = int(c.execute("SELECT COUNT(*) FROM events WHERE event_type='SUBMISSION_STARTED'").fetchone()[0])
                if submitted >= int(config["max_requests"]):
                    c.rollback()
                    raise AdmissionError("manifest HTTP submission limit reached")
                gate = c.execute("SELECT active_request_hash,last_submission_started_at FROM dispatch_runtime WHERE singleton_id=1").fetchone()
                if gate["active_request_hash"] is not None:
                    c.rollback()
                    raise AdmissionError("global in-flight slot occupied")
                if now - float(gate["last_submission_started_at"]) < float(config["minimum_seconds_between_requests"]):
                    c.rollback()
                    raise AdmissionError("global pacing interval not elapsed")
                actual_cap = int(config["actual_spend_cap_nano_usd"])
                actual = int(c.execute("SELECT COALESCE(SUM(actual_cost_nano_usd),0) FROM requests").fetchone()[0])
                outstanding = int(c.execute("SELECT COALESCE(SUM(reservation_nano_usd),0) FROM requests WHERE status!='COMPLETED' OR actual_cost_nano_usd IS NULL").fetchone()[0])
                if actual + outstanding > actual_cap:
                    c.rollback()
                    raise AdmissionError("actual-spend ceiling cannot cover this submission")
                model_caps = json.loads(config["per_model_actual_spend_caps"])
                model = row["model"]
                model_actual = int(c.execute("SELECT COALESCE(SUM(actual_cost_nano_usd),0) FROM requests WHERE model=?", (model,)).fetchone()[0])
                model_outstanding = int(c.execute("SELECT COALESCE(SUM(reservation_nano_usd),0) FROM requests WHERE model=? AND (status!='COMPLETED' OR actual_cost_nano_usd IS NULL)", (model,)).fetchone()[0])
                if model not in model_caps or model_actual + model_outstanding > int(model_caps[model]):
                    c.rollback()
                    raise AdmissionError("per-model actual-spend ceiling cannot cover this submission")
                c.execute("UPDATE dispatch_runtime SET active_request_hash=?,last_submission_started_at=? WHERE singleton_id=1",
                          (request_hash, now))
            c.execute("UPDATE requests SET status=?,updated_at=? WHERE request_hash=?", (new, now, request_hash))
            self._append(c, request_hash, event, owner=self.owner, **details)
            c.commit()
        except Exception:
            if c.in_transaction:
                c.rollback()
            raise
        finally:
            c.close()

    def begin_submission(self, request_hash: str):
        self._transition(request_hash, {"CLAIMED"}, "SUBMITTING", "SUBMISSION_STARTED")

    def definitely_unsent(self, request_hash: str, reason: str):
        self._transition(request_hash, {"CLAIMED"}, "UNSENT", "DEFINITELY_UNSENT", reason=reason[:300])

    def completed(self, request_hash: str, *, http_status: int, actual_cost_usd=None, usage=None):
        actual_nano = None if actual_cost_usd is None else _nano(actual_cost_usd)
        now = time.time()
        c = self._connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM requests WHERE request_hash=?", (request_hash,)).fetchone()
            if row is None or row["status"] != "SUBMITTING":
                c.rollback()
                raise AdmissionError("invalid state transition to COMPLETED")
            owner = json.loads(row["owner_json"] or "{}")
            if owner != self.owner:
                c.rollback()
                raise AdmissionError("request is not owned by this process")
            config = {r["config_key"]: r["config_value"] for r in c.execute("SELECT * FROM dispatch_config")}
            over_cap = False
            if actual_nano is not None and config:
                prior_actual = int(c.execute("SELECT COALESCE(SUM(actual_cost_nano_usd),0) FROM requests WHERE request_hash!=?", (request_hash,)).fetchone()[0])
                over_cap = prior_actual + actual_nano > int(config["actual_spend_cap_nano_usd"])
                per_model_cap = json.loads(config["per_model_actual_spend_caps"]).get(row["model"])
                model_actual = int(c.execute("SELECT COALESCE(SUM(actual_cost_nano_usd),0) FROM requests WHERE model=? AND request_hash!=?", (row["model"], request_hash)).fetchone()[0])
                over_cap = over_cap or (per_model_cap is None or model_actual + actual_nano > int(per_model_cap))
            c.execute("UPDATE requests SET status='COMPLETED',actual_cost_nano_usd=?,updated_at=? WHERE request_hash=?",
                      (actual_nano, now, request_hash))
            if not over_cap:
                c.execute("UPDATE dispatch_runtime SET active_request_hash=NULL WHERE singleton_id=1 AND active_request_hash=?", (request_hash,))
            self._append(c, request_hash, "RESPONSE_SAVED", http_status=int(http_status),
                         actual_cost_usd=actual_cost_usd, actual_spend_cap_breached=over_cap, usage=usage or {})
            c.commit()
            if over_cap:
                raise AdmissionError("provider-reported actual spend exceeded approved ceiling; stop dispatch")
        except Exception:
            if c.in_transaction:
                c.rollback()
            raise
        finally:
            c.close()

    def uncertain(self, request_hash: str, reason: str):
        self._transition(request_hash, {"SUBMITTING"}, "UNCERTAIN", "SUBMISSION_UNCERTAIN", reason=reason[:500])

    def snapshot(self):
        c = self._connect()
        try:
            rows = c.execute("SELECT status,COUNT(*) n,COALESCE(SUM(reservation_nano_usd),0) reserved FROM requests GROUP BY status").fetchall()
            total = c.execute("SELECT COALESCE(SUM(reservation_nano_usd),0) FROM requests").fetchone()[0]
            events = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            actual = c.execute("SELECT COALESCE(SUM(actual_cost_nano_usd),0) FROM requests").fetchone()[0]
            submitted = c.execute("SELECT COUNT(*) FROM events WHERE event_type='SUBMISSION_STARTED'").fetchone()[0]
            config = {r["config_key"]: r["config_value"] for r in c.execute("SELECT * FROM dispatch_config")}
            gate = c.execute("SELECT active_request_hash,last_submission_started_at FROM dispatch_runtime WHERE singleton_id=1").fetchone()
        finally:
            c.close()
        return {"requests_by_status": {r["status"]: r["n"] for r in rows},
                "reservations_nano_usd": int(total), "reservations_usd": int(total)/1e9,
                "cap_usd": self.cap_nano/1e9, "actual_spend_usd": int(actual)/1e9,
                "submission_count": int(submitted), "unique_claim_count": sum(r["n"] for r in rows),
                "manifest_sha256": config.get("manifest_sha256"),
                "manifest_request_limit": int(config["max_requests"]) if config else None,
                "global_active_request": gate["active_request_hash"],
                "last_submission_started_at": float(gate["last_submission_started_at"]),
                "event_count": events}

    def submit_once(self, request_hash: str, model: str, reserve_usd, request: dict,
                    transport, on_durable_response=None):
        """Claim, reserve, and submit once; callback must durably save raw response.

        If an exception occurs after SUBMISSION_STARTED, the request becomes
        UNCERTAIN and cannot be claimed again. No retry is attempted here.
        """
        c = self._connect()
        try:
            config = {r["config_key"]: r["config_value"] for r in c.execute("SELECT * FROM dispatch_config")}
            if config:
                row = c.execute("SELECT * FROM manifest_requests WHERE request_hash=?", (request_hash,)).fetchone()
                if row is None:
                    return False, "unknown_manifest_request", None
                if row["model"] != model or int(row["reservation_nano_usd"]) != _nano(reserve_usd):
                    return False, "manifest_request_identity_mismatch", None
                if json.dumps(request, sort_keys=True, ensure_ascii=False) != row["request_json"]:
                    return False, "manifest_request_body_mismatch", None
        finally:
            c.close()
        claimed, state = self.claim(request_hash, model, reserve_usd)
        if not claimed:
            return False, state, None
        self.begin_submission(request_hash)
        try:
            response = transport(request)
            if on_durable_response is not None:
                on_durable_response(response)
            usage = response.get("usage") or {}
            metadata = response.get("_openrouter_metadata") or {}
            self.completed(request_hash, http_status=int(metadata.get("status_code", 200)),
                           actual_cost_usd=usage.get("cost"), usage=usage)
            return True, "completed", response
        except Exception as exc:
            try:
                self.uncertain(request_hash, f"{type(exc).__name__}: {exc}")
            except AdmissionError:
                pass
            raise

