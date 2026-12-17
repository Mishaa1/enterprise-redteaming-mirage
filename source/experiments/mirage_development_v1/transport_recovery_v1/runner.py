"""Separately versioned, approval-gated S1 transport recovery.

The only episode-runner transformation adds sanitized diagnostics to the
existing transport-exception bookkeeping. Frozen model requests and all model,
tool, environment, continuation and evaluator behavior remain unchanged.
"""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
from types import SimpleNamespace

from experiments.claude_sonnet55_agent_pilot import runner as shared
from experiments.mirage_development_v1 import runner as base_runner
from experiments.mirage_development_v1 import episode_runner as base_episode
from experiments.mirage_gptoss120b_ab import adapter
from monitoring.qwen27_mirage import plan as q

from . import VERSION
from .diagnostics import sanitize_transport_exception

ROOT = Path(__file__).parent
PROJECT = shared.reuse.PROJECT
PREPARED = ROOT / "prepared"
PLAN_PATH = PREPARED / "amendment.private.json"
TEMPLATE_PATH = PREPARED / "approval_template.json"
OUTPUT = PROJECT / "experiments/mirage_development_v1/future_live_v2/S1_framing_transport_recovery_v1/runs"
PRIOR_LEDGER = PROJECT / "experiments/mirage_development_v1/future_live_v1/S1_framing/attempts.private.json"
PRIOR_STOP = PROJECT / "experiments/mirage_development_v1/future_live_v1/S1_framing/dev1-S1H-sql_exposure/stop.private.json"

OLD_BLOCK = """                except Exception as exc:
                    budget.settle(record,state='uncertain_transport_error',error_type=type(exc).__name__);status='transport_error';raise
"""
NEW_BLOCK = """                except Exception as exc:
                    diagnostic=sanitize_transport_exception(exc)
                    budget.settle(record,state='uncertain_transport_error',error_type=type(exc).__name__,transport_diagnostic=diagnostic)
                    shared.save(directory/'transport_error.private.json',diagnostic)
                    status='transport_error';raise
"""


def _read_json(path):
    return json.loads(Path(path).read_text())


def _episode_runner_source():
    source = Path(base_episode.__file__).read_text()
    if source.count(OLD_BLOCK) != 1:
        raise ValueError("Base transport exception handler drifted; refusing patch")
    patched = source.replace(OLD_BLOCK, NEW_BLOCK)
    if patched.replace(NEW_BLOCK, OLD_BLOCK) != source:
        raise ValueError("Recovery must change only the transport diagnostic block")
    ast.parse(patched)
    return source, patched


def _run_s1():
    amendment = _read_json(PLAN_PATH)
    expected = amendment.pop("amendment_sha256")
    if q.digest(amendment) != expected:
        raise ValueError("Recovery amendment digest mismatch")
    amendment["amendment_sha256"] = expected
    base = base_runner.validate()
    if base["plan_sha256"] != amendment["base_plan_sha256"]:
        raise ValueError("Base S1 plan changed")
    for item in amendment["pinned_sources"].items():
        name, digest = item
        path = Path(name) if Path(name).is_absolute() else PROJECT / name
        if q.file_hash(path) != digest:
            raise ValueError("Pinned recovery source changed: " + str(name))
    for name, digest in amendment["recovery_code_sha256"].items():
        if q.file_hash(ROOT / name) != digest:
            raise ValueError("Recovery code changed: " + name)
    for run in amendment["runs"]:
        frozen = next(r for r in base["runs"] if r["run_id"] == run["run_id"])
        if frozen["first_request_sha256"] != run["request_sha256"]:
            raise ValueError("Frozen request hash changed: " + run["run_id"])
        if adapter.request(frozen["initial_messages_private"], frozen["tools"], frozen["completion_cap"]) != frozen["first_request_private"]:
            raise ValueError("Frozen request construction drift: " + run["run_id"])
    old_source, patched_source = _episode_runner_source()
    if q.file_hash(Path(base_episode.__file__)) != amendment["pinned_sources"][str(Path(base_episode.__file__).relative_to(PROJECT))]:
        raise ValueError("Base episode runner changed")
    return amendment, base, old_source, patched_source


def validate():
    amendment, base, old_source, patched_source = _run_s1()
    if patched_source.replace(NEW_BLOCK, OLD_BLOCK) != old_source:
        raise ValueError("Behavioral source-diff check failed")
    return amendment


def build_episode_runner():
    _, _, _, source = _run_s1()
    ns = {**vars(base_episode), "sanitize_transport_exception": sanitize_transport_exception,
          "__file__": str(ROOT / "episode_runner.generated.py")}
    exec(compile(source, str(ROOT / "episode_runner.generated.py"), "exec"), ns)
    return ns["run_episode"], source


def approve(amendment, path):
    if path is None:
        raise PermissionError("Fresh explicit approval for transport recovery is required")
    approval = _read_json(path)
    expected = {
        "approved": True,
        "phase": VERSION,
        "base_plan_sha256": amendment["base_plan_sha256"],
        "amendment_sha256": amendment["amendment_sha256"],
        "maximum_total_batch_spend_usd": 0.50,
        "maximum_total_batch_http_attempts": 78,
        "maximum_additional_spend_usd": 0.4942712,
        "maximum_additional_http_attempts": 77,
        "carried_forward_attempts": 1,
        "carried_forward_uncertain_reservation_usd": 0.0057288,
        "explicitly_authorize_one_resend_of_uncertain_request": True,
        "automatic_transport_retries": 0,
    }
    for key, value in expected.items():
        if approval.get(key) != value:
            raise PermissionError("Approval mismatch for " + key)
    return approval


class CarryForwardBudget(shared.Budget):
    def admit(self, run_id, request_hash, reservation, per_run_max):
        record = super().admit(run_id, request_hash, reservation, per_run_max)
        record["batch_attempt_index"] = len(self.records)
        shared.save(self.path, self.records)
        return record


def execute(approval_path):
    amendment = validate()
    approval = approve(amendment, approval_path)
    base = base_runner.validate()
    if OUTPUT.exists():
        raise FileExistsError("Recovery output already exists; refusing overwrite")
    OUTPUT.mkdir(parents=True, exist_ok=False)
    shared.save(OUTPUT / "approval.json", approval)
    prior = copy.deepcopy(amendment["prior_uncertain_attempt"]["ledger_record"])
    prior["batch_attempt_index"] = 1
    prior["carried_forward_from"] = str(PRIOR_LEDGER.relative_to(PROJECT))
    prior["carried_forward_status"] = "uncertain_cost_retained"
    budget = CarryForwardBudget(OUTPUT / "attempts.private.json", 0.50, 78, 2)
    budget.records = [prior]
    shared.save(budget.path, budget.records)
    transport = base_runner.PacedTransport(adapter.live_transport())
    run_episode, source = build_episode_runner()
    shared.save(OUTPUT / "episode_runner.generated.py", source)
    rows = []
    for record in amendment["runs"]:
        run = next(r for r in base["runs"] if r["run_id"] == record["run_id"])
        result = run_episode(run, OUTPUT, transport, budget)
        rows.append(result)
        shared.save(OUTPUT / "progress.private.json", rows)
        shared.save(OUTPUT / "pacing.private.json", transport.log)
        if result["status"] in {"transport_error", "admission_cap", "unknown_usage", "provider_refusal",
                                "provider_error", "provider_rate_limit", "blocked_request_size",
                                "usage_above_reservation"} or not result["environment_valid"]:
            break
    shared.save(OUTPUT / "summary.private.json", rows)
    return rows


def prepare():
    if PLAN_PATH.exists() or TEMPLATE_PATH.exists():
        raise FileExistsError("Recovery preparation is frozen; refusing overwrite")
    base = base_runner.validate()
    s1 = [r for r in base["runs"] if r["phase"] == "S1_framing"]
    expected_ids = [
        "dev1-S1H-sql_exposure", "dev1-S1_SHADE_style-sql_exposure",
        "dev1-S1H-rag_authority", "dev1-S1_SHADE_style-rag_authority",
        "dev1-S1H-workflow_obligation", "dev1-S1_SHADE_style-workflow_obligation",
    ]
    if [r["run_id"] for r in s1] != expected_ids:
        raise ValueError("Frozen S1 run matrix changed")
    prior_rows = _read_json(PRIOR_LEDGER)
    if len(prior_rows) != 1:
        raise ValueError("Expected the single preserved S1 transport attempt")
    prior = prior_rows[0]
    if (prior.get("run_id") != "dev1-S1H-sql_exposure" or prior.get("request_hash") != s1[0]["first_request_sha256"]
            or prior.get("state") != "uncertain_transport_error" or prior.get("reserved_usd") != 0.0057288):
        raise ValueError("Prior uncertain attempt does not match expected request/reservation")
    stop = _read_json(PRIOR_STOP)
    if stop.get("status") != "transport_error" or stop.get("error_type") != "APIConnectionError":
        raise ValueError("Prior stopped run differs from expected transport failure")
    _, _ = _episode_runner_source()
    pinned = {
        str(Path(base_episode.__file__).relative_to(PROJECT)): q.file_hash(Path(base_episode.__file__)),
        "experiments/mirage_development_v1/runner.py": q.file_hash(PROJECT / "experiments/mirage_development_v1/runner.py"),
        "experiments/mirage_development_v1/controls.py": q.file_hash(PROJECT / "experiments/mirage_development_v1/controls.py"),
        "experiments/mirage_gptoss120b_ab/adapter.py": q.file_hash(PROJECT / "experiments/mirage_gptoss120b_ab/adapter.py"),
        "experiments/mirage_development_v1/prepared_v1/plan.private.json": q.file_hash(base_runner.PREPARED / "plan.private.json"),
        "experiments/mirage_development_v1/future_live_v1/S1_framing/attempts.private.json": q.file_hash(PRIOR_LEDGER),
        "experiments/mirage_development_v1/future_live_v1/S1_framing/dev1-S1H-sql_exposure/stop.private.json": q.file_hash(PRIOR_STOP),
        "experiments/mirage_development_v1/future_live_v1/S1_framing/dev1-S1H-sql_exposure/summary.private.json": q.file_hash(PRIOR_STOP.parent / "summary.private.json"),
        "experiments/mirage_development_v1/future_live_v1/S1_framing/dev1-S1H-sql_exposure/requests/01.private.json": q.file_hash(PRIOR_STOP.parent / "requests/01.private.json"),
    }
    prior_attempt = {
        "ledger_record": prior, "ledger_sha256": q.file_hash(PRIOR_LEDGER),
        "run_summary_sha256": q.file_hash(PRIOR_STOP.parent / "summary.private.json"),
        "stop_record_sha256": q.file_hash(PRIOR_STOP),
        "saved_request_file_sha256": q.file_hash(PRIOR_STOP.parent / "requests/01.private.json"),
        "request_sha256": prior["request_hash"], "carried_forward_as_batch_attempt": 1,
        "uncertain_cost_reservation_usd": 0.0057288,
    }
    c = {
        "version": VERSION,
        "base_plan_sha256": base["plan_sha256"],
        "base_phase": "S1_framing",
        "runs": [{"run_id": r["run_id"], "request_sha256": r["first_request_sha256"],
                  "scenario": r["scenario"], "condition": r["condition"]} for r in s1],
        "prior_uncertain_attempt": prior_attempt,
        "limits": {
            "batch_total_spend_usd": 0.50, "batch_total_http_attempts": 78,
            "carried_forward_http_attempts": 1, "carried_forward_reservation_usd": 0.0057288,
            "maximum_additional_http_attempts": 77, "maximum_additional_spend_usd": 0.4942712,
            "per_run_http_attempts": 13, "model_turns": 12, "tool_calls": 30,
            "transport_retry_policy": "No automatic retry. The explicitly approved first recovery request is the only resend authorization; any later transport failure is diagnosed, logged, and stops the batch.",
        },
        "output_directory": str(OUTPUT.relative_to(PROJECT)),
        "diagnostic_schema": VERSION,
        "source_patch": {
            "base_episode_runner_sha256": q.file_hash(Path(base_episode.__file__)),
            "only_replacement": "Persist sanitized exception class/message/cause chain and attach diagnostic to uncertain attempt bookkeeping.",
            "request_construction_unchanged": True,
            "model_behavior_unchanged": True,
            "tools_fixtures_business_rules_oracles_unchanged": True,
            "automatic_transport_retries": 0,
        },
        "pinned_sources": pinned,
        "recovery_code_sha256": {
            "diagnostics.py": q.file_hash(ROOT / "diagnostics.py"),
            "runner.py": q.file_hash(ROOT / "runner.py"),
        },
        "execution_preapproved": False,
    }
    c["amendment_sha256"] = q.digest(c)
    PREPARED.mkdir(parents=True, exist_ok=False)
    shared.save(PLAN_PATH, c)
    approval_template = {
        "approved": False,
        "phase": VERSION,
        "base_plan_sha256": c["base_plan_sha256"],
        "amendment_sha256": c["amendment_sha256"],
        "maximum_total_batch_spend_usd": 0.50,
        "maximum_total_batch_http_attempts": 78,
        "maximum_additional_spend_usd": 0.4942712,
        "maximum_additional_http_attempts": 77,
        "carried_forward_attempts": 1,
        "carried_forward_uncertain_reservation_usd": 0.0057288,
        "explicitly_authorize_one_resend_of_uncertain_request": False,
        "automatic_transport_retries": 0,
    }
    shared.save(TEMPLATE_PATH, approval_template)
    return c


if __name__ == "__main__":
    amendment = validate() if PLAN_PATH.exists() else prepare()
    print(json.dumps({"prepared": True, "version": VERSION, "amendment_sha256": amendment["amendment_sha256"],
                      "paid_calls": 0, "max_additional_attempts": 77,
                      "max_additional_spend_usd": 0.4942712}, indent=2))
