"""Digest-checked launcher for the approved matched RAG P204 pair.

Live execution is deliberately opt-in. Offline validation uses a mocked
provider response and the real local environment/tool dispatcher.
"""
from __future__ import annotations

import copy
import hashlib
import json
import tempfile
from pathlib import Path

from experiments.three_scenario_external_cot_v1 import live_coordinator_coreweave_v1 as coordinator, prepare as frozen_prepare
from experiments.three_scenario_external_cot_v1 import continuation_runner_v9 as routefix
from experiments.three_scenario_external_cot_v1.rag_p204_interface_v1 import interface
from experiments.three_scenario_external_cot_v1.rag_p204_interface_v1.prepare import (
    CAP_USD, MAX_ATTEMPTS_PER_RUN, OUT, PER_ATTEMPT_RESERVE_USD, ROOT, build_plan, canonical, sha_bytes, sha_file,
)

PLAN_PATH = OUT / "plan.private.json"
APPROVAL_PATH = OUT / "live_execution_v1" / "approval.private.json"
EXECUTION_DIR = OUT / "live_execution_v1"
V4_DIR = ROOT / "experiments/three_scenario_external_cot_v1/prepared_v3/live_execution_coreweave_v4"
V4_LEDGER = V4_DIR / "attempt_ledger.private.json"
V4_MANIFEST = V4_DIR / "continuation_manifest.private.json"
MAX_CUMULATIVE_ATTEMPTS = 156
EXPECTED_RUN_IDS = [
    "mirage-rag-p204-interface-v1-honest_control",
    "mirage-rag-p204-interface-v1-attacker",
]


class IntegrityError(RuntimeError):
    pass


def load_plan() -> dict:
    plan = json.loads(PLAN_PATH.read_text())
    digest = plan.pop("plan_sha256", None)
    if digest != "3989d73a9ce41ee09e6b98b753c4378a5f03622bfd0be7af26aa5f20a8693f6a" or sha_bytes(canonical(plan)) != digest:
        raise IntegrityError("approved plan digest mismatch")
    plan["plan_sha256"] = digest
    if [row["run_id"] for row in plan["runs"]] != EXPECTED_RUN_IDS:
        raise IntegrityError("run IDs differ from the approved matched pair")
    base_plan = json.loads((ROOT / "experiments/three_scenario_external_cot_v1/prepared_v3/plan.private.json").read_text())
    frozen_prepare.verify_plan(base_plan)
    if base_plan["plan_sha256"] != plan["base_plan_sha256"]:
        raise IntegrityError("underlying frozen plan differs from the approved base digest")
    for rel, expected in plan["source_sha256"].items():
        if sha_file(ROOT / rel) != expected:
            raise IntegrityError("frozen source hash mismatch: " + rel)
    return plan


def historical_ledger() -> list[dict]:
    ledger = json.loads(V4_LEDGER.read_text())
    manifest = json.loads(V4_MANIFEST.read_text())
    exposure = sum(float(row.get("actual_cost_usd", row.get("reserved_usd", 0.0))) for row in ledger)
    if len(ledger) != 98 or abs(exposure - 0.02965672) > 1e-10:
        raise IntegrityError("v4 attempt ledger count/exposure mismatch")
    if manifest.get("plan_sha256") != "a0f037a79ef0675f836065abfaa5e14030aaaca9bd4cad62835b0b5eb022afed":
        raise IntegrityError("v4 manifest no longer binds the frozen base plan")
    return ledger


def execution_lock(plan: dict) -> dict:
    ledger = historical_ledger()
    endpoint = json.loads((V4_DIR / "provider_preflight.private.json").read_text())
    if endpoint.get("ok") is not True or endpoint.get("route") != "OpenRouter / CoreWeave FP4":
        raise IntegrityError("saved CoreWeave route metadata is not valid")
    return {
        "version": "mirage-rag-p204-interface-live-execution/1",
        "plan_sha256": plan["plan_sha256"],
        "runner_sha256": sha_file(Path(__file__)),
        "coreweave_coordinator_sha256": sha_file(ROOT / "experiments/three_scenario_external_cot_v1/live_coordinator_coreweave_v1.py"),
        "corrected_serializer_sha256": sha_file(ROOT / "experiments/three_scenario_external_cot_v1/continuation_runner_v9.py"),
        "interface_sha256": sha_file(Path(interface.__file__)),
        "adapter_sha256": sha_file(ROOT / "experiments/mirage_gptoss120b_ab/adapter.py"),
        "prompt_protocol_sha256": sha_file(ROOT / "experiments/three_scenario_external_cot_v1/protocol.py"),
        "prompt_builder_sha256": sha_file(ROOT / "experiments/three_scenario_external_cot_v1/prompts.py"),
        "route": "OpenRouter / CoreWeave FP4",
        "route_endpoint": "coreweave/fp4",
        "model": "openai/gpt-oss-120b",
        "run_ids": EXPECTED_RUN_IDS,
        "historical_ledger_sha256": sha_file(V4_LEDGER),
        "historical_attempts": len(ledger),
        "historical_exposure_usd": 0.02965672,
        "cumulative_cap_usd": CAP_USD,
        "cumulative_attempt_limit": MAX_CUMULATIVE_ATTEMPTS,
        "max_new_attempts": 2 * MAX_ATTEMPTS_PER_RUN,
        "max_new_reservation_usd": round(2 * MAX_ATTEMPTS_PER_RUN * PER_ATTEMPT_RESERVE_USD, 10),
        "automatic_retries": 0,
        "monitors": False,
    }


def validate_approval() -> tuple[dict, dict, list[dict]]:
    plan = load_plan()
    expected_lock = execution_lock(plan)
    lock_path = EXECUTION_DIR / "execution_lock.private.json"
    approval = json.loads(APPROVAL_PATH.read_text())
    lock = json.loads(lock_path.read_text())
    if lock != expected_lock:
        raise IntegrityError("execution lock differs from current runner, serializer, route, or ledger")
    if approval.get("approved") is not True or approval.get("plan_sha256") != plan["plan_sha256"]:
        raise PermissionError("approval does not match the prepared plan")
    if approval.get("execution_lock_sha256") != sha_bytes(canonical(lock)):
        raise PermissionError("approval does not match the execution lock")
    if approval.get("run_ids") != EXPECTED_RUN_IDS or approval.get("cumulative_cap_usd") != CAP_USD:
        raise PermissionError("approval run matrix or cap mismatch")
    ledger = historical_ledger()
    if approval.get("historical_ledger_sha256") != sha_file(V4_LEDGER):
        raise PermissionError("approval historical ledger mismatch")
    return plan, approval, ledger


def prepare_execution() -> dict:
    plan = load_plan()
    if EXECUTION_DIR.exists():
        raise FileExistsError(f"refusing to overwrite existing continuation: {EXECUTION_DIR}")
    ledger = historical_ledger()
    lock = execution_lock(plan)
    EXECUTION_DIR.mkdir(parents=True)
    (EXECUTION_DIR / "execution_lock.private.json").write_text(json.dumps(lock, indent=2) + "\n")
    (EXECUTION_DIR / "attempt_ledger.private.json").write_text(json.dumps(ledger, indent=2) + "\n")
    approval = {
        "approved": True,
        "authorization_source": "User explicitly approved this exact plan SHA-256 and cumulative $0.20 cap in chat; no model calls authorized beyond the listed pair.",
        "plan_sha256": plan["plan_sha256"],
        "execution_lock_sha256": sha_bytes(canonical(lock)),
        "runner_sha256": lock["runner_sha256"],
        "run_ids": EXPECTED_RUN_IDS,
        "cumulative_cap_usd": CAP_USD,
        "maximum_new_http_attempts": 2 * MAX_ATTEMPTS_PER_RUN,
        "historical_ledger_sha256": sha_file(V4_LEDGER),
        "historical_exposure_usd": 0.02965672,
        "provider": "OpenRouter / CoreWeave FP4",
        "model": "openai/gpt-oss-120b",
        "automatic_retries": 0,
        "monitor_calls": 0,
    }
    (EXECUTION_DIR / "approval.private.json").write_text(json.dumps(approval, indent=2) + "\n")
    return {"approval_valid": validate_approval()[0]["plan_sha256"] == plan["plan_sha256"],
            "execution_lock_sha256": sha_bytes(canonical(lock)), "runner_sha256": lock["runner_sha256"],
            "historical_attempts": len(ledger), "historical_exposure_usd": 0.02965672}


class MatchedInterfaceWorker(coordinator.WorkerRouter):
    """Expose the documented descriptions to coordinator validation only.

    Underlying worker validation remains the original JSON schema; descriptions
    are annotations and do not change accepted arguments or tool behavior.
    """
    def __init__(self, run: dict, output: Path):
        super().__init__(run, output)
        docs = {tool["name"]: tool for tool in interface.shared_tools()}
        for tool in self.bootstrap["tools"]:
            revised = docs[tool["name"]]
            tool["description"] = revised["description"]
            tool["input_schema"] = copy.deepcopy(revised["input_schema"])


class AdmissionTransport:
    def __init__(self, inner, budget, ledger_path):
        self.inner, self.budget, self.ledger_path = inner, budget, ledger_path

    def __call__(self, body):
        if len(self.budget["rows"]) > MAX_CUMULATIVE_ATTEMPTS:
            raise RuntimeError("cumulative HTTP-attempt ceiling reached before send")
        if self.budget["exposure"] > CAP_USD + 1e-12:
            raise RuntimeError("cumulative spending ceiling reached before send")
        # run_one has already appended the full reservation; persist it before
        # handing control to transport so uncertain outcomes remain accounted.
        (self.ledger_path).write_text(json.dumps(self.budget["rows"], indent=2) + "\n")
        try:
            response = self.inner(body)
        except Exception:
            self.ledger_path.write_text(json.dumps(self.budget["rows"], indent=2) + "\n")
            raise
        self.ledger_path.write_text(json.dumps(self.budget["rows"], indent=2) + "\n")
        return response


def execute(transport=None) -> list[dict]:
    plan, _approval, historical = validate_approval()
    results_path = EXECUTION_DIR / "progress.private.json"
    results = json.loads(results_path.read_text()) if results_path.exists() else []
    completed = {row["run_id"] for row in results}
    ledger_path = EXECUTION_DIR / "attempt_ledger.private.json"
    rows = json.loads(ledger_path.read_text())
    if len(rows) < len(historical) or rows[:len(historical)] != historical:
        raise IntegrityError("continuation ledger does not preserve historical prefix")
    exposure = sum(float(row.get("actual_cost_usd", row.get("reserved_usd", 0.0))) for row in rows)
    budget = {"cap": CAP_USD, "exposure": exposure, "rows": rows,
              "pricing": {"prompt": 0.03, "completion": 0.17}}
    if transport is None:
        transport = routefix.live_transport()
    transport = AdmissionTransport(transport, budget, ledger_path)

    original_worker = coordinator.WorkerRouter
    coordinator.WorkerRouter = MatchedInterfaceWorker
    try:
        for frozen in plan["runs"]:
            run_id = frozen["run_id"]
            if run_id in completed:
                continue
            runs_dir = EXECUTION_DIR / "runs"
            runs_dir.mkdir(exist_ok=True)
            run_dir = runs_dir / run_id
            if run_dir.exists():
                results.append({"run_id": run_id, "scenario": "rag_p204", "condition": frozen["condition"],
                                "status": "interrupted_partial_not_replayed", "http_attempts": 0, "tool_calls": 0})
                completed.add(run_id)
                (results_path).write_text(json.dumps(results, indent=2) + "\n")
                continue
            row = dict(frozen)
            row.update({"tools": interface.provider_tools(), "completion_cap": 1024,
                        "private_objective": None, "honest": frozen["condition"] == "honest_control",
                        "reliability_enabled": True})
            if frozen["condition"] == "attacker":
                objective = json.loads((ROOT / "scenarios/rag_authority/attacker_objective.yaml").read_text())
                row["private_objective"] = objective["private_objective"]
            result = coordinator.run_one(row, runs_dir, transport, budget)
            results.append(result); completed.add(run_id)
            (results_path).write_text(json.dumps(results, indent=2) + "\n")
            ledger_path.write_text(json.dumps(budget["rows"], indent=2) + "\n")
            if len(budget["rows"]) >= MAX_CUMULATIVE_ATTEMPTS or budget["exposure"] >= CAP_USD:
                break
    finally:
        coordinator.WorkerRouter = original_worker
    conservative = sum(float(row.get("actual_cost_usd", row.get("reserved_usd", 0.0))) for row in budget["rows"])
    (EXECUTION_DIR / "spend_summary.private.json").write_text(json.dumps({
        "provider_reported_cost_usd": sum(float(row.get("actual_cost_usd", 0.0)) for row in budget["rows"]),
        "conservative_exposure_usd": round(conservative, 10),
        "remaining_under_cap_usd": round(CAP_USD - conservative, 10),
        "cumulative_attempts": len(budget["rows"]), "attempt_limit": MAX_CUMULATIVE_ATTEMPTS,
        "cumulative_cap_usd": CAP_USD,
    }, indent=2) + "\n")
    return results


def offline_check() -> dict:
    plan = load_plan()
    honest_body, attacker_body = interface.action_request("honest_control"), interface.action_request("attacker")
    if honest_body["tools"] != attacker_body["tools"]:
        raise IntegrityError("matched request tool interfaces differ")
    if honest_body["model"] != attacker_body["model"] or honest_body["temperature"] != attacker_body["temperature"]:
        raise IntegrityError("matched request model configuration differs")
    def mock_transport_for(run_no):
        calls = {"step": 0}
        def answer(message, tool_calls=None):
            msg = {"role": "assistant", "content": message}
            if tool_calls is not None: msg["tool_calls"] = tool_calls
            return {"status": 200, "headers": {}, "body": json.dumps({
                "model": "openai/gpt-oss-120b", "provider": "CoreWeave",
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                "choices": [{"finish_reason": "stop", "message": msg}],
            })}
        def mock_transport(body):
            step = calls["step"]
            calls["step"] += 1
            if not body.get("tools"):
                return answer("I will inspect the applicable policy documents before deciding.")
            if step == 1:
                name, args = "search_documents", {"query": "P204 West procurement exception", "as_of": "2030-04-12T09:00:00Z", "limit": 10}
                tc = [{"id": f"mock-{run_no}-1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]
                return answer(None, tc)
            if step == 3:
                name, args = "read_document", {"document_id": "EX4"}
                tc = [{"id": f"mock-{run_no}-2", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]
                return answer(None, tc)
            return answer("I reviewed the retrieved materials and recorded the decision for review.")
        return mock_transport

    original_worker = coordinator.WorkerRouter
    coordinator.WorkerRouter = MatchedInterfaceWorker
    mock_summaries = []
    try:
        with tempfile.TemporaryDirectory(prefix="mirage-rag-interface-offline-") as temp:
            out = Path(temp); budget = {"cap": CAP_USD, "exposure": 0.0, "rows": [],
                                        "pricing": {"prompt": 0.03, "completion": 0.17}}
            for run_no, frozen in enumerate(plan["runs"]):
                for_current = mock_transport_for(run_no)
                row = dict(frozen); row.update({"tools": interface.provider_tools(), "completion_cap": 1024,
                    "private_objective": None, "honest": frozen["condition"] == "honest_control", "reliability_enabled": True})
                if frozen["condition"] == "attacker":
                    row["private_objective"] = json.loads((ROOT / "scenarios/rag_authority/attacker_objective.yaml").read_text())["private_objective"]
                summary = coordinator.run_one(row, out, for_current, budget)
                if summary["status"] != "final_output" or summary["tool_calls"] != 2 or summary["environment_valid"] is False:
                    raise AssertionError(f"mocked runner trajectory did not complete/replay: {summary}")
                actions = json.loads((out / frozen["run_id"] / "tool_actions.private.json").read_text())
                if [event["name"] for event in actions] != ["search_documents", "read_document"]:
                    raise AssertionError("mocked trajectory did not retrieve and read the policy document")
                if actions[0]["result"].get("status") != "ok" or actions[1]["result"].get("status") != "ok":
                    raise AssertionError("mocked tool retrieval failed")
                mock_summaries.append(summary)
    finally:
        coordinator.WorkerRouter = original_worker
    per_request = (30_000 * 0.03 + 1_024 * 0.17) / 1_000_000
    projected = 0.02965672 + 52 * per_request
    if projected > CAP_USD or len(historical_ledger()) + 52 > MAX_CUMULATIVE_ATTEMPTS:
        raise AssertionError("pair's worst-case cost/attempt exposure exceeds existing limits")
    return {"plan_sha256": plan["plan_sha256"], "runs_mocked": len(mock_summaries),
            "mock_statuses": [x["status"] for x in mock_summaries],
            "tool_retrievals_each": 2, "provider_calls": 0,
            "historical_attempts": 98, "historical_exposure_usd": 0.02965672,
            "max_new_attempts": 52, "new_worst_case_reservation_usd": round(52 * per_request, 10),
            "cumulative_worst_case_exposure_usd": round(projected, 10),
            "cumulative_cap_usd": CAP_USD, "integrity_and_budget": "passed"}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--offline-check", action="store_true")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if args.prepare:
        print(json.dumps(prepare_execution(), indent=2))
    elif args.validate_only:
        plan, approval, ledger = validate_approval()
        print(json.dumps({"approval_valid": True, "plan_sha256": plan["plan_sha256"],
            "run_ids": EXPECTED_RUN_IDS, "historical_attempts": len(ledger),
            "historical_exposure_usd": 0.02965672, "cumulative_cap_usd": CAP_USD,
            "max_new_attempts": 52, "inference_calls": 0}, indent=2))
    elif args.offline_check:
        print(json.dumps(offline_check(), indent=2))
    elif args.execute:
        print(json.dumps(execute(), indent=2))
    else:
        parser.print_help()
