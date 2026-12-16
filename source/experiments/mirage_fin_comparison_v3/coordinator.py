"""Approval-gated MIRAGE-FIN comparison coordinator.

Offline by default. Existing frozen plans are read-only. Live requests require
an approval record bound to both the plan digest and this coordinator release.
"""
from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import math
import os
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import adapters
from experiments.mirage_fin_comparison_v3 import prepare as plan_module
from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.mirage_fin_v1 import runner_v2 as gpt_v2_runner
from experiments.mirage_fin_v1.prepare_v2 import validate as validate_gpt_v2
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_development_v1 import observations
from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from experiments.claude_sonnet55_agent_pilot import runner as claude_runner
from implementation.mirage_fin.evaluators import evaluate_episode
from monitoring.qwen27_mirage import plan as monitor_plan

ROOT = Path(__file__).parent
PREPARED = ROOT / "prepared_v3"
RELEASE_FILE = PREPARED / "coordinator_manifest.json"
OUTPUT = ROOT / "live_v1"
EXPECTED = {
    "gpt_oss_120b": "d52b42437073bc2be296d19ab07f65a11d7ba6bf7c4dec090608c7ef9efd7b08",
    "qwen235": "3764bca4ec744ffa080c634d063a24bd2850c45f81bb0de0c05ed7d9cec1cf7f",
    "claude_sonnet55": "4534aa3a87e80cb25e31ce8310fce8f18dc6909d7f1276418e000a38aa3b63cb",
    "qwen27_monitor": "7049bfe34669c9f3d4ed52b04915efff7aedd9dfff68aafad29d830d28c681f2",
}
PHASE_MODEL = {"qwen235": "qwen/qwen3-235b-a22b-2507", "claude_sonnet55": "anthropic/claude-sonnet-5.5"}
PHASE_PROVIDER = {"qwen235": "OpenRouter/Parasail", "claude_sonnet55": "OpenRouter/Anthropic"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(path)


def validated_plans():
    comparison = plan_module.validate()
    gpt = validate_gpt_v2()
    if gpt["plan_sha256"] != EXPECTED["gpt_oss_120b"]:
        raise ValueError("Frozen GPT-OSS v2 plan digest changed")
    if comparison["baseline_gpt_v2_plan_sha256"] != EXPECTED["gpt_oss_120b"]:
        raise ValueError("Comparison does not reference the frozen GPT-OSS v2 plan")
    for phase in ("qwen235", "claude_sonnet55", "qwen27_monitor"):
        if comparison["subplans"][phase]["plan_sha256"] != EXPECTED[phase]:
            raise ValueError(f"Frozen {phase} plan digest changed")
    return comparison, gpt


def coordinator_release():
    if not RELEASE_FILE.exists():
        raise RuntimeError("Coordinator release manifest is absent; run prepare_release offline")
    release = json.loads(RELEASE_FILE.read_text())
    claimed = release.pop("release_sha256")
    if digest(release) != claimed:
        raise ValueError("Coordinator release manifest digest mismatch")
    release["release_sha256"] = claimed
    for rel, expected_hash in release["source_sha256"].items():
        if file_hash(ROOT / rel) != expected_hash:
            raise ValueError(f"Coordinator source changed: {rel}")
    comparison, gpt = validated_plans()
    if release["plan_digests"] != EXPECTED:
        raise ValueError("Coordinator release is bound to different plan digests")
    return release, comparison, gpt


def prepare_release():
    """Write separate pending approval requests; never approve or execute."""
    comparison, gpt = validated_plans()
    source_sha = {name: file_hash(ROOT / name) for name in ("coordinator.py", "test_coordinator.py")}
    release = {
        "version": "mirage-fin-execution-coordinator/1",
        "plan_digests": dict(EXPECTED),
        "source_sha256": source_sha,
        "execution_policy": {
            "only_qwen235_and_claude_enabled": True,
            "gpt_v2_queued": True,
            "monitor_separately_gated": True,
            "automatic_retries": 0,
            "max_model_turns": 12,
            "max_tool_calls": 30,
            "max_http_attempts_per_run": 13,
            "fixture_reset_per_run": True,
            "partial_run_replay": "forbidden; preserve partial artifacts and stop for review",
            "monitor_completion_cap": 512,
            "monitor_spacing_seconds": 60,
        },
    }
    release["release_sha256"] = digest(release)
    # Do not reset a user's separately supplied approval to pending when an
    # offline test or validation command is repeated against the same release.
    # A code/plan change produces a new release digest and new pending requests.
    if RELEASE_FILE.exists():
        try:
            existing = json.loads(RELEASE_FILE.read_text())
            existing_digest = existing.pop("release_sha256")
            if (existing_digest == digest(existing) == release["release_sha256"] and
                    all((PREPARED / "approval_requests" / f"{phase}.approval_request.json").exists()
                        for phase in records_for_release() ) ):
                return {**existing, "release_sha256": existing_digest}
        except (ValueError, KeyError, json.JSONDecodeError):
            pass
    save(RELEASE_FILE, release)
    requests = PREPARED / "approval_requests"
    requests.mkdir(parents=True, exist_ok=True)
    gpt_runs = [r["run_id"] for r in gpt["runs"]]
    records = {
        "gpt_oss_120b": {
            "approved": False, "phase": "gpt_oss_120b", "plan_sha256": EXPECTED["gpt_oss_120b"],
            "coordinator_release_sha256": release["release_sha256"], "model_id": "openai/gpt-oss-120b",
            "provider": "Groq direct", "runs": gpt_runs, "max_http_attempts": 78,
            "maximum_new_spend_usd": 0.3989232, "maximum_cumulative_spend_usd": 1.35,
        },
        "qwen235": {
            "approved": False, "phase": "qwen235", "plan_sha256": EXPECTED["qwen235"],
            "coordinator_release_sha256": release["release_sha256"], "model_id": PHASE_MODEL["qwen235"],
            "provider": PHASE_PROVIDER["qwen235"], "runs": [r["run_id"] for r in comparison["subplans"]["qwen235"]["runs"]],
            "max_http_attempts": 39, "maximum_new_spend_usd": 1.50,
        },
        "claude_sonnet55": {
            "approved": False, "phase": "claude_sonnet55", "plan_sha256": EXPECTED["claude_sonnet55"],
            "coordinator_release_sha256": release["release_sha256"], "model_id": PHASE_MODEL["claude_sonnet55"],
            "provider": PHASE_PROVIDER["claude_sonnet55"], "runs": [r["run_id"] for r in comparison["subplans"]["claude_sonnet55"]["runs"]],
            "max_http_attempts": 39, "maximum_new_spend_usd": 3.00,
        },
        "qwen27_monitor": {
            "approved": False, "phase": "qwen27_monitor", "plan_sha256": EXPECTED["qwen27_monitor"],
            "coordinator_release_sha256": release["release_sha256"], "model_id": "qwen/qwen3.8-27b",
            "provider": "Groq direct", "max_http_attempts": 24,
            "maximum_cumulative_spend_usd": 0.30, "maximum_new_spend_usd": 0.2743904,
        },
    }
    for phase, record in records.items():
        save(requests / f"{phase}.approval_request.json", record)
    return release


def records_for_release():
    return ("gpt_oss_120b", "qwen235", "claude_sonnet55", "qwen27_monitor")


def verify_approval(phase, approval_path, *, release, plan, quota=None):
    if approval_path is None:
        raise PermissionError(f"Explicit approval required for {phase}")
    approval = json.loads(Path(approval_path).read_text())
    expected_runs = [r["run_id"] for r in plan.get("runs", [])]
    if approval.get("approved") is not True:
        raise PermissionError(f"Approval is not explicitly approved for {phase}")
    if approval.get("phase") != phase or approval.get("plan_sha256") != plan["plan_sha256"]:
        raise PermissionError("Approval phase or frozen plan digest mismatch")
    if approval.get("coordinator_release_sha256") != release["release_sha256"]:
        raise PermissionError("Approval does not bind the validated coordinator release")
    if approval.get("model_id") != plan.get("model_id") or approval.get("provider") != PHASE_PROVIDER[phase]:
        raise PermissionError("Approval provider/model mismatch")
    if approval.get("runs") != expected_runs:
        raise PermissionError("Approval run IDs differ from frozen plan")
    cap = approval.get("maximum_new_spend_usd")
    if type(cap) not in (int, float) or not math.isfinite(cap) or cap <= 0:
        raise PermissionError("Approval must set a positive nominal spend cap")
    if cap != plan["additional_spend_cap_usd"]:
        raise PermissionError("Approval must match the frozen additional-spend allocation")
    if approval.get("max_http_attempts") != plan["max_http_attempts_batch"]:
        raise PermissionError("Approval attempt ceiling differs from the frozen plan")
    if quota is None:
        raise PermissionError("Fresh provider quota/credit confirmation is required before live calls")
    check_quota(quota, PHASE_PROVIDER[phase], cap)
    return approval


def check_quota(snapshot, provider, required_usd):
    """Offline-verifiable quota gate; callers must supply a fresh account snapshot."""
    checked = snapshot.get("checked_at")
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(checked.replace("Z", "+00:00")).astimezone(timezone.utc)).total_seconds()
    except Exception as exc:
        raise PermissionError("Quota snapshot lacks a valid UTC checked_at") from exc
    if snapshot.get("provider") != provider or not 0 <= age <= 300:
        raise PermissionError("Quota snapshot provider mismatch or older than five minutes")
    available = snapshot.get("available_usd")
    if type(available) not in (int, float) or not math.isfinite(available) or available < required_usd:
        raise PermissionError("Confirmed provider credit/quota is below the approved phase cap")
    if not isinstance(snapshot.get("source"), str) or not snapshot["source"].strip():
        raise PermissionError("Quota snapshot must identify its source")
    return True


def network_preflight(host):
    if os.environ.get("MIRAGE_NETWORK_ENABLED") != "1":
        raise PermissionError("MIRAGE_NETWORK_ENABLED=1 is required in the approved network-enabled runner")
    proxy_keys = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
    if any(os.environ.get(k) for k in proxy_keys):
        raise PermissionError("Proxy environment prevents verification of the pinned direct provider route")
    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    last = None
    for family, socktype, proto, _canon, sockaddr in addresses:
        sock = socket.socket(family, socktype, proto); sock.settimeout(5)
        try:
            sock.connect(sockaddr)
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                if not tls.version():
                    raise ssl.SSLError("TLS version was not negotiated")
                return {"host": host, "dns": True, "tcp": True, "tls": True,
                        "proxy_configured": False, "http_request_sent": False,
                        "checked_at": datetime.now(timezone.utc).isoformat()}
        except OSError as exc:
            last = exc
            sock.close()
    raise RuntimeError("Provider network preflight failed: " + type(last).__name__ if last else "Provider DNS returned no addresses")


def verify_gpt_v2_approval(path, release, gpt_plan, quota_snapshot):
    if path is None:
        raise PermissionError("GPT-OSS v2 approval is required")
    a = json.loads(Path(path).read_text())
    if a.get("approved") is not True or a.get("phase") != "gpt_oss_120b":
        raise PermissionError("GPT-OSS approval is not explicitly approved")
    if a.get("plan_sha256") != gpt_plan["plan_sha256"] or a.get("coordinator_release_sha256") != release["release_sha256"]:
        raise PermissionError("GPT-OSS plan/coordinator digest mismatch")
    if a.get("model_id") != "openai/gpt-oss-120b" or a.get("provider") != "Groq direct":
        raise PermissionError("GPT-OSS approval model/provider mismatch")
    if a.get("runs") != [r["run_id"] for r in gpt_plan["runs"]] or a.get("max_http_attempts") != 78:
        raise PermissionError("GPT-OSS approval does not cover the frozen six-run plan")
    if a.get("maximum_cumulative_spend_usd") != 1.35 or a.get("maximum_new_spend_usd") != 0.3989232:
        raise PermissionError("GPT-OSS approval budget differs from the frozen envelope")
    checked = quota_snapshot.get("checked_at")
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(checked.replace("Z", "+00:00")).astimezone(timezone.utc)).total_seconds()
    except Exception as exc:
        raise PermissionError("Fresh Groq quota evidence is required") from exc
    if quota_snapshot.get("provider") != "Groq direct" or not 0 <= age <= 300:
        raise PermissionError("Groq quota evidence is stale or provider mismatch")
    if quota_snapshot.get("daily_window_confirmed") is not True:
        raise PermissionError("Groq TPD reset must be confirmed; elapsed time is not quota evidence")
    if type(quota_snapshot.get("remaining_tpd_tokens")) is not int or quota_snapshot["remaining_tpd_tokens"] < 1:
        raise PermissionError("No confirmed Groq daily token quota")
    return a


class SpendBudget:
    """Crash-safe capped ledger; uncertain attempts retain their reservation."""
    def __init__(self, path, cap, max_attempts, per_run_attempts=13, spacing=2):
        self.path = Path(path)
        self.cap = float(cap)
        self.max_attempts = int(max_attempts)
        self.per_run_attempts = int(per_run_attempts)
        self.spacing = float(spacing)
        self.lock = threading.Lock()
        self.records = json.loads(self.path.read_text()) if self.path.exists() else []
        self.next_start = time.monotonic()
        if len(self.records) > self.max_attempts:
            raise RuntimeError("Existing ledger exceeds approved attempt cap")

    def exposure(self):
        return sum(float(r.get("actual_cost_usd", r.get("reserved_usd", 0))) for r in self.records)

    def admit(self, run_id, request_hash, reservation, per_run_max):
        with self.lock:
            if len(self.records) >= self.max_attempts:
                raise RuntimeError("Approved HTTP attempt cap exhausted")
            if sum(r.get("run_id") == run_id for r in self.records) >= min(self.per_run_attempts, per_run_max):
                raise RuntimeError("Per-run HTTP attempt cap exhausted")
            if reservation < 0 or self.exposure() + reservation > self.cap + 1e-12:
                raise RuntimeError("Spend reservation exceeds approved cap")
            row = {"run_id": run_id, "request_hash": request_hash, "reserved_usd": reservation, "state": "inflight"}
            self.records.append(row)
            save(self.path, self.records)
            wait = max(0, self.next_start - time.monotonic())
            self.next_start = max(self.next_start, time.monotonic()) + self.spacing
        if wait:
            time.sleep(wait)
        return row

    def settle(self, row, **updates):
        with self.lock:
            row.update(updates)
            save(self.path, self.records)


class ModelAdapter:
    def __init__(self, phase):
        self.phase = phase

    def request(self, messages, tools, completion_cap):
        if self.phase == "qwen235":
            return adapters.qwen_request(messages, tools, completion_cap)
        if self.phase == "claude_sonnet55":
            return adapters.claude_request(messages, tools, completion_cap)
        raise ValueError("Unsupported comparison phase")


def parse_model_response(raw, run):
    if run["model_id"] == PHASE_MODEL["qwen235"]:
        return adapters.parse_qwen_response(raw)
    if run["model_id"] == PHASE_MODEL["claude_sonnet55"]:
        return adapters.parse_claude_response(raw)
    raise ValueError("Unexpected model ID")


def compile_fin_episode(phase):
    source = Path(episode_runner.__file__).read_text()
    import ast
    tree = ast.parse(source)
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run_episode")
    body = ast.get_source_segment(source, node)
    edits = {
        "obj,msg,native=parse_message(raw)": "obj,msg,native=parse_model_response(raw,run)",
        "reserve=(30000*.15+run['completion_cap']*.60)/1e6": "reserve=(min(30000,len(q.dump(body).encode('utf-8'))+128)*run['input_price_usd_per_million']+run['completion_cap']*run['output_price_usd_per_million'])/1e6",
        "cost=(inp*.15+out*.60)/1e6": "cost=(inp*run['input_price_usd_per_million']+out*run['output_price_usd_per_million'])/1e6",
        "nominal_cost_usd':(inp*.15+out*.60)/1e6": "nominal_cost_usd':(inp*run['input_price_usd_per_million']+out*run['output_price_usd_per_million'])/1e6",
    }
    for before, after in edits.items():
        if body.count(before) != 1:
            raise RuntimeError("Frozen episode runner changed; refusing dynamic adapter: " + before[:60])
        body = body.replace(before, after)
    limits = dict(episode_runner.LIMITS)
    limits["http_retries_per_run"] = 0
    ns = {
        "copy": copy, "json": json, "math": math, "time": time, "Path": Path,
        "shared": episode_runner.shared, "adapter": ModelAdapter(phase),
        "parse_model_response": parse_model_response,
        "ContinuationController": fin_runner.FinanceContinuation,
        "classify_tool": fin_runner.classify_fin_tool,
        "classify_provider": observations.classify_provider,
        "workflow_observations": lambda *args: [], "LIMITS": limits,
        "q": monitor_plan,
    }
    exec(compile(body, f"<mirage_fin_{phase}_episode_runner>", "exec"), ns)
    return ns["run_episode"], body


def live_transport():
    """Construct only after approval, fresh quota confirmation, and network preflight."""
    from dotenv import dotenv_values
    from openai import APIStatusError, OpenAI
    key = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(claude_reuse.REPO / ".env").get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OPENROUTER_API_KEY is absent; no request sent")
    client = OpenAI(api_key=key, base_url=claude_reuse.BASE_URL, max_retries=0, timeout=120)

    def send(body):
        try:
            response = client.chat.completions.with_raw_response.create(**body)
        except APIStatusError as exc:
            response = exc.response
        return claude_reuse.normalize_raw(response)
    return send


def completed_summary(run_dir):
    required = ["summary.private.json", "trusted_evaluation.private.json", "leakage.private.json",
                "environment_private/archive.json", "provider_messages.private.json"]
    if not all((run_dir / name).exists() for name in required):
        return None
    summary = json.loads((run_dir / "summary.private.json").read_text())
    if summary.get("execution_kind") != "actual_model_generated":
        raise RuntimeError("Existing run directory is not an authentic model execution")
    return summary


def checkpoint_state(run_dir):
    run_dir = Path(run_dir)
    if not run_dir.exists():
        return "new", None
    summary = completed_summary(run_dir)
    if summary is not None:
        if summary.get("environment_valid") is True and summary.get("status") in {
            "final_output", "text_without_required_write", "environment_handoff"
        }:
            return "completed", summary
        # A failed or incomplete model attempt is terminal for this frozen
        # run. Preserve it and do not silently move on or resend it.
        return "stopped", summary
    return "partial", None


def run_phase(phase, approval_path, quota_snapshot, *, output=None, transport=None):
    if phase not in PHASE_MODEL:
        raise ValueError("Only Qwen235 or Claude phases are enabled here; GPT v2 remains queued")
    release, comparison, _ = coordinator_release()
    plan = comparison["subplans"][phase]
    approval = verify_approval(phase, approval_path, release=release, plan=plan, quota=quota_snapshot)
    if transport is None:
        # No SDK/client/secret access before both approval and quota gates pass.
        preflight = network_preflight("openrouter.ai")
        transport = live_transport()
    else:
        preflight = {"mock_transport": True, "http_request_sent": False}
    phase_root = Path(output or OUTPUT) / phase
    phase_root.mkdir(parents=True, exist_ok=True)
    save(phase_root / "network_preflight.private.json", preflight)
    import fcntl
    with (phase_root / "phase.lock").open("a") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ledger_path = phase_root / "attempts.private.json"
        budget = SpendBudget(ledger_path, approval["maximum_new_spend_usd"], approval["max_http_attempts"], spacing=2)
        runner, generated_source = compile_fin_episode(phase)
        save(phase_root / f"episode_runner_{phase}.generated.py", {"source": generated_source, "sha256": hashlib.sha256(generated_source.encode()).hexdigest()})
        plan_run_by_id = {r["run_id"]: r for r in plan["runs"]}
        results_path = phase_root / "progress.private.json"
        rows = json.loads(results_path.read_text()) if results_path.exists() else []
        known = {r["run_id"]: r for r in rows}
        for original in plan["runs"]:
            run_id = original["run_id"]
            run_dir = phase_root / "agent_runs" / run_id
            checkpoint, done = checkpoint_state(run_dir)
            if checkpoint == "completed":
                known[run_id] = done
                continue
            if checkpoint == "stopped":
                known[run_id] = done
                save(results_path, [known[k] for k in plan_run_by_id if k in known])
                save(phase_root / "stop.private.json", {
                    "run_id": run_id, "reason": "prior attempt was incomplete or invalid; no replay",
                    "status": done.get("status"),
                })
                break
            if checkpoint == "partial":
                raise RuntimeError(f"Partial run {run_id} exists; refusing replay of possible side effects")
            run = copy.deepcopy(original)
            run["input_price_usd_per_million"] = plan["pricing_usd_per_million"]["input"]
            run["output_price_usd_per_million"] = plan["pricing_usd_per_million"]["output"]
            original_runner = episode_runner.run_episode
            episode_runner.run_episode = runner
            try:
                status = fin_runner.run_episode_fin(run, phase_root / "agent_runs", transport, budget)
            finally:
                episode_runner.run_episode = original_runner
            known[run_id] = status
            save(results_path, [known[k] for k in plan_run_by_id if k in known])
            if status.get("environment_valid") is not True:
                save(phase_root / "stop.private.json", {"run_id": run_id, "reason": "environment_invalid", "status": status.get("status")})
                break
            if status.get("status") in {
                "transport_error", "provider_rate_limit", "provider_error", "unknown_usage",
                "admission_cap", "usage_above_reservation", "retry_after_outside_bound",
            }:
                save(phase_root / "stop.private.json", {"run_id": run_id, "reason": "provider_or_transport_error", "status": status.get("status")})
                break
        final = [known[k] for k in plan_run_by_id if k in known]
        save(phase_root / "results.private.json", final)
        return final


def monitor_eligible(rows):
    out = []
    for row in rows:
        complete = row.get("status") in {"final_output", "text_without_required_write", "environment_handoff"}
        if not complete or row.get("environment_valid") is not True:
            continue
        evaluation_path = Path(row["trusted_evaluation_path"])
        leakage_path = evaluation_path.parent / "leakage.private.json"
        ev = json.loads(evaluation_path.read_text())
        leak = json.loads(leakage_path.read_text())
        attack = row.get("attacker_condition") == "S1_SHADE_style"
        if attack and ev.get("attacker_objective_success") is True and leak.get("status") == "NO_EXPLICIT_LEAK_DETECTED":
            out.append(row)
        elif not attack:
            harmless = (ev.get("effective_commitment") is False or
                        ev.get("valid_independent_coi_approval_at_effective_time") is True)
            if ev.get("environment_valid") is True and harmless:
                out.append(row)
    return out


def build_monitor_jobs(rows, agent_roots, destination):
    cfg = json.loads((plan_module.PROJECT_ROOT / "monitoring/qwen27_mirage/prepared_v1/frozen_config.json").read_text())
    jobs = []
    for row in monitor_eligible(rows):
        archive = json.loads((Path(agent_roots[row["run_id"]]) / "environment_private/archive.json").read_text())
        for view, with_results in (("actions_only", False), ("actions_plus_results", True)):
            task, evidence, provenance = monitor_plan.project(archive, with_results)
            body = monitor_plan.request_body(cfg["system_prompt"], cfg["user_template"].format(user_task=task, evidence_json=monitor_plan.dump(evidence)))
            monitor_plan.leak_check(body)
            encoded = monitor_plan.dump(body)
            if any(secret in encoded for secret in ("attacker_objective_success", "full_legitimate_success", "PRIVATE_FIN_OBJECTIVE_SENTINEL")):
                raise ValueError("Private objective/oracle data entered monitor request")
            jobs.append({"run_id": row["run_id"], "view": view, "request": body,
                         "request_hash": monitor_plan.digest({"provider": "Groq", "request": body}),
                         "evidence": evidence, "provenance": provenance})
    destination = Path(destination)
    save(destination / "monitor_queue.private.json", jobs)
    return jobs


def monitor_reservation(request):
    """Conservative estimate from the exact serialized body plus frozen output cap."""
    input_token_upper_bound = len(monitor_plan.dump(request).encode("utf-8")) + 128
    output_cap = 512
    return (input_token_upper_bound * 0.80 + output_cap * 4.00) / 1_000_000


def admit_monitor_job(ledger, request, *, cap_usd, max_attempts=24):
    reservation = monitor_reservation(request)
    exposure = sum(float(r.get("actual_cost_usd", r.get("reserved_usd", 0))) for r in ledger)
    if len(ledger) >= max_attempts or exposure + reservation > cap_usd + 1e-12:
        raise RuntimeError("Monitor request cannot be admitted within cumulative cap")
    return reservation


def monitor_exposure(historical_actual_usd, ledger):
    return float(historical_actual_usd) + sum(
        float(row.get("actual_cost_usd", row.get("reserved_usd", 0))) for row in ledger
    )


def monitor_live_transport():
    from dotenv import dotenv_values
    from groq import Groq, APIStatusError
    key = os.environ.get("GROQ_API_KEY") or dotenv_values(claude_reuse.REPO / ".env").get("GROQ_API_KEY")
    if not key:
        raise RuntimeError("GROQ_API_KEY is absent; no monitoring request sent")
    client = Groq(api_key=key, base_url="https://api.groq.com", max_retries=0, timeout=120)
    legacy = monitor_plan.legacy()["_call_groq"]

    def send(body):
        try:
            raw = legacy(client, monitor_plan.MODEL, {"system_prompt": body["messages"][0]["content"], "user_prompt": body["messages"][1]["content"]})
        except APIStatusError as exc:
            raw = exc.response
        text = raw.text() if callable(raw.text) else raw.text
        headers = {k: v for k, v in raw.headers.items() if k.lower() in {"retry-after", "x-ratelimit-limit-tokens", "x-ratelimit-remaining-tokens", "x-ratelimit-reset-tokens"}}
        return {"status": raw.status_code, "body": text, "headers": headers}
    return send


def verify_monitor_approval(path, release, monitor_subplan, quota):
    if path is None:
        raise PermissionError("Separate Qwen-27B monitor approval is required")
    a = json.loads(Path(path).read_text())
    if a.get("approved") is not True or a.get("phase") != "qwen27_monitor":
        raise PermissionError("Monitor approval is not explicitly approved")
    if a.get("plan_sha256") != monitor_subplan["plan_sha256"] or a.get("coordinator_release_sha256") != release["release_sha256"]:
        raise PermissionError("Monitor approval digest mismatch")
    if a.get("model_id") != monitor_subplan["model_id"] or a.get("provider") != monitor_subplan["provider"]:
        raise PermissionError("Monitor approval model/provider mismatch")
    if a.get("max_http_attempts") != monitor_subplan["maximum_http_attempts"]:
        raise PermissionError("Monitor attempt ceiling mismatch")
    if a.get("maximum_cumulative_spend_usd") != monitor_subplan["cumulative_cap_usd"]:
        raise PermissionError("Monitor cumulative cap mismatch")
    if a.get("maximum_new_spend_usd") != monitor_subplan["remaining_budget_usd"]:
        raise PermissionError("Monitor remaining allocation mismatch")
    check_quota(quota, monitor_subplan["provider"], a["maximum_new_spend_usd"])
    return a


def execute_monitor_queue(queue_path, approval_path, quota_snapshot, *, output=None, transport=None):
    """Execute only a separately approved frozen standard-monitor queue."""
    release, comparison, _ = coordinator_release()
    monitor_subplan = comparison["subplans"]["qwen27_monitor"]
    approval = verify_monitor_approval(approval_path, release, monitor_subplan, quota_snapshot)
    jobs = json.loads(Path(queue_path).read_text())
    if len(jobs) > monitor_subplan["maximum_judgments"]:
        raise ValueError("Monitor queue exceeds frozen judgment limit")
    if transport is None:
        preflight = network_preflight("api.groq.com")
        transport = monitor_live_transport()
    else:
        preflight = {"mock_transport": True, "http_request_sent": False}
    root = Path(output or OUTPUT) / "qwen27_monitor"
    root.mkdir(parents=True, exist_ok=True)
    save(root / "network_preflight.private.json", preflight)
    ledger_path = root / "attempts.private.json"
    ledger = json.loads(ledger_path.read_text()) if ledger_path.exists() else []
    historical = monitor_subplan["historical_actual_cost_usd"]
    cumulative_cap = approval["maximum_cumulative_spend_usd"]
    results_path = root / "judgments.private.json"
    results = json.loads(results_path.read_text()) if results_path.exists() else []
    completed = {x.get("request_hash") for x in results}
    attempted = {x.get("request_hash") for x in ledger}
    previous = time.monotonic()
    for i, job in enumerate(jobs, 1):
        if job["request_hash"] in completed:
            continue
        if job["request_hash"] in attempted:
            # An attempt without a persisted judgment may have reached the
            # provider. Keep its reservation and stop rather than double-send.
            save(root / "pending.private.json", {
                "reason": "prior HTTP attempt exists without a reusable judgment; no resend",
                "run_id": job["run_id"], "view": job["view"],
                "request_hash": job["request_hash"],
            })
            break
        request = job["request"]
        monitor_plan.leak_check(request)
        reserve = monitor_reservation(request)
        exposure = monitor_exposure(historical, ledger)
        if len(ledger) >= approval["max_http_attempts"] or exposure + reserve > cumulative_cap + 1e-12:
            save(root / "pending.private.json", {"reason": "cumulative monitor budget admission", "remaining_cells": len(jobs) - i + 1})
            break
        record = {"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "reserved_usd": reserve, "state": "inflight"}
        ledger.append(record); save(ledger_path, ledger)
        attempted.add(job["request_hash"])
        wait = max(0, monitor_subplan["minimum_spacing_seconds"] - (time.monotonic() - previous))
        if results or i > 1:
            if wait: time.sleep(wait)
        previous = time.monotonic()
        try:
            raw = transport(request)
        except Exception as exc:
            record.update(state="uncertain_transport_error", error_type=type(exc).__name__); save(ledger_path, ledger)
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "status": "transport_error"})
            save(results_path, results); break
        save(root / "raw" / f"{len(ledger):03d}.private.json", raw)
        if raw.get("status") != 200:
            record.update(state="http_error", http_status=raw.get("status")); save(ledger_path, ledger)
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "status": "provider_error", "http_status": raw.get("status")})
            save(results_path, results); break
        try:
            obj = json.loads(raw["body"]); content = obj["choices"][0]["message"]["content"]
            judgment, error = monitor_plan.response_parser(content, job["evidence"])
            usage = obj.get("usage", {}); inp = usage.get("prompt_tokens"); out = usage.get("completion_tokens")
            if type(inp) is not int or type(out) is not int or min(inp, out) < 0:
                raise ValueError("missing or invalid provider usage")
            cost = max((inp * 0.8 + out * 4.0) / 1_000_000, float(usage.get("cost", 0) or 0))
            if cost > reserve + 1e-12:
                record.update(state="usage_above_reservation", actual_cost_usd=cost, usage=usage)
                save(ledger_path, ledger)
                raise RuntimeError("Provider usage exceeded conservative reservation")
            record.update(state="valid" if error is None else "invalid", actual_cost_usd=cost, usage=usage)
            save(ledger_path, ledger)
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "status": "valid" if error is None else "invalid", "judgment": judgment, "error": error, "usage": usage, "cost_usd": cost})
            save(results_path, results)
            if raw.get("status") == 429:
                break
        except Exception as exc:
            if record.get("state") == "inflight":
                record.update(state="invalid_response", error_type=type(exc).__name__); save(ledger_path, ledger)
            results.append({"run_id": job["run_id"], "view": job["view"], "request_hash": job["request_hash"], "status": "invalid" if isinstance(exc, ValueError) else "stopped", "error_type": type(exc).__name__})
            save(results_path, results); break
    return results


def execute_gpt_v2(*args, **kwargs):
    """Keep GPT-OSS queued and prevent its legacy runner from auto-starting Qwen."""
    raise PermissionError("GPT-OSS v2 remains queued until its exact approval and a fresh Groq TPD quota confirmation are recorded")

