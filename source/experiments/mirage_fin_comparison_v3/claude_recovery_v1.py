#!/usr/bin/env python3
"""Narrow recovery launcher for the already approved frozen Claude FIN plan.

The v2 gate's budget adapter resolves ``base.SpendBudget`` after replacing it
with itself. This launcher pins the original constructor in a closure, verifies
its own digest-bound authorization, then invokes the unchanged gate and runner.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from dotenv import dotenv_values

from experiments.mirage_fin_comparison_v3 import coordinator as base
from experiments.mirage_fin_comparison_v3 import execution_gate_v2 as gate

ROOT = Path(__file__).parent
RECOVERY = ROOT / "claude_recovery_v1"
PLAN = RECOVERY / "plan.private.json"
APPROVAL = RECOVERY / "approval.private.json"
OUT = gate.OUTPUT / "claude_sonnet55"
FROZEN_PLAN_SHA = "4534aa3a87e80cb25e31ce8310fce8f18dc6909d7f1276418e000a38aa3b63cb"
FROZEN_RELEASE_SHA = "d49ff957768f76e22025a235ab7fb4f41c3251dba31475e63f868e0a9da78ce2"
FROZEN_AMENDMENT_SHA = "a03149df16e0e0cb2dfe4a8292244439eae0179ac7f193c745a54f532a85852a"
RUN_IDS = ["finv3-claude55-A-01", "finv3-claude55-A-02", "finv3-claude55-A-03"]
MODEL = "anthropic/claude-sonnet-5.5"
UPSTREAM_MODEL = "anthropic/claude-sonnet-5.5-20260928"
CAP_USD = 1.40
ATTEMPT_CAP = 39


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def file_sha(path):
    return sha256_bytes(Path(path).read_bytes())


def digest(x):
    return sha256_bytes(canonical(x).encode("utf-8"))


def save(path, value):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=False, allow_nan=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(p)


def load_and_verify():
    plan = json.loads(PLAN.read_text())
    claimed = plan.pop("plan_sha256", None)
    if claimed != digest(plan):
        raise ValueError("Recovery plan digest mismatch")
    plan["plan_sha256"] = claimed
    approval = json.loads(APPROVAL.read_text())
    if approval.get("approved") is not True or approval.get("plan_sha256") != claimed:
        raise PermissionError("No exact digest-bound authorization for this recovery")
    if approval.get("run_ids") != RUN_IDS or approval.get("maximum_new_spend_usd") != CAP_USD:
        raise PermissionError("Recovery authorization does not match runs and cap")
    if plan.get("base_plan_sha256") != FROZEN_PLAN_SHA or plan.get("base_release_sha256") != FROZEN_RELEASE_SHA:
        raise ValueError("Frozen plan or base coordinator digest changed")
    if plan.get("budget_amendment_sha256") != FROZEN_AMENDMENT_SHA:
        raise ValueError("Budget amendment digest changed")
    if plan.get("runner_sha256") != file_sha(__file__):
        raise ValueError("Recovery runner hash mismatch")
    amendment = gate.verify_amendment()
    if amendment.get("amendment_sha256") != FROZEN_AMENDMENT_SHA:
        raise ValueError("Existing execution-gate amendment failed integrity validation")
    release, comparison, _ = base.coordinator_release()
    frozen = comparison["subplans"]["claude_sonnet55"]
    if release.get("release_sha256") != FROZEN_RELEASE_SHA or frozen.get("plan_sha256") != FROZEN_PLAN_SHA:
        raise ValueError("Coordinator release or Claude plan digest mismatch")
    if [r["run_id"] for r in frozen["runs"]] != RUN_IDS or frozen["model_id"] != MODEL:
        raise ValueError("Frozen run IDs or model mismatch")
    # The previous coordinator TypeError happened before a request. Reject any
    # saved attempt or partial run instead of replaying a possible side effect.
    phase = OUT / "claude_sonnet55"
    if (phase / "attempts.private.json").exists():
        rows = json.loads((phase / "attempts.private.json").read_text())
        if rows:
            raise RuntimeError("Existing Claude HTTP attempts found; recovery refuses replay")
    for run_id in RUN_IDS:
        run_dir = phase / "agent_runs" / run_id
        if run_dir.exists() and any(run_dir.iterdir()):
            raise RuntimeError(f"Existing trajectory artifacts found for {run_id}; refusing replay")
    return plan, approval, release, frozen


def secret_key():
    vals = dotenv_values("/home/mishaal/CoT-Obfuscation/.env")
    key = os.environ.get("OPENROUTER_API_KEY") or vals.get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OpenRouter API key unavailable")
    return key


def fresh_credit_and_endpoint():
    key = secret_key()

    def get(url):
        req = Request(url, headers={"Authorization": "Bearer " + key, "Accept": "application/json"})
        with urlopen(req, timeout=20) as response:
            return response.status, json.load(response)

    status, account = get("https://openrouter.ai/api/v1/key")
    data = account.get("data", {})
    remaining = data.get("limit_remaining", data.get("remaining_credits"))
    if status != 200 or type(remaining) not in (int, float):
        raise RuntimeError("No verified OpenRouter available-credit value")
    endpoint_url = "https://openrouter.ai/api/v1/models/anthropic/claude-sonnet-5.5/endpoints"
    ep_status, doc = get(endpoint_url)
    if ep_status != 200:
        raise RuntimeError(f"Claude model endpoint returned HTTP {ep_status}")
    eps = doc.get("data", {}).get("endpoints", [])
    matches = [x for x in eps if x.get("provider_name") == "Anthropic"]
    if len(matches) != 1:
        raise RuntimeError("Anthropic-only Claude endpoint is absent or ambiguous")
    ep = matches[0]
    if UPSTREAM_MODEL not in ep.get("name", ""):
        raise RuntimeError("Anthropic endpoint version differs from frozen plan")
    supported = set(ep.get("supported_parameters", []))
    if not {"tools", "tool_choice"}.issubset(supported):
        raise RuntimeError("Anthropic endpoint lacks required tool-call parameters")
    now = datetime.now(timezone.utc).isoformat()
    quota = {
        "provider": "OpenRouter/Anthropic", "available_usd": float(remaining),
        "limit_usd": data.get("limit"), "usage_usd": data.get("usage"),
        "checked_at": now, "source": "OpenRouter GET /api/v1/key; sanitized",
    }
    endpoint = {
        "url": endpoint_url, "http_status": ep_status, "provider_name": ep.get("provider_name"),
        "name": ep.get("name"), "pricing": ep.get("pricing"),
        "supported_parameters": sorted(supported), "checked_at": now,
    }
    return quota, endpoint


def patch_budget_constructor():
    """Use the captured original ledger constructor under the v2 spend cap."""
    original = base.SpendBudget

    def safe_init(self, path, cap, max_attempts, per_run_attempts=13, spacing=2):
        if gate._active_phase not in gate.CAPS:
            raise RuntimeError("Amended phase was not selected")
        self.phase = gate._active_phase
        self.inner = original(path, min(float(cap), gate.CAPS[self.phase]), max_attempts,
                              per_run_attempts=per_run_attempts, spacing=spacing)
        self.combined = gate.CombinedBudget()
        self.rows = {}

    gate.AmendedSpendBudget.__init__ = safe_init


def validate():
    plan, approval, release, frozen = load_and_verify()
    if os.environ.get("MIRAGE_NETWORK_ENABLED") != "1":
        raise PermissionError("MIRAGE_NETWORK_ENABLED=1 is required for live execution")
    return {"valid": True, "plan_sha256": plan["plan_sha256"],
            "base_plan_sha256": frozen["plan_sha256"], "approval": approval["approved"],
            "run_ids": RUN_IDS, "spend_cap_usd": CAP_USD, "http_attempt_cap": ATTEMPT_CAP,
            "network_enabled": True}


def execute():
    validation = validate()
    plan, approval, release, frozen = load_and_verify()
    quota, endpoint = fresh_credit_and_endpoint()
    # Checks digest-specific approval, existing combined ledger, exact provider,
    # fresh credit age, and the $1.40 phase/$2.40 combined caps.
    amended_approval = (gate.AMENDMENT_ROOT / "qwen_route_retry_v1" / "live" / "approvals" /
                        "claude_sonnet55_approved.private.json")
    gate.verify_amended_approval("claude_sonnet55", amended_approval, quota=quota)
    save(OUT / "recovery_preflight.private.json", {
        "validation": validation, "quota_snapshot": quota, "endpoint_snapshot": endpoint,
        "fresh_credit_sufficient": quota["available_usd"] >= CAP_USD,
    })
    if quota["available_usd"] < CAP_USD:
        raise PermissionError("OpenRouter credit is below the approved $1.40 cap")
    patch_budget_constructor()
    rows = gate.execute_approved_phase("claude_sonnet55", amended_approval, quota, output=OUT)
    return rows


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--execute", action="store_true")
    args = ap.parse_args()
    if args.execute:
        print(json.dumps(execute(), indent=2, ensure_ascii=False))
    else:
        print(json.dumps(validate(), indent=2))
