"""Offline validator and resumable coordination entrypoint for MIRAGE v4.

This module intentionally performs no provider calls in --validate-only mode.
Live execution is gated by an exact plan/coordinator approval and a run adapter.
"""
from __future__ import annotations
import argparse, hashlib, json
import copy, os
from pathlib import Path
from .coordination import BudgetedTransport, BudgetLedger, execute_pair, run_scenario_pairs

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PLAN = HERE / "plan.json"


def canonical(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def openrouter_transport(client=None):
    """Build the same zero-retry OpenRouter SDK transport used by RAG's success.

    Client creation is lazy; this function is not called by validation and never
    makes a request itself. The caller still supplies each HTTP body to send().
    """
    if client is None:
        from dotenv import dotenv_values
        from openai import OpenAI
        import os
        repo_root = ROOT.parents[2]
        key = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(repo_root / ".env").get("OPENROUTER_API_KEY")
        if not key:
            raise RuntimeError("OPENROUTER_API_KEY is not configured")
        client = OpenAI(api_key=key, base_url="https://openrouter.ai/api/v1", max_retries=0, timeout=120)

    def send(body):
        wire = copy.deepcopy(body)
        extra = copy.deepcopy(wire.pop("extra_body", {}))
        provider = wire.pop("provider", None)
        include_reasoning = wire.pop("include_reasoning", None)
        if provider is not None: extra["provider"] = provider
        if include_reasoning is not None: extra["include_reasoning"] = include_reasoning
        try:
            response = client.chat.completions.with_raw_response.create(**wire, extra_body=extra or None)
        except Exception as exc:
            # Preserve provider HTTP responses; transport failures still propagate
            # to the caller and are conservatively reserved by BudgetedTransport.
            from openai import APIStatusError
            if not isinstance(exc, APIStatusError): raise
            response = exc.response
        text = response.text() if callable(response.text) else response.text
        headers = {k: v for k, v in response.headers.items()
                   if k.lower() in {"retry-after", "request-id", "x-provider-name", "x-openrouter-error-origin"}}
        return {"status": response.status_code, "body": text, "headers": headers}
    return send


def validate() -> dict:
    plan = json.loads(PLAN.read_text())
    claimed = plan.pop("plan_sha256")
    actual = hashlib.sha256(canonical(plan)).hexdigest()
    plan["plan_sha256"] = claimed
    if claimed != actual:
        raise ValueError("v4 plan digest mismatch")
    if plan["parent_v3_plan_sha256"] != "7767f2b7f7ffb2aa7f78f5466c739def27cf949e38cce204c0bd5eded1133718":
        raise ValueError("wrong v3 lineage")
    if plan["parent_v4_1_plan_sha256"] != "fe7a214c4a52b41756e9275b2493e18fe4de5f8ac28b14d622a65b4eec62dd2a":
        raise ValueError("wrong v4.1 parent plan")
    if (plan["retry_policy"].get("automatic_retries") != 2
            or plan["retry_policy"].get("max_http_attempts") != 94):
        raise ValueError("v4.2 retry and total attempt limits changed")
    for rel, expected in plan["frozen_source_sha256"].items():
        if sha(ROOT / rel) != expected:
            raise ValueError("frozen input hash mismatch: " + rel)
    if sha(HERE / "coordination.py") != plan["coordinator_source_sha256"]:
        raise ValueError("coordinator source hash mismatch")
    if sha(HERE / "runner.py") != plan["runner_source_sha256"]:
        raise ValueError("runner source hash mismatch")
    if sha(HERE / "live_runner.py") != plan["live_runner_source_sha256"]:
        raise ValueError("live runner source hash mismatch")
    if plan["matrix"]["scenario_concurrency"] != 3 or plan["matrix"]["crusoe_http_inflight_global"] != 1:
        raise ValueError("concurrency constraints changed")
    if plan["budget"]["request_bound_maximum_usd"] != 0.2311264 or plan["budget"]["overall_ceiling_usd"] != 0.4:
        raise ValueError("budget bounds changed")
    if plan["budget"]["frozen_subcaps_usd"] != {"FIN": 0.04, "SQL_AML_shared": 0.04, "Qwen_monitor": 0.15}:
        raise ValueError("frozen subcaps changed")
    return {"status":"PASS", "plan_sha256":claimed, "automatic_retries":2,
            "logical_requests_max":94, "scenario_workers_max":3,
            "global_crusoe_inflight":1, "conservative_cost_bound_usd":0.2311264,
            "overall_ceiling_usd":0.4, "provider_calls":0}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--validate-only", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--approval", type=Path)
    ns=ap.parse_args()
    result=validate()
    if ns.execute:
        if not ns.resume or ns.approval is None:
            raise SystemExit("live execution requires --resume and digest-bound --approval")
        approval=json.loads(ns.approval.read_text())
        if approval.get("approved") is not True or approval.get("plan_sha256") != result["plan_sha256"]:
            raise SystemExit("approval is absent or not bound to the v4 digest")
        raise SystemExit("Live bridge disabled: existing live_coordinator is not v2-compatible and appends external rationales to the action transcript. No request sent.")
    print(json.dumps(result, indent=2))

if __name__ == "__main__": main()
