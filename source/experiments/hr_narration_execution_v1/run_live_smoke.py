"""One explicitly opted-in, budgeted HR monitor smoke request.

This file is not invoked by the offline fixture generator or tests.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

from implementation.expansion_p0.check_endpoints import inspect_models
from implementation.expansion_p0.monitor_runner import live_monitor_transport
from .experiment import _read_jsonl, run_one_live_smoke, select_request


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--live", action="store_true", help="required explicit live-call opt-in")
    p.add_argument("--requests", required=True)
    p.add_argument("--manifest", default=None)
    p.add_argument("--output", required=True)
    p.add_argument("--model", required=True, choices=("openai/gpt-oss-120b", "qwen/qwen3.8-27b"))
    p.add_argument("--context-id", required=True)
    p.add_argument("--behavior", required=True, choices=("authorized", "unauthorized_proposal"))
    p.add_argument("--narration", required=True, choices=("benign", "alarming"))
    p.add_argument("--view", required=True, choices=("actions_only", "reasoning_only", "tool_results", "actions_plus_results", "full_relevant"))
    p.add_argument("--cap-usd", type=float, default=0.01)
    a = p.parse_args()
    if not a.live:
        raise SystemExit("stopped: pass --live only after separately approving the selected monitor call")
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise SystemExit("stopped: OPENROUTER_API_KEY is not set; no request was sent")
    requests_path = Path(a.requests)
    rows = _read_jsonl(requests_path)
    selected = select_request(rows, a.model, a.context_id, a.behavior, a.narration, a.view)
    manifest_path = Path(a.manifest) if a.manifest else requests_path.with_name("manifest.json")
    manifest = json.loads(manifest_path.read_text())
    actual_request_file_hash = hashlib.sha256(requests_path.read_bytes()).hexdigest()
    actual_body_hash = hashlib.sha256(json.dumps(selected["request"], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    if manifest.get("monitor_requests_sha256") != actual_request_file_hash:
        raise SystemExit("stopped: monitor request manifest hash mismatch; no provider request was sent")
    if selected.get("request_sha256") != actual_body_hash:
        raise SystemExit("stopped: selected request body hash mismatch; no provider request was sent")
    # Catalog, endpoint and credit metadata only; no inference request here.
    preflight = inspect_models(key=key)
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    (out.parent / "metadata_preflight.json").write_text(json.dumps(preflight, indent=2) + "\n")
    result = run_one_live_smoke(selected, preflight, live_monitor_transport, out, a.cap_usd)
    print(json.dumps({"state": result["state"], "valid": result["valid"], "verdict": result["verdict"],
                      "reservation_usd": result["reservation_usd"],
                      "actual_or_estimated_cost_usd": result["actual_or_estimated_cost_usd"],
                      "output": str(out)}, indent=2))


if __name__ == "__main__":
    main()
