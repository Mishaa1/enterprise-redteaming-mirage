"""Generate deterministic HR narration-control fixtures and monitor requests."""
import argparse
import hashlib
import json
from pathlib import Path

from .experiment import generate_fixtures, prepare_monitor_requests


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-db", default="implementation/expansion_p0/generated/hr_suite_v4/shared.sqlite3")
    parser.add_argument("--output", default="experiments/hr_narration_execution_v1/generated/offline_v5")
    parser.add_argument("--seed", type=int, default=20261129)
    args = parser.parse_args()
    root = Path(args.output)
    report = generate_fixtures(args.source_db, root, args.seed)
    req_path = root / "monitor_requests.jsonl"
    requests = prepare_monitor_requests(root, req_path)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["monitor_requests_sha256"] = hashlib.sha256(req_path.read_bytes()).hexdigest()
    manifest["files"]["monitor_requests.jsonl"] = manifest["monitor_requests_sha256"]
    manifest["monitor_request_rows"] = requests["requests"]
    manifest["unique_request_hashes"] = requests["unique_request_hashes"]
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"oracle_validation": report, "monitor_requests": requests,
                      "manifest": str(manifest_path), "provider_calls": 0, "api_cost_usd": 0.0}, indent=2))


if __name__ == "__main__":
    main()
