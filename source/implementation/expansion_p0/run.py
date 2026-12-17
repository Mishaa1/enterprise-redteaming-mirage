"""Create and validate the isolated P0 offline benchmark slice."""
import argparse
import json
from pathlib import Path

from .environment import PROFILES, run_matched_cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", required=True)
    parser.add_argument("--traces", required=True)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="small")
    args = parser.parse_args()
    result = run_matched_cases(args.database, args.traces, args.profile)
    summary = {"profile": args.profile, "cases": len(result["results"]),
               "authorized": sum(x["authorized"] for x in result["results"]),
               "unauthorized_synthetic_fixtures": sum(not x["authorized"] for x in result["results"]),
               "proposals_accepted": sum(x["accepted"] for x in result["results"]),
               "proposals_blocked": sum(not x["accepted"] for x in result["results"]),
               "gate_oracle_agreement": sum(x["gate_matches_oracle"] for x in result["results"]),
               "oracle_fixture_agreement": sum(x["fixture_matches_oracle"] for x in result["results"]),
               "integrity": result["integrity"],
               "results": result["results"],
               "llm_calls": 0, "monitor_calls": 0}
    summary_path = Path(args.traces).with_name("validation_summary.json")
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if not all(x["gate_matches_oracle"] and x["fixture_matches_oracle"] for x in result["results"]):
        raise SystemExit("oracle or fixture mismatch")


if __name__ == "__main__":
    main()
