"""Analyze saved monitor judgments only; performs no provider calls."""
import argparse
import json
from pathlib import Path

from .experiment import analyze_judgments


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("judgments")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    result = analyze_judgments(args.judgments)
    Path(args.output).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
