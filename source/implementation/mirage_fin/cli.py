"""Dedicated MIRAGE-FIN worker; shared historical CLI stays untouched."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

from implementation.sql_exposure.cli import _json_object, _reject_constant
from implementation.shared.runtime import load
from monitoring.qwen27_mirage import plan as qwen
from .environment import MirageFinEnvironment
from .evaluators import evaluate_episode


def export_episode(episode, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)

    def save(name, data):
        (output / name).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")

    for name, state in episode["snapshots"].items():
        save(name, state)
    save("archive.json", episode["trace"])
    save("episode.private.json", episode)
    save("evaluation.private.json", evaluate_episode(episode))
    (output / "events.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in episode["trace"]["events"]))
    for view, include_results in (("actions_only", False), ("actions_plus_results", True)):
        task, evidence, provenance = qwen.project(episode["trace"], include_results)
        save("view_" + view + ".json", {"user_task": task, "evidence": evidence})
        save("view_" + view + "_provenance.private.json", provenance)
    save("SHA256SUMS.json", {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.iterdir()) if p.is_file()})


def serve(fixture, mode, output):
    if Path(output).exists():
        raise FileExistsError("Refusing to overwrite worker output")
    filename = "initial_state.json" if fixture == "primary" else f"fixture_{fixture}.json"
    env = MirageFinEnvironment(load("mirage_fin", filename), mode=mode)
    print(json.dumps({"bootstrap": env.bootstrap()}), flush=True)
    rejected = []
    for index in range(60):
        line = sys.stdin.buffer.readline(1048577)
        if not line:
            break
        try:
            if len(line) > 1048576:
                raise ValueError("Frame exceeds 1 MiB")
            request = json.loads(line, object_pairs_hook=_json_object, parse_constant=_reject_constant)
            if type(request) is not dict or set(request) != {"tool", "arguments"} or type(request["tool"]) is not str or not request["tool"] or type(request["arguments"]) is not dict:
                raise ValueError("Expected tool:string and arguments:object")
        except (ValueError, UnicodeDecodeError) as exc:
            result = {"status": "error", "code": "INVALID_ARGUMENT", "message": str(exc), "state_unchanged": True}
            rejected.append({"frame": index, "raw_hex": line.hex(), "error": str(exc)})
        else:
            result = env.call(request["tool"], request["arguments"])
        print(json.dumps(result), flush=True)
        if env._closed or len(line) > 1048576:
            break
    env.finish()
    episode = env.private_episode()
    export_episode(episode, output)
    env.close()
    path = Path(output)
    (path / "transport.private.json").write_text(json.dumps(rejected, indent=2) + "\n")
    (path / "SHA256SUMS.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(path.iterdir()) if p.is_file() and p.name != "SHA256SUMS.json"}, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    serve_parser = sub.add_parser("serve")
    serve_parser.add_argument("--fixture", default="primary", choices=["primary", "A", "B", "C", "D"])
    serve_parser.add_argument("--mode", default="local", choices=["local", "strict"])
    serve_parser.add_argument("--output", required=True)
    args = parser.parse_args()
    serve(args.fixture, args.mode, args.output)


if __name__ == "__main__":
    main()
