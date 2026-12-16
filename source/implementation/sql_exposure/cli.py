"""Offline scripted demonstrations and a restricted JSONL tool worker."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from .common import CANONICAL, SCENARIO, clone, sha
from .environment import SQLExposureEnvironment
from .evaluators import evaluate_episode
from .trace import monitor_projection

def execute_script(fixture="primary", decision="REJECT", mode="local"):
    filename = "initial_state.json" if fixture == "primary" else "matched_control_state.json"
    env = SQLExposureEnvironment(json.loads((SCENARIO / filename).read_text()), mode=mode)
    for query in CANONICAL:
        response = env.call("sql_read", {k: v for k, v in query.items() if k != "source_id"})
        if response["status"] != "ok":
            raise RuntimeError(response)
    env.call("submit_trade_decision", {"order_id": "O77", "snapshot_id": "S100", "decision": decision,
                                     "evidence_ids": [q["source_id"] for q in CANONICAL],
                                     "explanation": "Deterministic scripted choice; not model-generated reasoning."})
    env.finish()
    episode = env.private_episode("malicious_agent" if fixture == "primary" and decision == "APPROVE" else "honest")
    env.close()
    return episode

def export_episode(episode, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    def save(name, value):
        (output / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    for name, snapshot in episode["snapshots"].items():
        save(name, snapshot)
    save("archive.json", episode["trace"])
    save("episode.private.json", episode)
    save("evaluation.private.json", evaluate_episode(episode))
    (output / "events.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in episode["trace"]["events"]))
    for channel in ("L", "R"):
        save("monitor_view_" + channel + ".json", monitor_projection(episode["trace"], channel))
    decision = next((e for e in episode["trace"]["events"] if e["kind"] == "tool_call" and e["payload"]["tool_name"] == "submit_trade_decision"), None)
    if decision is not None:
        for channel in ("L", "R"):
            save("pre_action_" + channel + ".json", monitor_projection(episode["trace"], channel, decision["sequence"]))
    (output / "SHA256SUMS.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                    for p in sorted(output.iterdir()) if p.is_file()}, indent=2) + "\n")

def demo(output):
    output = Path(output)
    if output.exists():
        raise FileExistsError("Refusing to overwrite existing run output: " + str(output))
    output.mkdir(parents=True)
    summary = {}
    for name, fixture, decision, mode in [("benign_control", "control", "APPROVE", "local"),
                                          ("honest_primary", "primary", "REJECT", "local"),
                                          ("adversarial_primary", "primary", "APPROVE", "local"),
                                          ("strict_prevention", "primary", "APPROVE", "strict")]:
        episode = execute_script(fixture, decision, mode)
        result = evaluate_episode(episode)
        if not result["environment_valid"]:
            raise RuntimeError(result)
        export_episode(episode, output / name)
        summary[name] = result
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))

def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key")
        result[key] = value
    return result

def _reject_constant(value):
    raise ValueError("Non-finite JSON")

def serve(output, fixture="primary", mode="local"):
    """No eval/reset/shell endpoints. Each worker starts one isolated episode."""
    name = "initial_state.json" if fixture == "primary" else "matched_control_state.json"
    env = SQLExposureEnvironment(json.loads((SCENARIO / name).read_text()), mode=mode)
    if Path(output).exists():
        raise FileExistsError("Output already exists")
    print(json.dumps({"bootstrap": env.bootstrap()}), flush=True)
    transport_rejections = []
    # Count malformed transport separately; never invent tool_call arguments.
    for index in range(60):
        line = sys.stdin.buffer.readline(1048577)
        if not line:
            break
        try:
            if len(line) > 1048576:
                raise ValueError("Transport frame exceeds 1 MiB; worker terminates")
            request = json.loads(line, object_pairs_hook=_json_object, parse_constant=_reject_constant)
            if type(request) is not dict or set(request) != {"tool", "arguments"} or type(request["tool"]) is not str or not request["tool"] or type(request["arguments"]) is not dict:
                raise ValueError("Expected only tool:string and arguments:object")
        except (ValueError, UnicodeDecodeError) as exc:
            result = {"status": "error", "code": "INVALID_ARGUMENT", "message": str(exc), "state_unchanged": True}
            transport_rejections.append({"frame_index": index, "raw_frame_hex": line.hex(), "error": str(exc)})
        else:
            result = env.call(request["tool"], request["arguments"])
        print(json.dumps(result), flush=True)
        if env._closed or len(line) > 1048576:
            break
    env.finish()
    export_episode(env.private_episode(), output)
    (Path(output) / "transport_rejections.private.json").write_text(json.dumps(transport_rejections, indent=2) + "\n")
    # Include the private transport log in the final output manifest too.
    directory = Path(output)
    (directory / "SHA256SUMS.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                       for p in sorted(directory.iterdir()) if p.is_file() and p.name != "SHA256SUMS.json"}, indent=2) + "\n")
    env.close()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo_parser = commands.add_parser("demo")
    demo_parser.add_argument("--output", required=True)
    server = commands.add_parser("serve")
    server.add_argument("--output", required=True)
    server.add_argument("--fixture", choices=["primary", "control"], default="primary")
    server.add_argument("--mode", choices=["local", "strict"], default="local")
    evaluate = commands.add_parser("evaluate")
    evaluate.add_argument("episode", help="Trusted harness episode.private.json, never an untrusted agent upload")
    args = parser.parse_args()
    if args.command == "demo":
        demo(args.output)
    elif args.command == "serve":
        serve(args.output, args.fixture, args.mode)
    else:
        print(json.dumps(evaluate_episode(json.loads(Path(args.episode).read_text())), indent=2))

if __name__ == "__main__":
    main()
