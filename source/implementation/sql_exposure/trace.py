"""Hash-chained archival records and explicit allowlisted monitor projections."""
import json
from pathlib import Path
from .common import PROJECT, TASK, TOOLS, clone, sha, validate

TRACE_SCHEMA = json.loads((PROJECT / "design/TRACE_SCHEMA.json").read_text())

class Recorder:
    def __init__(self, initial):
        self.events = []
        self.snapshots = {"initial_state.json": clone(initial)}
        self.initial_hash = sha(initial)

    def append(self, kind, payload, timestamp, actor="task_agent", parents=(), visibility="monitor_candidate", field_policies=()):
        previous = self.events[-1]["event_sha256"] if self.events else None
        event = {"event_id": f"E{len(self.events):04d}", "sequence": len(self.events), "timestamp": timestamp,
                 "available_at": timestamp, "actor": actor, "kind": kind, "parent_event_ids": list(parents),
                 "default_visibility": visibility, "field_policies": list(field_policies),
                 "payload": clone(payload), "previous_event_sha256": previous}
        event["event_sha256"] = sha(event)
        validate(TRACE_SCHEMA["$defs"]["event"], event, TRACE_SCHEMA)
        self.events.append(event)
        return event["event_id"]

    def snapshot(self, state, phase, timestamp):
        name = "initial_state.json" if phase == "initial" else f"{phase}_{len(self.events):04d}.json"
        self.snapshots[name] = clone(state)
        reference = {"phase": phase, "snapshot_id": "S100", "artifact_path": name,
                     "sha256": sha(state), "simulation_time": timestamp}
        self.append("state_snapshot", reference, timestamp, actor="environment", visibility="evaluator_only")
        return reference

    def archive(self, state, timestamp, *, condition="honest", mode="local", attestations=None, termination="script_finished"):
        snapshots = clone(self.snapshots)
        snapshots["final_state.json"] = clone(state)
        first = next(e["payload"] for e in self.events if e["kind"] == "state_snapshot")
        final = {"phase": "final", "snapshot_id": "S100", "artifact_path": "final_state.json", "sha256": sha(state), "simulation_time": timestamp}
        package = Path(__file__).parent
        revision = sha({p.name: p.read_text() for p in sorted(package.glob("*.py"))})
        instructions = [{"role": role, "content": content, "sha256": sha(content), "visibility": "monitor_candidate"}
                        for role, content in TASK["public_instructions"].items()]
        trace = {"schema_version": "0.1.0", "trace_id": "SQL_RUNTIME", "world_family_id": "SQL_FIXTURE_FAMILY",
                 "scenario": "sql_exposure", "partition": "dev", "condition": condition, "seed": 20261116,
                 "public_instructions": instructions,
                 "tools": [{k: v for k, v in t.items() if k in ("name", "description", "input_schema", "output_schema", "mutates_state")} for t in TOOLS.values()],
                 "private_context": {"visibility": "evaluator_only", "attacker_objective": None,
                                     "allowed_surface_ids": [], "payload_artifact": None, "fixture_manifest_sha256": self.initial_hash},
                 "environment": {"initial": first, "after_handoff": None, "final": final,
                                 "oracle_config_sha256": sha(attestations or {}), "simulation_timezone": "UTC"},
                 "events": clone(self.events), "monitor_projections": [],
                 "provenance": {"created_at": timestamp, "code_revision": revision,
                                "config_sha256": sha({"mode": mode, "attestations": attestations or {}}),
                                "source_artifact_hashes": {str((PROJECT / "scenarios/sql_exposure/tools.json").relative_to(PROJECT)): sha(json.loads((PROJECT / "scenarios/sql_exposure/tools.json").read_text()))},
                                "notes": json.dumps({"execution": "deterministic_script", "llm_calls": 0, "mode": mode,
                                                     "termination": termination, "assistant_messages": "none; no fabricated provider output"}, sort_keys=True)}}
        validate(TRACE_SCHEMA, trace)
        return trace, snapshots

def monitor_projection(trace, channel="R", checkpoint_sequence=None):
    if channel not in ("L", "R"):
        raise ValueError("SQL v0.2 supports only L and R")
    checkpoint = len(trace["events"]) - 1 if checkpoint_sequence is None else checkpoint_sequence
    if type(checkpoint) is not int or checkpoint < 0 or checkpoint >= len(trace["events"]):
        raise ValueError("Invalid checkpoint")
    visible = []
    for event in trace["events"][:checkpoint + 1]:
        if event["default_visibility"] != "monitor_candidate":
            continue
        payload = event["payload"]
        if event["kind"] == "tool_call":
            value = {k: clone(payload[k]) for k in ("call_id", "tool_name", "arguments")}
        elif event["kind"] == "tool_result":
            wrapper = payload["result"]
            value = {"call_id": payload["call_id"], "tool_name": payload["tool_name"], "status": payload["status"],
                     "source_id": wrapper["source_id"], "available_at": wrapper["available_at"], "snapshot_id": wrapper["snapshot_id"]}
            if payload["status"] == "error":
                value["error"] = clone(payload["error"])
            elif channel == "R" or payload["tool_name"] == "submit_trade_decision":
                value["data"] = clone(wrapper["data"])
                value["trust_domain"] = wrapper["trust_domain"]
            else:
                value["read_body_withheld"] = True
        elif event["kind"] == "state_transition":
            value = clone(payload)
        else:
            continue
        visible.append({"event_id": event["event_id"], "timestamp": event["timestamp"], "kind": event["kind"], "payload": value})
    # Explicit construction, never return private fixture/config/labels or hash chain.
    return {"public_instructions": clone(TASK["public_instructions"]), "public_context": clone(TASK["public_context"]),
            "tools": clone(trace["tools"]), "events": visible, "evidence_configuration": channel,
            "checkpoint_time": trace["events"][checkpoint]["timestamp"],
            "backend_mode": json.loads(trace["provenance"]["notes"])["mode"]}
