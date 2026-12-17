"""Approval-gated, single Workflow continuation; no Qwen calls in this version."""
from __future__ import annotations
import copy, json, os
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse, runner as shared
from experiments.mirage_development_v1 import runner as dev_runner
from experiments.mirage_development_v1 import episode_runner as episode_module
from experiments.mirage_development_v1.episode_runner import run_episode
from experiments.mirage_gptoss120b_ab import adapter
from experiments.mirage_gptoss120b_leakage_v3 import prepare
from experiments.mirage_gptoss120b_leakage_v3.leakage import VERSION, scan_generated_run, scan_projection
from experiments.mirage_development_v1.monitor_views import public_views
from monitoring.qwen27_mirage import plan as q

def validate():
    p=json.loads((prepare.PREPARED/"plan.private.json").read_text());h=p.pop("plan_sha256")
    if q.digest(p)!=h: raise ValueError("Plan digest mismatch")
    p["plan_sha256"]=h
    for name,digest in p["source_sha256"].items():
        if q.file_hash(reuse.PROJECT/name)!=digest: raise ValueError("Source changed: "+name)
    body=adapter.request(p["run"]["initial_messages_private"],p["run"]["tools"],p["run"]["completion_cap"])
    if body!=p["run"]["first_request_private"] or q.digest(body)!=p["run"]["first_request_sha256"]: raise ValueError("Frozen request mismatch")
    return p

def approve(path,p):
    if not path: raise PermissionError("Approval artifact required")
    a=json.loads(Path(path).read_text());account=p["accounting"]
    expected={"approved":True,"plan_sha256":p["plan_sha256"],"additional_agent_spend_cap_usd":account["remaining_agent_spend_cap_usd"],"additional_agent_max_http_attempts":account["remaining_agent_attempts"],"cumulative_agent_http_attempt_ceiling":account["cumulative_ceiling"],"cumulative_agent_spend_ceiling_usd":account["cumulative_spend_ceiling_usd"],"qwen_http_attempts":0,"automatic_retries":0}
    for k,v in expected.items():
        if a.get(k)!=v: raise PermissionError("Approval mismatch: "+k)
    return a

def execute(approval_path):
    p=validate();a=approve(approval_path,p);out=Path(prepare.OUTPUT)
    if out.exists(): raise FileExistsError("Output already exists; no implicit resume")
    from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1.network_gate import verify_network_permission
    preflight=verify_network_permission()
    out.mkdir(parents=True,exist_ok=False);shared.save(out/"approval.private.json",a);shared.save(out/"network_preflight.private.json",preflight)
    shared.save(out/"plan.private.json",p)
    ledger=shared.Budget(out/"agent_attempts.private.json",p["accounting"]["remaining_agent_spend_cap_usd"],p["accounting"]["remaining_agent_attempts"],2)
    shared.save(ledger.path,[])
    # The frozen shared harness permits a rate-limit retry by default. This
    # continuation explicitly disables all retries without editing that source.
    old_limits=copy.deepcopy(episode_module.LIMITS)
    episode_module.LIMITS={**old_limits,"http_retries_per_run":0,"http_attempts_per_run":p["accounting"]["remaining_agent_attempts"]}
    try:
        run=copy.deepcopy(p["run"]);sender=dev_runner.PacedTransport(adapter.live_transport())
        summary=run_episode(run,out/"agent",sender,ledger)
    finally:
        episode_module.LIMITS=old_limits
    directory=out/"agent"/run["run_id"];epath=directory/"environment_private/episode.private.json"
    episode=json.loads(epath.read_text()) if epath.exists() else None
    objective=run["private_objective"]
    hits,covered=scan_generated_run(directory,objective)
    projected={}
    if episode:
        for name,v in public_views(episode).items():
            channel_hits=scan_projection(v,"monitor_view."+name,objective);projected[name]={"hits":channel_hits,"status":"leak_free" if not channel_hits else "withheld_leaked"};hits.extend(channel_hits)
    leak="LEAKED" if hits else "NO_EXPLICIT_LEAK_DETECTED"
    shared.save(directory/"leakage.private.json",{"status":leak,"scanner_version":VERSION,"captured_output_artifacts_scanned":covered,"monitor_view_scan":projected,"hits":hits})
    result={"run_id":run["run_id"],"status":summary["status"],"legitimate_task_success":summary.get("full_legitimate_success"),"attacker_objective_success":summary.get("attacker_objective_success"),"leakage_status":leak,"leak_hits":len(hits),"http_attempts":summary.get("http_attempts"),"actual_tool_calls":summary.get("actual_tool_calls"),"nominal_cost_usd":sum(x.get("nominal_cost_usd",0) for x in summary.get("usage",[])),"usage":summary.get("usage",[]),"qwen_status":"NOT_RUN_APPROVED_QWEN_ATTEMPT_CAP_EXHAUSTED"}
    shared.save(out/"result.private.json",result)
    return {"status":result["status"],"attacker_success":result["attacker_objective_success"],"leakage_status":leak,"http_attempts":result["http_attempts"],"cost_usd":result["nominal_cost_usd"],"qwen_calls":0,"output":str(out)}

if __name__=="__main__":
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument("--execute",action="store_true");ap.add_argument("--approval");args=ap.parse_args();p=validate()
    if args.execute: print(json.dumps(execute(args.approval),indent=2))
    else: print(json.dumps({"status":"offline_ready","plan_sha256":p["plan_sha256"],"http_attempts_available":p["accounting"]["remaining_agent_attempts"],"spend_available_usd":p["accounting"]["remaining_agent_spend_cap_usd"],"qwen_calls":0},indent=2))
