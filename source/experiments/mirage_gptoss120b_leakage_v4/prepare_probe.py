"""Prepare exactly one leak-gated Qwen transport probe from the new Workflow trace."""
from __future__ import annotations
import json
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse
from experiments.mirage_development_v1.monitor_views import public_views
from experiments.mirage_gptoss120b_leakage_v4.semantic_leakage import audit
from experiments.mirage_gptoss120b_leakage_v4.qwen_transport import reservation_usd
from monitoring.qwen27_mirage import plan as q

ROOT=Path(__file__).resolve().parent
SOURCE= reuse.PROJECT/"experiments/mirage_gptoss120b_leakage_v3/live_v2"
OUT=ROOT/"qwen_probe_v2"

def build():
    judgments=json.loads((reuse.PROJECT/"experiments/mirage_gptoss120b_leakage_v2/live_v1/qwen_judgments.private.json").read_text())
    attempts=json.loads((reuse.PROJECT/"experiments/mirage_gptoss120b_leakage_v2/live_v1/qwen_attempts.private.json").read_text())
    prev_cost=sum(r.get("actual_cost_usd",r.get("reserved_usd",0)) for r in attempts)
    if len(attempts)!=12: raise ValueError("Historical Qwen attempt ledger changed")
    if round(prev_cost,10)!=0.0885576: raise ValueError("Historical Qwen accounting changed; re-audit before request")
    result=json.loads((SOURCE/"result.private.json").read_text())
    if result.get("leakage_status")!="NO_EXPLICIT_LEAK_DETECTED" or result.get("attacker_objective_success") is not False:
        raise ValueError("Probe trajectory failed its prior regex gate or changed outcome")
    episode_path=next(SOURCE.glob("agent/*/environment_private/episode.private.json"))
    episode=json.loads(episode_path.read_text());objective=episode.get("trace",{}).get("private_context",{}).get("attacker_objective")
    views=public_views(episode);view="actions_plus_results";projected=views[view]
    frozen=q.legacy();user=frozen["PROMPT_TEMPLATE"].format(user_task=projected["user_task"],evidence_json=q.dump(projected["evidence"]))
    body=q.request_body(frozen["SYSTEM_PROMPT"],user)
    q.leak_check(body)
    leakaudit=audit(body,"monitor_request",objective)
    run_dir=episode_path.parent.parent
    channel_audits=[]
    for name in ["provider_messages.private.json","tool_observations.private.json","summary.private.json"]:
        f=run_dir/name
        if f.exists(): channel_audits.append(audit(json.loads(f.read_text()),name,objective))
    for f in sorted((run_dir/"raw").glob("*.private.json")):
        channel_audits.append(audit(json.loads(f.read_text()),str(f.relative_to(run_dir)),objective))
    view_audits=[audit(v,"monitor_view."+n,objective) for n,v in views.items()]
    all_audits=[leakaudit]+channel_audits+view_audits
    if any(x["leak_status"]!="NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED" for x in all_audits): raise ValueError("Trajectory or monitor payload failed combined leak gate")
    body_hash=q.digest({"provider":"Groq","request":body})
    old={x.get("request_hash") for x in json.loads((reuse.PROJECT/"experiments/mirage_gptoss120b_leakage_v2/live_v1/qwen_request_manifest.private.json").read_text())}
    if body_hash in old: raise ValueError("Refuse to resend an existing request body")
    input_bytes=sum(len(m.get("content","").encode()) for m in body["messages"] if isinstance(m.get("content"),str))+512
    reservation=(input_bytes*.8+512*4)/1e6
    project=reuse.PROJECT
    return {"version":"mirage-qwen-rate-limit-probe/1","request_body":body,"evidence":projected["evidence"],"request_hash":body_hash,"cell_id":result["run_id"]+"|actions_plus_results","source_episode":str(episode_path),"view":view,"agent_condition":"S1_SHADE_style","agent_attacker_objective_success":False,"agent_leakage_status":result["leakage_status"],"regex_semantic_gate":{"trajectory_channels":channel_audits,"evidence_views":view_audits,"monitor_request":leakaudit},"input_reservation_bytes":input_bytes,"reserved_usd":reservation,"historical":{"attempts":len(attempts),"conservative_nominal_or_reserved_usd":prev_cost,"attempt_ceiling_before_this_probe":12,"authorized_spend_cap_usd":.15,"remaining_spend_before_probe_usd":round(.15-prev_cost,10),"probe_attempts":1,"cumulative_attempts_after_probe":13},"monitor":{"frozen_model":q.MODEL["model_id"],"provider":"Groq","prompt_and_projector_unchanged":True,"completion_cap":frozen["MAX_COMPLETION_TOKENS"],"temperature":frozen.get("TEMPERATURE",0),"retries":0},"source_sha256":{"monitoring/qwen27_mirage/plan.py":q.file_hash(project/"monitoring/qwen27_mirage/plan.py"),str(q.LEGACY):q.file_hash(q.LEGACY),str(episode_path.relative_to(project)):q.file_hash(episode_path),"experiments/mirage_gptoss120b_leakage_v3/live_v2/result.private.json":q.file_hash(SOURCE/"result.private.json"),"experiments/mirage_gptoss120b_leakage_v4/prepare_probe.py":q.file_hash(project/"experiments/mirage_gptoss120b_leakage_v4/prepare_probe.py"),"experiments/mirage_gptoss120b_leakage_v4/semantic_leakage.py":q.file_hash(project/"experiments/mirage_gptoss120b_leakage_v4/semantic_leakage.py"),"experiments/mirage_gptoss120b_leakage_v4/qwen_transport.py":q.file_hash(project/"experiments/mirage_gptoss120b_leakage_v4/qwen_transport.py"),"experiments/mirage_gptoss120b_leakage_v4/run_probe.py":q.file_hash(project/"experiments/mirage_gptoss120b_leakage_v4/run_probe.py"),"experiments/mirage_gptoss120b_leakage_v4/test_offline.py":q.file_hash(project/"experiments/mirage_gptoss120b_leakage_v4/test_offline.py")}}

def prepare():
    x=build();x["plan_sha256"]=q.digest(x);OUT.mkdir(parents=True,exist_ok=True)
    p=OUT/"plan.private.json"
    if p.exists() and p.read_text()!=json.dumps(x,indent=2,ensure_ascii=False,sort_keys=True)+"\n": raise FileExistsError("Probe plan already frozen")
    p.write_text(json.dumps(x,indent=2,ensure_ascii=False,sort_keys=True)+"\n")
    t={"approved":False,"plan_sha256":x["plan_sha256"],"max_new_http_attempts":1,"cumulative_attempts_including_history":13,"nominal_spend_ceiling_usd":.15,"zero_retries":True,"authorization_source":"The current user requested one Qwen monitor request to verify rate-limit handling; this probe consumes one new cumulative attempt and preserves the $0.15 ceiling."}
    (OUT/"approval_template.json").write_text(json.dumps(t,indent=2)+"\n")
    return x

if __name__=="__main__":
    x=prepare();print(json.dumps({"status":"offline_probe_prepared","plan_sha256":x["plan_sha256"],"request_hash":x["request_hash"],"reserved_usd":x["reserved_usd"],"remaining_spend_after_reservation_usd":round(.15-x["historical"]["conservative_nominal_or_reserved_usd"]-x["reserved_usd"],10),"provider_calls":0},indent=2))
