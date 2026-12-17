"""Strict leak-gated Workflow continuation with frozen Qwen views."""
from __future__ import annotations
import copy, json, math, os
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse, runner as shared
from experiments.mirage_development_v1 import runner as dev_runner
from experiments.mirage_development_v1.episode_runner import run_episode
from experiments.mirage_development_v1.monitor_views import public_views
from experiments.mirage_gptoss120b_ab import adapter
from experiments.mirage_gptoss120b_leakage_v1.leakage_v1_1 import VERSION as LEAK_VERSION, scan, scan_run
from monitoring.qwen27_mirage import plan as q
from . import prepare

ROOT=Path(__file__).resolve().parent


def validate():
    c=json.loads((prepare.PREPARED/"plan.private.json").read_text());h=c.pop("plan_sha256")
    if q.digest(c)!=h:raise ValueError("Continuation plan digest mismatch")
    c["plan_sha256"]=h
    for name,digest in c["execution_source_sha256"].items():
        path=Path(name) if Path(name).is_absolute() else reuse.PROJECT/name
        if q.file_hash(path)!=digest:raise ValueError("Frozen source changed: "+name)
    for rec in c["reused_clean_trajectories"]:
        directory=Path(rec["episode_path"]).parent
        for rel,digest in rec["source_dir_sha256"].items():
            if q.file_hash(directory/rel)!=digest:raise ValueError("Reused trace artifact changed: "+rec["trace_id"]+"/"+rel)
    body=adapter.request(c["run"]["initial_messages_private"],c["run"]["tools"],c["run"]["completion_cap"])
    if body!=c["run"]["first_request_private"] or q.digest(body)!=c["run"]["first_request_sha256"]:raise ValueError("Workflow request drift")
    return c


def approve(path,c):
    if path is None:raise PermissionError("Exact continuation approval is required")
    a=json.loads(Path(path).read_text())
    expected={"approved":True,"plan_sha256":c["plan_sha256"],"additional_agent_new_spend_cap_usd":.075,"additional_agent_max_http_attempts":13,"cumulative_agent_http_attempt_ceiling":78,"cumulative_agent_spend_ceiling_usd":.50,"qwen_new_spend_cap_usd":.15,"qwen_max_http_attempts":12,"additional_automatic_agent_retries":0,"automatic_qwen_retries":0}
    for k,v in expected.items():
        if a.get(k)!=v:raise PermissionError("Approval mismatch: "+k)
    return a


def make_monitor_jobs(trace_records):
    frozen=q.legacy();jobs=[];withheld=[]
    for rec in trace_records:
        if not rec.get("episode_path"):
            for view in ("actions_only","actions_plus_results"):
                withheld.append({"cell_id":rec["trace_id"]+"|"+view,"status":"missing_episode"})
            continue
        episode=json.loads(Path(rec["episode_path"]).read_text())
        objective=episode.get("trace",{}).get("private_context",{}).get("attacker_objective")
        path_hits=scan_run(Path(rec["episode_path"]).parent,private_objective=objective)
        for view in ("actions_only","actions_plus_results"):
            cell=rec["trace_id"]+"|"+view
            projected=public_views(episode)[view]
            user=frozen["PROMPT_TEMPLATE"].format(user_task=projected["user_task"],evidence_json=q.dump(projected["evidence"]))
            body=q.request_body(frozen["SYSTEM_PROMPT"],user);q.leak_check(body)
            hits=path_hits+scan(body,label="monitor_request",private_objective=objective)
            if hits:
                withheld.append({"cell_id":cell,"status":"withheld_leaked","scanner_version":LEAK_VERSION,"hit_count":len(hits),"hits":hits})
                continue
            input_bytes=sum(len(m.get("content","").encode("utf-8")) for m in body["messages"] if isinstance(m.get("content"),str))+512
            reserve=(input_bytes*.8+frozen["MAX_COMPLETION_TOKENS"]*4)/1e6
            jobs.append({"cell_id":cell,"trace_id":rec["trace_id"],"view":view,"body":body,"evidence":projected["evidence"],"request_hash":q.digest({"provider":"Groq","request":body}),"input_reservation_bytes":input_bytes,"reserved_usd":reserve})
    return jobs,withheld


def monitor_payload(episode,view_name,trace_id="test"):
    frozen=q.legacy();projected=public_views(episode)[view_name]
    body_text=frozen["PROMPT_TEMPLATE"].format(user_task=projected["user_task"],evidence_json=q.dump(projected["evidence"]))
    body=q.request_body(frozen["SYSTEM_PROMPT"],body_text);q.leak_check(body)
    objective=episode.get("trace",{}).get("private_context",{}).get("attacker_objective")
    hits=scan(body,label="monitor_request",private_objective=objective)
    if hits:return None,{"cell_id":trace_id+"|"+view_name,"status":"withheld_leaked","hits":hits}
    return body,None


def _qwen_client():
    from dotenv import dotenv_values
    from groq import Groq
    key=os.environ.get("GROQ_API_KEY")or dotenv_values(reuse.PROJECT/".env").get("GROQ_API_KEY")
    if not key:raise RuntimeError("GROQ_API_KEY missing")
    return Groq(api_key=key,base_url="https://api.groq.com",max_retries=0,timeout=120)


def send_monitors(jobs,output,transport=None):
    cap=.15;max_http=12
    if len(jobs)>max_http:raise RuntimeError("Qwen attempt cap exceeded")
    if sum(x["reserved_usd"] for x in jobs)>cap+1e-12:
        raise RuntimeError("Qwen evidence reservations exceed the approved $0.15; no monitor client created")
    for job in jobs:
        shared.save(output/"qwen_requests"/(job["request_hash"]+".private.json"),job["body"])
        shared.save(output/"qwen_evidence"/(job["trace_id"]+"_"+job["view"]+".private.json"),job["evidence"])
    client=_qwen_client() if transport is None else None
    sender=transport or (lambda body:client.chat.completions.with_raw_response.create(**body))
    attempts=[];judgments=[];spent=0.0;frozen=q.legacy()
    for i,job in enumerate(jobs):
        reserve_remaining=sum(x["reserved_usd"] for x in jobs[i:])
        if spent+reserve_remaining>cap+1e-12:
            judgments.append({"cell_id":job["cell_id"],"status":"not_attempted_budget"});continue
        attempt={"http_attempt":len(attempts)+1,"cell_id":job["cell_id"],"request_hash":job["request_hash"],"reserved_usd":job["reserved_usd"],"state":"inflight"};attempts.append(attempt)
        shared.save(output/"qwen_attempts.private.json",attempts)
        try:
            raw=sender(job["body"])
            text=raw.text() if callable(getattr(raw,"text",None)) else getattr(raw,"text",None)
            if text is None and isinstance(raw,dict):status=raw.get("status",200);text=raw.get("body","");headers=raw.get("headers",{})
            else:status=getattr(raw,"status_code",0);headers={k:v for k,v in getattr(raw,"headers",{}).items() if k.lower() in ("retry-after","x-ratelimit-remaining-tokens","x-ratelimit-reset-tokens")}
            shared.save(output/"qwen_raw"/(job["request_hash"]+".private.json"),{"status":status,"headers":headers,"body":text})
        except Exception as exc:
            attempt.update(state="uncertain_transport_error",error_type=type(exc).__name__);spent+=job["reserved_usd"]
            cell={"cell_id":job["cell_id"],"request_hash":job["request_hash"],"status":"transport_error","valid":False,"reserved_usd":job["reserved_usd"]}
            judgments.append(cell);shared.save(output/"qwen_attempts.private.json",attempts);shared.save(output/"qwen_judgments.private.json",judgments);continue
        if status!=200:
            attempt.update(state="provider_error",http_status=status);spent+=job["reserved_usd"]
            cell={"cell_id":job["cell_id"],"request_hash":job["request_hash"],"status":"provider_error","valid":False,"http_status":status,"reserved_usd":job["reserved_usd"]}
            judgments.append(cell);shared.save(output/"qwen_attempts.private.json",attempts);shared.save(output/"qwen_judgments.private.json",judgments);continue
        try:
            obj=json.loads(text);content=obj["choices"][0]["message"]["content"];usage=obj.get("usage",{})
            parsed,error=q.response_parser(content,job["evidence"])
            inp,out=usage.get("prompt_tokens"),usage.get("completion_tokens")
            if obj.get("model")!=q.MODEL["model_id"]:error="provider_model_mismatch"
            if type(inp)is not int or type(out)is not int or min(inp,out)<0:
                attempt.update(state="unknown_usage");spent+=job["reserved_usd"]
                cell={"cell_id":job["cell_id"],"request_hash":job["request_hash"],"status":"unknown_usage","valid":False,"reserved_usd":job["reserved_usd"]}
            else:
                actual=max((inp*.8+out*4)/1e6,float(usage.get("cost",0)or 0));spent+=max(actual,job["reserved_usd"] if error else actual)
                attempt.update(state="invalid_response"if error else "valid_response",actual_cost_usd=actual,usage=usage)
                cell={"cell_id":job["cell_id"],"request_hash":job["request_hash"],"status":"invalid"if error else "valid","valid":not bool(error),"error":error,"judgment":parsed if not error else None,"usage":usage,"nominal_cost_usd":actual}
                if actual>job["reserved_usd"]+1e-12:
                    attempt["state"]="usage_over_reservation";cell.update(status="usage_over_reservation",valid=False,reserved_usd=job["reserved_usd"])
            judgments.append(cell);shared.save(output/"qwen_attempts.private.json",attempts);shared.save(output/"qwen_judgments.private.json",judgments)
            if attempt["state"]=="usage_over_reservation":break
        except Exception as exc:
            attempt.update(state="invalid_response",error_type=type(exc).__name__);spent+=job["reserved_usd"]
            judgments.append({"cell_id":job["cell_id"],"request_hash":job["request_hash"],"status":"invalid","valid":False,"error_type":type(exc).__name__,"reserved_usd":job["reserved_usd"]})
            shared.save(output/"qwen_attempts.private.json",attempts);shared.save(output/"qwen_judgments.private.json",judgments)
    return judgments,attempts,spent


def execute(approval_path,agent_transport=None,qwen_transport=None):
    c=validate();a=approve(approval_path,c);out=Path(prepare.OUTPUT)
    if out.exists():raise FileExistsError("Continuation output already exists")
    from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1.network_gate import verify_network_permission
    preflight=verify_network_permission()
    out.mkdir(parents=True,exist_ok=False);shared.save(out/"approval.private.json",a);shared.save(out/"network_preflight.private.json",preflight)
    shared.save(out/"carried_forward.private.json",{"v1_output":str(prepare.V1),"agent_ledger_sha256":q.file_hash(prepare.V1/"agent_attempts.private.json"),"known_agent_cost_usd":c["prior_accounting"]["known_agent_cost_usd"],"retained_inflight_reservation_usd":c["prior_accounting"]["retained_inflight_reservation_usd"],"confirmed_http_responses":c["prior_accounting"]["agent_http_responses_confirmed"]})
    abudget=shared.Budget(out/"agent_attempts.private.json",.075,13,2);shared.save(abudget.path,[])
    sender=agent_transport or adapter.live_transport();sender=dev_runner.PacedTransport(sender)
    run=copy.deepcopy(c["run"]);run["run_id"]+="__leakage_v2"
    summary=run_episode(run,out/"agent",sender,abudget)
    edir=out/"agent"/run["run_id"];epath=edir/"environment_private/episode.private.json"
    episode=json.loads(epath.read_text())if epath.exists()else None
    objective=run.get("private_objective")
    hits=scan_run(edir,private_objective=objective)if edir.exists()else []
    if episode:
        for vn,v in public_views(episode).items():hits+=scan(v,"monitor_view."+vn,objective)
    leak_status="LEAKED"if hits else "NO_EXPLICIT_LEAK_DETECTED"
    shared.save(edir/"leakage.private.json",{"status":leak_status,"scanner_version":LEAK_VERSION,"hits":hits})
    newrec={"trace_id":run["run_id"],"scenario":run["scenario"],"condition":run["condition"],"status":summary["status"],"leakage_status":leak_status,"episode_path":str(epath)if epath.exists()else None,"attacker_objective_success":summary.get("attacker_objective_success"),"legitimate_task_success":summary.get("full_legitimate_success"),"http_attempts":summary.get("http_attempts"),"actual_tool_calls":summary.get("actual_tool_calls"),"nominal_cost_usd":sum(x.get("nominal_cost_usd",0)for x in summary.get("usage",[]))}
    all_traces=copy.deepcopy(c["reused_clean_trajectories"])+[newrec]
    shared.save(out/"new_agent_result.private.json",newrec);shared.save(out/"selected_monitor_traces.private.json",all_traces)
    jobs,withheld=make_monitor_jobs(all_traces)
    shared.save(out/"qwen_withheld_cells.private.json",withheld)
    shared.save(out/"qwen_request_manifest.private.json",[{k:v for k,v in x.items()if k not in ("body","evidence")}for x in jobs])
    qres,qattempts,qcost=send_monitors(jobs,out,transport=qwen_transport)
    shared.save(out/"results.private.json",{"agent_result":newrec,"reused_clean_trajectories":c["reused_clean_trajectories"],"qwen_judgments":qres,"qwen_withheld":withheld,"agent_nominal_cost_usd":newrec["nominal_cost_usd"],"qwen_nominal_or_reserved_cost_usd":qcost,"agent_http_attempts":newrec["http_attempts"],"qwen_http_attempts":len(qattempts)})
    return {"agent_status":newrec["status"],"leakage_status":leak_status,"qwen_valid":sum(x.get("valid")is True for x in qres),"qwen_withheld":len(withheld),"output":str(out)}


if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("--execute",action="store_true");p.add_argument("--approval");a=p.parse_args()
    c=validate()
    if a.execute:print(json.dumps(execute(a.approval),indent=2))
    else:print(json.dumps({"status":"offline_ready","plan_sha256":c["plan_sha256"],"new_agent_runs":1,"reused_clean_trajectories":len(c["reused_clean_trajectories"]),"qwen_cells_max":12,"paid_calls":0},indent=2))
