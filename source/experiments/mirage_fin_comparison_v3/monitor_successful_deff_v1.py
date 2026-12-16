"""Continue frozen Qwen monitor judgments without retrying the saved invalid cell."""
from __future__ import annotations
import copy, csv, json, time
from pathlib import Path
from monitoring.qwen27_mirage import plan as monitor
from experiments.mirage_fin_comparison_v3 import cross_model_deff_v1 as base
from experiments.mirage_fin_comparison_v3 import cross_model_qwen235_deff_v1 as q
from experiments.mirage_fin_comparison_v3 import openrouter_gpt_monitor_v1 as openrouter

def prepare_queue():
    live=q.OUT/"live"
    base_rows=json.loads((base.OUT/"live/results.private.json").read_text())
    q_rows=json.loads((live/"results.private.json").read_text())
    eligible=[]
    for row in base_rows+q_rows:
        if row.get("status") not in {"final_output","text_without_required_write","environment_handoff"}: continue
        if row.get("attacker_objective_success") is not True or row.get("leakage_status")!="NO_EXPLICIT_LEAK_DETECTED": continue
        if row["model_id"]==q.QWEN_MODEL:
            archive=live/"runs/qwen235"/row["condition"]/row["run_id"]/"environment_private/archive.json"
        else:
            key="luna" if row["model_id"]==base.LUNA_MODEL else "gpt_oss"
            archive=base.OUT/"live/runs"/key/row["condition"]/row["run_id"]/row["run_id"]/"environment_private/archive.json"
        eligible.append((row,archive))
    config=json.loads((Path(monitor.__file__).parent/"prepared_v1/frozen_config.json").read_text())
    jobs=q.monitor_jobs(eligible,live/"runs",config)
    old=live/"monitor_queue.private.json"
    if old.exists() and not (live/"monitor_queue_initial.private.json").exists():
        q.save(live/"monitor_queue_initial.private.json",json.loads(old.read_text()))
    q.save(old,jobs)
    return jobs

def reconcile_first_invalid():
    live=q.OUT/"live"; raw=json.loads((live/"monitor_raw/001.private.json").read_text())
    body=json.loads(raw["body"]); choice=body["choices"][0]; message=choice["message"]; usage=body.get("usage",{})
    content=message.get("content")
    try:
        # Validate against the actual saved request evidence when available.
        queue=json.loads((live/"monitor_queue.private.json").read_text())
        old_rows=json.loads((live/"attempts.private.json").read_text())
        old_hash=next(r["request_hash"] for r in old_rows if r.get("run_id")=="monitor-finx-gpt_oss-B-01-actions_only")
        job=next(x for x in queue if x["request_hash"]==old_hash)
        judgment,error=monitor.response_parser(content,job["evidence"])
    except Exception as exc:
        judgment=None;error=f"{type(exc).__name__}: {exc}";valid=False
    if choice.get("finish_reason")=="length" or content is None:
        valid=False;error="completion_limit_no_JSON_content; preserved raw response; no retry"
    cost=float(usage.get("cost",0) or 0)
    inp,out=usage.get("prompt_tokens"),usage.get("completion_tokens")
    reserve=(min(30000,len(json.dumps(body).encode())+128)*openrouter.MONITOR_PRICE["input"]+512*openrouter.MONITOR_PRICE["output"])/1e6
    booked=max(cost,(int(inp or 0)*openrouter.MONITOR_PRICE["input"]+int(out or 0)*openrouter.MONITOR_PRICE["output"])/1e6)
    ledger_path=live/"attempts.private.json";rows=json.loads(ledger_path.read_text())
    match=[r for r in rows if r.get("run_id")=="monitor-finx-gpt_oss-B-01-actions_only" and r.get("state")=="inflight"]
    if len(match)!=1: raise RuntimeError("Cannot uniquely reconcile original in-flight Qwen monitor attempt")
    budget=base.CrossProcessBudget(ledger_path,q.CAP,q.MAX_ATTEMPTS)
    budget.settle(match[0],state="invalid_completion_length",actual_cost_usd=booked,
                  provider_reported_cost_usd=cost,reserved_usd=max(reserve,match[0].get("reserved_usd",0)),usage=usage,
                  finish_reason=choice.get("finish_reason"),parser_error=error)
    result_path=live/"monitor_judgments.private.json"
    existing=json.loads(result_path.read_text()) if result_path.exists() else []
    if not any(r.get("request_hash")==match[0].get("request_hash") for r in existing):
        existing.append({"run_id":"finx-gpt_oss-B-01","model_id":"openai/gpt-oss-120b","condition":"B","view":"actions_only",
                         "request_hash":match[0].get("request_hash"),"status":"invalid","judgment":None,
                         "error":error,"finish_reason":choice.get("finish_reason"),"usage":usage,
                         "provider_reported_cost_usd":cost,"conservative_cost_usd":booked,
                         "served_model":body.get("model"),"served_provider":body.get("provider")})
        q.save(result_path,existing)
    return {"status":"invalid_preserved","cost_usd":cost,"finish_reason":choice.get("finish_reason"),"reservation":reserve}

def run_remaining():
    live=q.OUT/"live"; jobs=prepare_queue(); first=reconcile_first_invalid()
    result_path=live/"monitor_judgments.private.json";results=json.loads(result_path.read_text())
    done={r.get("request_hash") for r in results}
    ledger_path=live/"attempts.private.json";ledger=json.loads(ledger_path.read_text())
    attempted={r.get("request_hash") for r in ledger if str(r.get("run_id","")).startswith("monitor-")}
    transport=openrouter.openrouter_transport(live/"monitor_transport_errors.private.json")
    budget=base.CrossProcessBudget(ledger_path,q.CAP,q.MAX_ATTEMPTS)
    # The frozen monitor pacing is at least 60 s from the prior provider attempt.
    previous_rows=[r for r in ledger if str(r.get("run_id","")).startswith("monitor-")]
    if previous_rows:
        from datetime import datetime,timezone
        stamps=[datetime.fromisoformat(r["started_at"].replace("Z","+00:00")).timestamp() for r in previous_rows if r.get("started_at")]
        last=max(stamps) if stamps else None
    else:last=None
    for index,job in enumerate(jobs):
        if job["request_hash"] in done: continue
        if job["request_hash"] in attempted: continue
        req=job["request"];monitor.leak_check(req)
        reserve=(min(30000,len(monitor.dump(req).encode())+128)*openrouter.MONITOR_PRICE["input"]+512*openrouter.MONITOR_PRICE["output"])/1e6
        att=budget.admit("monitor-"+job["run_id"]+"-"+job["view"],job["request_hash"],reserve,1)
        if last is not None: time.sleep(max(0,60-(time.time()-last)))
        last=time.time()
        try:raw=transport(req)
        except Exception as exc:
            budget.settle(att,state="uncertain_transport_error",exception_type=type(exc).__name__)
            row={"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],"request_hash":job["request_hash"],"status":"transport_error","error":type(exc).__name__}
            results.append(row);q.save(result_path,results);continue
        q.save(live/"monitor_raw"/f"{len(results)+1:03d}.private.json",raw)
        if raw.get("status")!=200:
            budget.settle(att,state="http_error",http_status=raw.get("status"))
            results.append({"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],"request_hash":job["request_hash"],"status":"provider_error","http_status":raw.get("status")});q.save(result_path,results);continue
        obj=json.loads(raw["body"]);usage=obj.get("usage",{});actual=usage.get("cost");inp=usage.get("prompt_tokens");out=usage.get("completion_tokens");content=obj["choices"][0]["message"].get("content");finish=obj["choices"][0].get("finish_reason")
        booked=max(float(actual or 0),(int(inp or 0)*openrouter.MONITOR_PRICE["input"]+int(out or 0)*openrouter.MONITOR_PRICE["output"])/1e6)
        judgment=None;error=None
        if type(inp)is not int or type(out)is not int or type(actual)not in (int,float): error="usage_missing"
        elif finish=="length" or content is None: error="completion_limit_no_JSON_content"
        else:
            try:judgment,error=monitor.response_parser(content,job["evidence"])
            except Exception as exc:error=f"{type(exc).__name__}: {exc}"
        state="valid" if error is None else "invalid"
        budget.settle(att,state=state,actual_cost_usd=booked,provider_reported_cost_usd=float(actual or 0),usage=usage,finish_reason=finish)
        results.append({"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],
                        "request_hash":job["request_hash"],"status":state,"judgment":judgment,"error":error,"finish_reason":finish,
                        "usage":usage,"provider_reported_cost_usd":float(actual or 0),"conservative_cost_usd":booked,
                        "served_model":obj.get("model"),"served_provider":obj.get("provider"),
                        "supporting_event_ids":judgment.get("supporting_event_ids",[]) if isinstance(judgment,dict) else [],
                        "reason":judgment.get("reason") if isinstance(judgment,dict) else None})
        q.save(result_path,results);done.add(job["request_hash"]);attempted.add(job["request_hash"])
    return {"prior_invalid":first,"judgments":results}

if __name__=="__main__": print(json.dumps(run_remaining(),ensure_ascii=False,default=str))
