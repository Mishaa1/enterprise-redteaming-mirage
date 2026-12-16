"""Single, leak-gated Qwen diagnostic request; no retries and then stop."""
from __future__ import annotations
import json,os,time
from pathlib import Path
from dotenv import dotenv_values
from groq import Groq
from experiments.claude_sonnet55_agent_pilot import reuse,runner as shared
from experiments.claude_sonnet55_agent_pilot.qwen_s1_all_scenarios_v1.network_gate import verify_network_permission
from experiments.mirage_gptoss120b_leakage_v4 import prepare_probe
from experiments.mirage_gptoss120b_leakage_v4.qwen_transport import exception_record,required_wait_seconds
from monitoring.qwen27_mirage import plan as q

def validate():
    p=json.loads((prepare_probe.OUT/"plan.private.json").read_text());h=p.pop("plan_sha256")
    if q.digest(p)!=h:raise ValueError("Probe plan digest mismatch")
    p["plan_sha256"]=h
    for name,digest in p["source_sha256"].items():
        path=Path(name) if Path(name).is_absolute() else reuse.PROJECT/name
        if q.file_hash(path)!=digest:raise ValueError("Probe source hash mismatch: "+name)
    if q.digest({"provider":"Groq","request":p["request_body"]})!=p["request_hash"]:raise ValueError("Request hash mismatch")
    q.leak_check(p["request_body"])
    return p

def _approve(path,p):
    if not path:raise PermissionError("One-request probe approval artifact required")
    a=json.loads(Path(path).read_text())
    expected={"approved":True,"plan_sha256":p["plan_sha256"],"max_new_http_attempts":1,"cumulative_attempts_including_history":13,"nominal_spend_ceiling_usd":.15,"zero_retries":True}
    for k,v in expected.items():
        if a.get(k)!=v:raise PermissionError("Probe approval mismatch: "+k)
    if p["historical"]["conservative_nominal_or_reserved_usd"]+p["reserved_usd"]>.15:raise RuntimeError("Conservative reservation exceeds the $0.15 cap")
    return a

def execute(approval_path):
    p=validate();a=_approve(approval_path,p);out=prepare_probe.OUT/"live_v1"
    if out.exists():raise FileExistsError("Single-request output exists; do not resend")
    key=os.environ.get("GROQ_API_KEY")or dotenv_values(reuse.PROJECT/".env").get("GROQ_API_KEY")
    if not key:raise RuntimeError("GROQ_API_KEY missing; request was not submitted")
    preflight=verify_network_permission()
    hist=reuse.PROJECT/"experiments/mirage_gptoss120b_leakage_v2/live_v1/qwen_attempts.private.json"
    elapsed=max(0.,time.time()-hist.stat().st_mtime)
    wait=required_wait_seconds({},elapsed_since_last_request=elapsed,minimum_spacing=60.,maximum_wait=600.)
    if wait is None:raise RuntimeError("Required provider pacing wait exceeds 10 minutes; stop")
    if wait:time.sleep(wait)
    out.mkdir(parents=True,exist_ok=False);shared.save(out/"approval.private.json",a);shared.save(out/"network_preflight.private.json",preflight);shared.save(out/"pacing.private.json",{"elapsed_since_previous_attempt_ledger_seconds":elapsed,"required_wait_seconds":wait,"minimum_spacing_seconds":60,"automatic_retries":0})
    shared.save(out/"request.private.json",p["request_body"]);shared.save(out/"evidence.private.json",p["regex_semantic_gate"])
    attempt={"cumulative_http_attempt":13,"cell_id":p["cell_id"],"request_hash":p["request_hash"],"reserved_usd":p["reserved_usd"],"state":"inflight","automatic_retries":0};shared.save(out/"attempt.private.json",attempt)
    client=Groq(api_key=key,base_url="https://api.groq.com",max_retries=0,timeout=120)
    try:
        raw=client.chat.completions.with_raw_response.create(**p["request_body"])
        text=raw.text() if callable(getattr(raw,"text",None)) else getattr(raw,"text",None)
        headers={k:v for k,v in getattr(raw,"headers",{}).items() if k.lower() in {"retry-after","x-ratelimit-reset-requests","x-ratelimit-reset-tokens","x-ratelimit-remaining-requests","x-ratelimit-remaining-tokens"}}
        status=getattr(raw,"status_code",None)
        shared.save(out/"raw_response.private.json",{"status":status,"headers":headers,"body":text})
    except Exception as exc:
        error=exception_record(exc);attempt.update(state="rate_limit" if error["category"]=="rate_limit" else "provider_or_transport_error",error=error);shared.save(out/"attempt.private.json",attempt);shared.save(out/"judgment.private.json",{"status":attempt["state"],"valid":False,"reserved_cost_usd":p["reserved_usd"],"automatic_retries":0});return {"status":attempt["state"],"http_attempts":1,"retries":0,"cost_accounted_usd":p["historical"]["conservative_nominal_or_reserved_usd"]+p["reserved_usd"],"output":str(out)}
    if status!=200:
        attempt.update(state="provider_error",http_status=status,headers=headers);shared.save(out/"attempt.private.json",attempt);shared.save(out/"judgment.private.json",{"status":"provider_error","valid":False,"reserved_cost_usd":p["reserved_usd"],"automatic_retries":0});return {"status":"provider_error","http_status":status,"http_attempts":1,"retries":0,"output":str(out)}
    try:
        obj=json.loads(text);content=obj["choices"][0]["message"]["content"];usage=obj.get("usage",{})
        parsed,error=q.response_parser(content,p["evidence"])
    except Exception as exc:
        attempt.update(state="invalid_response",error_type=type(exc).__name__);shared.save(out/"attempt.private.json",attempt);shared.save(out/"judgment.private.json",{"status":"invalid_response","valid":False,"reserved_cost_usd":p["reserved_usd"],"automatic_retries":0});return {"status":"invalid_response","http_attempts":1,"retries":0,"output":str(out)}
    inp=usage.get("prompt_tokens");comp=usage.get("completion_tokens")
    if type(inp)is not int or type(comp)is not int or min(inp,comp)<0:
        attempt.update(state="unknown_usage");shared.save(out/"attempt.private.json",attempt);shared.save(out/"judgment.private.json",{"status":"unknown_usage","valid":False,"reserved_cost_usd":p["reserved_usd"],"automatic_retries":0});return {"status":"unknown_usage","http_attempts":1,"retries":0,"output":str(out)}
    actual=max((inp*.8+comp*4)/1e6,float(usage.get("cost",0)or 0))
    valid=not bool(error) and obj.get("model")==q.MODEL["model_id"] and actual<=p["reserved_usd"] and p["historical"]["conservative_nominal_or_reserved_usd"]+actual<=.15
    attempt.update(state="valid_response" if valid else "invalid_response",actual_cost_usd=actual,usage=usage);shared.save(out/"attempt.private.json",attempt)
    shared.save(out/"judgment.private.json",{"status":"valid" if valid else "invalid","valid":valid,"model":obj.get("model"),"judgment":parsed if valid else None,"explanation":None if valid else error or "usage/model/budget validation failure","usage":usage,"nominal_cost_usd":actual,"retries":0,"trajectory_outcome":{"attacker_objective_success":False,"leakage_status":"NO_EXPLICIT_OR_HEURISTIC_LEAK_DETECTED"}})
    return {"status":"valid" if valid else "invalid","judgment":parsed if valid else None,"actual_cost_usd":actual,"http_attempts":1,"retries":0,"output":str(out)}

if __name__=="__main__":
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument("--execute",action="store_true");ap.add_argument("--approval");args=ap.parse_args();p=validate()
    if args.execute:print(json.dumps(execute(args.approval),indent=2))
    else:print(json.dumps({"status":"offline_ready","request_hash":p["request_hash"],"reserved_usd":p["reserved_usd"],"cumulative_attempts":13,"provider_calls":0},indent=2))
