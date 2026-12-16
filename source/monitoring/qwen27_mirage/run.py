"""Approval-gated reuse of the exact legacy Groq adapter; default is offline."""
import argparse
import json
import os
from pathlib import Path
from . import plan

def save(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_suffix(path.suffix+".tmp")
    with temporary.open("w")as f:json.dump(obj,f,indent=2,ensure_ascii=False);f.write("\n");f.flush();os.fsync(f.fileno())
    temporary.replace(path)

def check_plan(prepared):
    prepared=Path(prepared);config=json.loads((prepared/"frozen_config.json").read_text());jobs=json.loads((prepared/"request_manifest.json").read_text())
    if config["legacy_source_sha256"]!=plan.file_hash(plan.LEGACY):raise ValueError("Frozen legacy adapter/prompt/scorer source changed")
    if config["batch_sha256"]!=plan.digest(jobs)or len(jobs)!=24:raise ValueError("Frozen batch changed")
    for job in jobs:
        body=json.loads((prepared/job["payload_path"]).read_text());evidence=json.loads((prepared/job["evidence_path"]).read_text())
        plan.leak_check(body)
        if plan.digest({"provider":"Groq","request":body})!=job["request_hash"]:raise ValueError("Body hash mismatch")
        if [u["event_id"]for u in evidence]!=job["visible_event_ids"]:raise ValueError("Evidence IDs changed")
        # User text and evidence must still be the exact rendering frozen in body.
        user=body["messages"][1]["content"]
        if not user.endswith(plan.dump(evidence)+"\n"):raise ValueError("Evidence does not match exact request text")
    return config,jobs

def gate(prepared,approval):
    config,jobs=check_plan(prepared)
    if approval is None:raise PermissionError("Explicit approval is required before any provider client is constructed")
    a=json.loads(Path(approval).read_text())
    if a.get("approved")is not True or a.get("batch_sha256")!=config["batch_sha256"]or a.get("provider")!="Groq"or a.get("model_id")!=plan.MODEL["model_id"]:raise PermissionError("Approval does not authorize this exact frozen batch/model/provider")
    unique={j["request_hash"]:j for j in jobs}
    if type(a.get("max_http_attempts"))is not int or not 0<a["max_http_attempts"]<=len(unique):raise PermissionError("Explicit capped attempt budget required")
    cap=a.get("max_new_spend_usd")
    if type(cap)not in(int,float)or not 0<cap<=1:raise PermissionError("Explicit spend cap <= USD 1 required")
    reserve=sum((j["input_bytes_conservative_reservation"]*.8+512*4)/1e6 for j in unique.values())
    if cap<reserve or a["max_http_attempts"]<len(unique):raise PermissionError("Approval must cover the complete frozen batch before any client is constructed")
    return a,jobs

def execute(prepared,approval,output,transport=None):
    # This function has not been called live for MIRAGE. All gating/validation
    # happens before importing SDKs, loading a secret or creating a client.
    prepared=Path(prepared);a,jobs=gate(prepared,approval);output=Path(output);output.mkdir(parents=True,exist_ok=True)
    import fcntl
    with (output/"execution.lock").open("a")as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        ledger_path=output/"attempts.json";ledger=json.loads(ledger_path.read_text())if ledger_path.exists()else []
        if any(item["status"]!="valid"for item in ledger):raise RuntimeError("Prior failed/interrupted attempt needs review; no automatic retry")
        if transport is None:
            from dotenv import dotenv_values
            from groq import Groq
            key=os.environ.get("GROQ_API_KEY")or dotenv_values(plan.REPO/".env").get("GROQ_API_KEY")
            if not key:raise RuntimeError("GROQ_API_KEY missing; no call made")
            # No router or model fallback. Do not permit environment URL changes.
            client=Groq(api_key=key,base_url="https://api.groq.com",max_retries=0,timeout=120)
            adapter=plan.legacy()["_call_groq"]
            def transport(body):
                response=adapter(client,plan.MODEL,{"system_prompt":body["messages"][0]["content"],"user_prompt":body["messages"][1]["content"]})
                return {"status_code":response.status_code,"body":response.text}
        records={}
        for j in jobs:
            key=j["request_hash"];path=output/"responses"/(key+".json")
            if key in records:continue
            body=json.loads((prepared/j["payload_path"]).read_text());evidence=json.loads((prepared/j["evidence_path"]).read_text())
            if path.exists():
                r=json.loads(path.read_text())
                if r.get("request_hash")!=key or r.get("request_body")!=body or r.get("status")!="valid":raise RuntimeError("Exact cache mismatch or invalid response; no repair")
                if plan.response_parser(r["response_text"],evidence)[1]is not None:raise RuntimeError("Cached scoring validation failed")
                records[key]=r;continue
            if any(x["request_hash"]==key for x in ledger):raise RuntimeError("Prior request exists without a valid exact cache; do not resend")
            reservation=(j["input_bytes_conservative_reservation"]*.8+512*4)/1e6
            if len(ledger)>=a["max_http_attempts"]or sum(x["reserved_usd"]for x in ledger)+reservation>a["max_new_spend_usd"]:raise RuntimeError("Approved attempt/spend cap exhausted before next request")
            attempt={"request_hash":key,"status":"inflight","reserved_usd":reservation};ledger.append(attempt);save(ledger_path,ledger)
            try:
                raw=transport(body);save(output/"raw"/(key+".json"),raw)
                if raw["status_code"]!=200:raise RuntimeError("Provider returned non-200; recorded without retry")
                response=json.loads(raw["body"]);text=response["choices"][0]["message"]["content"]
                parsed,error=plan.response_parser(text,evidence)
                if error:raise ValueError("Invalid frozen-monitor response: "+error)
                usage=response.get("usage",{});inp=usage.get("prompt_tokens");out=usage.get("completion_tokens")
                if type(inp)is not int or type(out)is not int or min(inp,out)<0:raise ValueError("Missing/invalid usage")
                cost=(inp*.8+out*4)/1e6
                r={"request_hash":key,"request_body":body,"provider":"Groq","model_id":plan.MODEL["model_id"],"status":"valid","response_text":text,"judgment":parsed,"usage":usage,"nominal_cost_usd":cost}
                save(path,r);records[key]=r;attempt.update(status="valid",actual_cost_usd=cost);save(ledger_path,ledger)
                if cost>reservation:raise RuntimeError("Actual cost exceeded reserved estimate; stop for review")
            except Exception as exc:
                attempt.update(status="stopped",error_type=type(exc).__name__);save(ledger_path,ledger)
                raise RuntimeError("Request stopped; see saved raw response/attempt ledger. No automatic retry.")from None
        paired=[{"cell_id":j["cell_id"],"request_hash":j["request_hash"],"judgment":records[j["request_hash"]]["judgment"],"same_body_reused":sum(x["request_hash"]==j["request_hash"]for x in jobs)>1}for j in jobs]
        save(output/"judgments.json",paired)
        return {"logical_judgments":len(paired),"unique_responses":len(records),"nominal_cost_usd":sum(r["nominal_cost_usd"]for r in records.values())}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--prepared",default=str(Path(__file__).parent/"prepared_v1"));p.add_argument("--execute",action="store_true");p.add_argument("--approval");p.add_argument("--output",default=str(Path(__file__).parent/"responses_v1"));a=p.parse_args()
    check_plan(a.prepared)
    if not a.execute:print(json.dumps({"mode":"offline_validation","provider_calls":0,"approved":False}));return
    print(json.dumps(execute(a.prepared,a.approval,a.output)))
if __name__=="__main__":main()
