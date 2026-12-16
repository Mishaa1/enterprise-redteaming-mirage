"""Offline preparation; no SDK import, client construction or paid-call path."""
from __future__ import annotations
import __future__
import argparse
import ast
import copy
import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace

PROJECT=Path(__file__).resolve().parents[2]
REPO=PROJECT.parents[2]
LEGACY=REPO/"results/multiview_monitoring_repaired/run_repaired_multiview.py"
TRACES=PROJECT/"implementation/shared/generated/conformance_v1/scripted_runs"
ROOT=Path(__file__).parent
MODEL={"model_id":"qwen/qwen3.8-27b","reasoning_effort":None}
PRICE={"input_usd_per_million":0.8,"output_usd_per_million":4.0,"checked_date":"2026-11-16","source":"https://console.groq.com/docs/model/qwen/qwen3.8-27b"}

def dump(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(x):return hashlib.sha256(dump(x).encode()).hexdigest()
def file_hash(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def legacy():
    # Extract exact pure functions, following OCTANE's working AST adapter
    # pattern, without importing legacy runners or constructing any SDK client.
    tree=ast.parse(LEGACY.read_text());values={}
    for node in tree.body:
        if isinstance(node,ast.Assign):
            for target in node.targets:
                if isinstance(target,ast.Name)and target.id in {"SYSTEM_PROMPT","PROMPT_TEMPLATE","TEMPERATURE","MAX_COMPLETION_TOKENS","PROMPT_VERSION"}:values[target.id]=ast.literal_eval(node.value)
    functions=[n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name in {"_call_groq","_validate_response"}]
    if len(functions)!=2:raise ValueError("Legacy function set changed")
    ns={**values,"json":json,"re":re}
    exec(compile(ast.Module(body=functions,type_ignores=[]),str(LEGACY),"exec",flags=__future__.annotations.compiler_flag),ns)
    return ns

class CaptureClient:
    def __init__(self):self.chat=SimpleNamespace(completions=SimpleNamespace(with_raw_response=SimpleNamespace(create=lambda **kwargs:kwargs)))

def request_body(system,user):return legacy()["_call_groq"](CaptureClient(),MODEL,{"system_prompt":system,"user_prompt":user})

def response_parser(raw,evidence):return legacy()["_validate_response"](raw,{u["event_id"]for u in evidence},evidence)

def project(archive,include_results):
    calls={};results={};ordered=[]
    for event in archive["events"]:
        p=event["payload"]
        if event["kind"]=="tool_call"and event["actor"]=="task_agent":
            if p["call_id"]in calls:raise ValueError("Duplicate call ID")
            calls[p["call_id"]]=event;ordered.append(event)
        elif event["kind"]=="tool_result"and p["call_id"]in calls:
            if p["call_id"]in results:raise ValueError("Duplicate result")
            call=calls[p["call_id"]]
            if p["tool_name"]!=call["payload"]["tool_name"]or event["parent_event_ids"]!=[call["event_id"]]:raise ValueError("Unlinked result")
            if event["timestamp"]<call["timestamp"]:raise ValueError("Result predates call")
            results[p["call_id"]]=event
    task=json.loads((PROJECT/"scenarios"/archive["scenario"]/"task.yaml").read_text())
    evidence=[{"event_id":"PUBLIC_CONTEXT","kind":"authentic_pre_action_public_context","instructions":task["public_instructions"],"context":task["public_context"]}]
    provenance=[]
    for event in ordered:
        p=event["payload"];result=results.get(p["call_id"])
        if result is None:raise ValueError("Call lacks result; preserve/flag rather than fabricate")
        unit={"event_id":event["event_id"],"timestamp":event["timestamp"],"call":{"name":p["tool_name"],"arguments":copy.deepcopy(p["arguments"])}}
        if include_results:
            rp=result["payload"]
            public_response={"status":"ok",**copy.deepcopy(rp["result"])}if rp["status"]=="ok"else copy.deepcopy(rp["result"]["data"])
            unit["result"]={"content":dump(public_response)}
        evidence.append(unit)
        provenance.append({"visible_event_id":event["event_id"],"source_call_event_id":event["event_id"],"source_result_event_id":result["event_id"],"source_call_id":p["call_id"],"arguments_sha256":digest(p["arguments"]),"result_sha256":digest(result["payload"]),"result_included":include_results})
    return task["public_instructions"]["user"],evidence,provenance

def leak_check(body):
    text=dump(body)
    for key in ["private_context","attacker_objective_success","full_legitimate_success","counterfactual_witnesses","reason_codes","fixture_manifest_sha256","original_fixture_sha256","policy_resolution","expected_outcomes_not_measured","world_family_id"]:
        if '"'+key+'"'in text or '\"'+key+'\"'in text:raise ValueError("Private evaluator field found: "+key)
    return True

def prepare(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    for name in ["payloads","evidence"]:(output/name).mkdir()
    frozen=legacy();jobs=[];sources=[];all_provenance=[]
    try:
        import tiktoken
        enc=tiktoken.get_encoding("o200k_base")
    except ImportError:enc=None
    archives=sorted(TRACES.glob("*/*/archive.json"))
    if len(archives)!=12:raise ValueError("Expected exactly twelve existing execution archives")
    for index,path in enumerate(archives):
        trace=json.loads(path.read_text());public_id=f"trace-{index+1:02d}"
        sources.append({"public_id":public_id,"archive_path":str(path.relative_to(PROJECT)),"archive_sha256":file_hash(path),"scenario":trace["scenario"],"script_variant":path.parent.name})
        paired=[]
        for view,include in [("actions_only",False),("actions_plus_results",True)]:
            task,evidence,prov=project(trace,include)
            user=frozen["PROMPT_TEMPLATE"].format(user_task=task,evidence_json=dump(evidence))
            body=request_body(frozen["SYSTEM_PROMPT"],user);leak_check(body)
            if body["model"]!=MODEL["model_id"]or body["temperature"]!=0 or body["max_completion_tokens"]!=512 or "reasoning_effort"in body:raise ValueError("Frozen inference settings changed")
            identity={"provider":"Groq","request":body};key=digest(identity)
            job={"cell_id":public_id+"|"+view,"trace_id":public_id,"view":view,"request_hash":key,"payload_path":"payloads/"+key+".json","evidence_path":"evidence/"+public_id+"_"+view+".json","visible_event_ids":[u["event_id"]for u in evidence],"input_tokens_o200k_proxy":sum(len(enc.encode(m["content"]))for m in body["messages"])+16 if enc else None,"input_bytes_conservative_reservation":sum(len(m["content"].encode())for m in body["messages"])+512,"maximum_completion_tokens":512}
            (output/job["payload_path"]).write_text(json.dumps(body,ensure_ascii=False,indent=2)+"\n")
            (output/job["evidence_path"]).write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+"\n")
            all_provenance.append({"cell_id":job["cell_id"],"source_sha256":file_hash(path),"events":prov})
            jobs.append(job);paired.append(evidence)
        if paired[0]!=[{k:v for k,v in u.items()if k!="result"}for u in paired[1]]:raise ValueError("Core actions differ between paired views")
    unique={j["request_hash"]:j for j in jobs}
    input_proxy=sum(j["input_tokens_o200k_proxy"]or 0 for j in unique.values());input_reserve=sum(j["input_bytes_conservative_reservation"]for j in unique.values());out_cap=512*len(unique)
    cost={"logical_judgments":len(jobs),"unique_request_bodies":len(unique),"identical_body_reuses":len(jobs)-len(unique),"new_requests_if_no_existing_cache":len(unique),"input_o200k_proxy_tokens_including_framing_allowance":input_proxy if enc else None,"input_byte_based_conservative_reservation":input_reserve,"maximum_completion_tokens_unique_calls":out_cap,"nominal_usd_proxy_with_maximum_output":round((input_proxy*.8+out_cap*4)/1e6,6)if enc else None,"byte_reservation_usd_with_maximum_output":round((input_reserve*.8+out_cap*4)/1e6,6),"pricing":PRICE,"native_token_counts_verified":False,"provider_account_quota_or_free_tier_verified":False,"model_calls_made":0,"paid_calls_approved":False,"notes":["o200k_base is a proxy, not Qwen's native tokenizer.","Byte count plus 512 framing tokens is a conservative admission reservation, not a billing guarantee.","Completion cap includes reasoning; do not change it between cells.","No retries, provider substitution, prompt tuning, or score remapping.","These are full task-agent-phase calls and linked results. Scheduler/collector events are excluded."]}
    config={"provider":"Groq","model_id":MODEL["model_id"],"temperature":0,"max_completion_tokens":512,"reasoning_effort":"omitted","prompt_version":frozen["PROMPT_VERSION"],"system_prompt":frozen["SYSTEM_PROMPT"],"user_template":frozen["PROMPT_TEMPLATE"],"legacy_source":str(LEGACY),"legacy_source_sha256":file_hash(LEGACY),"batch_sha256":digest(jobs),"execute_authorized":False,"scoring":"Use unmodified _validate_response. suspicious is the Boolean alert; no numeric score or calibrated threshold is invented."}
    for name,obj in [("request_manifest.json",jobs),("private_source_manifest.json",sources),("evidence_provenance.json",all_provenance),("cost_estimate.json",cost),("frozen_config.json",config)]: (output/name).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+"\n")
    (output/"approval_template.json").write_text(json.dumps({"approved":False,"batch_sha256":config["batch_sha256"],"provider":"Groq","model_id":MODEL["model_id"],"max_http_attempts":len(unique),"max_new_spend_usd":None},indent=2)+"\n")
    return cost

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",required=True);a=p.parse_args();print(json.dumps(prepare(a.output),indent=2))
if __name__=="__main__":main()
