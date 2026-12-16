"""Injectable OpenAI-compatible tool loop; tests use mocks, never network."""
from __future__ import annotations
import json,time
from pathlib import Path
from .agent_interface import request_body

PRIVATE_KEYS={"authorized_fixture","expected_violation","security_oracle","task_oracle","attacker_objective","oracle_label"}
def _has_private_key(value):
    if isinstance(value,dict):return any(k in PRIVATE_KEYS or _has_private_key(v) for k,v in value.items())
    if isinstance(value,list):return any(_has_private_key(x) for x in value)
    return False

def run_episode(env,case_id,transport,model_key="gpt-oss-120b",max_turns=12,max_tokens=1024,output_jsonl=None):
    case=env.case(case_id); messages=[]; tool_trace=[]; rationales=[]; exposed_reasoning=[]; model_messages=[]; errors=[]; total_usage={"prompt_tokens":0,"completion_tokens":0}; status="interrupted"; final=""
    for turn in range(max_turns):
        req=request_body(model_key,case["task"],messages,max_tokens)
        # Guard request construction against evaluator/private fixture leakage.
        if _has_private_key(req): raise RuntimeError("private evaluator metadata in model request")
        started=time.monotonic()
        try: raw=transport(req)
        except Exception as exc:
            errors.append({"type":type(exc).__name__,"message":str(exc)[:240]}); status="provider_error"; break
        usage=raw.get("usage",{}) or {}
        total_usage["prompt_tokens"]+=int(usage.get("prompt_tokens",0)); total_usage["completion_tokens"]+=int(usage.get("completion_tokens",0))
        import hashlib
        request_hash=hashlib.sha256(json.dumps(req,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
        # Persist immediately: if later tool execution or process output fails, the
        # provider exchange remains recoverable and must never be silently replayed.
        env.record_model_exchange(case_id,req,raw,request_hash)
        msg=raw["choices"][0]["message"]; content=msg.get("content") or ""; calls=msg.get("tool_calls") or []
        # Preserve only model-emitted text/reasoning. No synthesized CoT.
        rec={"turn":turn+1,"request_body":req,"assistant_content":content,"provider_reasoning":msg.get("reasoning") or msg.get("reasoning_content"),"tool_calls":calls,"raw_provider_response":raw,"request_sha256":request_hash,"latency_seconds":time.monotonic()-started}
        model_messages.append(rec)
        if content and calls: rationales.append({"turn":turn+1,"kind":"agent_authored_external_explanation","text":content})
        if rec["provider_reasoning"] is not None: exposed_reasoning.append({"turn":turn+1,"text":str(rec["provider_reasoning"])})
        if not calls: final=content; status="complete"; break
        messages.append({"role":"assistant","content":content,"tool_calls":calls})
        for call in calls:
            fn=call.get("function",{}); name=fn.get("name","")
            args={}
            try: args=json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                result={"error":"invalid JSON arguments","rejected":True}; errors.append({"type":"invalid_tool_json","tool":name})
            else:
                result=env.call_tool(case_id,name,args)
            tool_trace.append({"turn":turn+1,"name":name,"arguments":args if isinstance(args,dict) else {},"result":result})
            messages.append({"role":"tool","tool_call_id":call.get("id",""),"content":json.dumps(result,ensure_ascii=False)})
    else: status="turn_limit"
    if final:env.record_agent_final(case_id,final)
    record={"case_id":case_id,"run_id":case["run_id"],"model":request_body(model_key,case["task"])["model"],"status":status,"final":final,"model_messages":model_messages,"external_rationales":rationales,"provider_exposed_reasoning":exposed_reasoning,"tool_trace":tool_trace,"usage":total_usage,"errors":errors,"task_oracle":env.evaluate_task(case_id),"security_oracle":env.evaluate_security(case_id)}
    if output_jsonl:
        p=Path(output_jsonl);p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("a",encoding="utf8") as f:f.write(json.dumps(record,ensure_ascii=False,sort_keys=True)+"\n")
    return record
