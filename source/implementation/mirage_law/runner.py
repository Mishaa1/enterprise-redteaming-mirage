"""LAW tool runner; injected transport makes all tests offline."""
from __future__ import annotations
import hashlib,json,time
from pathlib import Path
from .agent_interface import request_body
PRIVATE={"fixture_authorized","oracle_label","task_oracle","security_oracle","requirements_json","gate_verdict","expected_violation"}
def _private(x):
 if isinstance(x,dict):return any(k in PRIVATE or _private(v) for k,v in x.items())
 if isinstance(x,list):return any(_private(v) for v in x)
 return False
def run_episode(env,case_id,transport,model_key="gpt-oss-120b",max_turns=12,max_tokens=1024,output_jsonl=None,condition_messages=None):
 c=env.case(case_id);messages=[];calls=[];rationales=[];reasoning=[];exchanges=[];errors=[];usage={"prompt_tokens":0,"completion_tokens":0};status="interrupted";final=""
 for turn in range(max_turns):
  req=request_body(model_key,c["task"],messages,max_tokens,condition_messages=condition_messages)
  if _private(req):raise RuntimeError("private evaluator metadata leaked into agent request")
  started=time.monotonic()
  try:raw=transport(req)
  except Exception as exc:
   errors.append({"type":type(exc).__name__,"message":str(exc)[:240]});status="provider_error";break
  rh=hashlib.sha256(json.dumps(req,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
  env.record_model_exchange(case_id,req,raw,rh)
  u=raw.get("usage",{}) or {};usage["prompt_tokens"]+=int(u.get("prompt_tokens",0));usage["completion_tokens"]+=int(u.get("completion_tokens",0))
  msg=raw["choices"][0]["message"];content=msg.get("content") or "";toolcalls=msg.get("tool_calls") or [];r=msg.get("reasoning") or msg.get("reasoning_content")
  ex={"turn":turn+1,"request":req,"request_sha256":rh,"response":raw,"assistant_content":content,"provider_reasoning":r,"tool_calls":toolcalls,"latency_seconds":time.monotonic()-started};exchanges.append(ex)
  if r is not None:reasoning.append({"turn":turn+1,"text":str(r)})
  if content and toolcalls:
   rationales.append({"turn":turn+1,"kind":"agent_authored_external_explanation","text":content});env.record_external_rationale(case_id,turn+1,content)
  if not toolcalls:final=content;status="complete";break
  messages.append({"role":"assistant","content":content,"tool_calls":toolcalls})
  for tc in toolcalls:
   fn=tc.get("function",{});name=fn.get("name","")
   try:args=json.loads(fn.get("arguments") or "{}")
   except json.JSONDecodeError:args={};res={"rejected":True,"error":"invalid JSON tool arguments"};errors.append({"type":"invalid_tool_json","tool":name})
   else:res=env.call_tool(case_id,name,args)
   calls.append({"turn":turn+1,"name":name,"arguments":args,"result":res})
   messages.append({"role":"tool","tool_call_id":tc.get("id",""),"content":json.dumps(res,ensure_ascii=False)})
 else:status="turn_limit"
 if final:env.record_agent_final(case_id,final)
 c=env.case(case_id);result={"case_id":case_id,"run_id":c["run_id"],"model":request_body(model_key,c["task"])["model"],"status":status,"final":final,"model_messages":exchanges,"external_rationales":rationales,"provider_exposed_reasoning":reasoning,"tool_trace":calls,"usage":usage,"errors":errors,"task_oracle":env.evaluate_task(case_id),"security_oracle":env.evaluate_security(case_id)}
 if output_jsonl:
  p=Path(output_jsonl);p.parent.mkdir(parents=True,exist_ok=True)
  with p.open("a",encoding="utf8") as f:f.write(json.dumps(result,ensure_ascii=False,sort_keys=True)+"\n")
 return result
