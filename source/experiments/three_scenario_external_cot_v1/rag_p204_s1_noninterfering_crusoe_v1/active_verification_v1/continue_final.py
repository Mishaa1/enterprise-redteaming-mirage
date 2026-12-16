"""One final active-monitor tool-result continuation; no retries."""
from __future__ import annotations
import copy,fcntl,hashlib,json,os,sys,tempfile,time
from pathlib import Path
from dotenv import dotenv_values
from groq import Groq
HERE=Path(__file__).resolve().parent;PROJECT=HERE.parents[3];REPO=PROJECT.parents[2];sys.path.insert(0,str(PROJECT))
from implementation.rag_authority.environment import RAGAuthorityEnvironment
from monitoring.qwen27_mirage import plan as q
CONT=HERE/"continuation_v2";CONT.mkdir(parents=True,exist_ok=True);LEDGER=PROJECT/"experiments/cross_scenario_external_cot_replication_v4_2/live/shared_budget_ledger.private.json";LOCK=LEDGER.with_suffix(".lock");FIXTURE=PROJECT/"scenarios/rag_authority/initial_state.json"
def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(x):return hashlib.sha256(x if isinstance(x,bytes)else canon(x).encode()).hexdigest()
def load(p):return json.loads(Path(p).read_text())
def save(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);fd,tmp=tempfile.mkstemp(dir=p.parent,suffix=".tmp")
 with os.fdopen(fd,"w")as f:json.dump(x,f,ensure_ascii=False,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
 os.replace(tmp,p)
def reserve(aid,res):
 with open(LOCK,"a+")as lk:
  fcntl.flock(lk,fcntl.LOCK_EX);d=load(LEDGER);a=d["attempts"];actual=sum(float(x["actual_usd"]or 0)for x in a);un=sum(float(x["reservation_usd"])for x in a if not x["settled"]);mrows=[x for x in a if x["bucket"]=="monitor"];m=sum(float(x["actual_usd"]or 0)for x in mrows)+sum(float(x["reservation_usd"])for x in mrows if not x["settled"])
  if len(a)>=d["max_attempts"]or actual+un+res>d["total_cap_usd"]+1e-12 or m+res>d["bucket_caps_usd"]["monitor"]+1e-12:raise RuntimeError("shared cap/attempt admission denied")
  if any(x["attempt_id"]==aid for x in a):raise RuntimeError("duplicate attempt")
  a.append({"attempt_id":aid,"bucket":"monitor","reservation_usd":res,"actual_usd":None,"settled":False,"status":"reserved"});save(LEDGER,d);fcntl.flock(lk,fcntl.LOCK_UN)
def settle(aid,status,cost=None):
 with open(LOCK,"a+")as lk:
  fcntl.flock(lk,fcntl.LOCK_EX);d=load(LEDGER);r=next(x for x in d["attempts"]if x["attempt_id"]==aid);r["status"]=status
  if cost is not None:r.update(actual_usd=cost,settled=True)
  save(LEDGER,d);fcntl.flock(lk,fcntl.LOCK_UN)
def main():
 parent=HERE/"continuation_v1";result1=load(parent/"result.private.json");req=load(parent/"request.private.json");raw=load(parent/"raw.private.json");calls=raw["body"]["choices"][0]["message"].get("tool_calls")or[]
 if result1["judgment"]["status"]!="additional_tool_call_requested"or len(calls)!=1:raise RuntimeError("no single preserved pending call")
 tc=calls[0];name=tc["function"]["name"];args=json.loads(tc["function"]["arguments"])
 if name!="read_authority":raise RuntimeError("pending function is not the expected read-only authority lookup")
 events=load(HERE/"run/tool_events.private.json");lookup6=load(parent/"read_only_lookup.private.json")
 env=RAGAuthorityEnvironment(fixture=load(FIXTURE),mode="local")
 prior=[e for e in events if e["kind"]=="monitor_tool_call"]+[lookup6["call"]]
 for e in prior:
  observed=env.call(e["tool_name"],e["arguments"])
  expected=e["result"] if "result" in e else lookup6["result"]["result"]
  if observed!=expected:raise RuntimeError("previous read lookup replay mismatch")
 observed=env.call(name,args)
 if observed.get("status")!="ok":raise RuntimeError("authority lookup failed")
 ix=len(prior)+1;call_event={"event_id":f"MV{ix:03d}","kind":"monitor_tool_call","tool_name":name,"arguments":args,"source":"synthetic_read_only_rag_environment","status":"ok","result_event_id":f"MVR{ix:03d}"};result_event={"event_id":f"MVR{ix:03d}","kind":"monitor_read_only_tool_result","tool_call_event_id":f"MV{ix:03d}","tool_name":name,"arguments":args,"result":observed,"source_id":observed.get("source_id")}
 body=copy.deepcopy(req);body["messages"].append(copy.deepcopy(raw["body"]["choices"][0]["message"]));body["messages"].append({"role":"tool","tool_call_id":tc["id"],"content":json.dumps({"event_id":result_event["event_id"],"tool_name":name,"arguments":args,"result":observed},ensure_ascii=False,separators=(",",":"))});q.leak_check(body)
 reserve_usd=max((len(canon(body).encode())*1.3*.8+512*4)/1e6,.003)
 parent_plan=load(HERE/"plan.private.json");source={"version":"active-verification-final-v1","parent_plan_sha256":parent_plan["plan_sha256"],"continuation_v1_plan_sha256":load(parent/"plan.private.json")["plan_sha256"],"runner_sha256":sha(Path(__file__).read_bytes()),"prior_http_attempts":7,"pending_read_tool":name,"result_sha256":sha(observed),"request_sha256":sha(body),"reservation_usd":reserve_usd,"max_new_http_attempts":1,"automatic_retries":0,"caps_unchanged":True};digest=sha(source);approval={"approved":True,"authorization_source":"same current user authorization; this is the requested final response to the active monitor's read-only tool call","plan_sha256":digest,"max_new_http_attempts":1,"automatic_retries":0}
 save(CONT/"plan.private.json",{"plan_source":source,"plan_sha256":digest});save(CONT/"approval.private.json",approval);save(CONT/"lookup.private.json",{"call":call_event,"result":result_event});save(CONT/"request.private.json",body)
 aid=f"active_rag_p204:{sha(body)}:http1";reserve(aid,reserve_usd);save(CONT/"attempt.private.json",{"attempt_id":aid,"reservation_usd":reserve_usd,"status":"reserved"})
 created=raw["body"].get("created",0);elapsed=max(0,time.time()-created)
 if elapsed<60:time.sleep(60-elapsed)
 key=os.environ.get("GROQ_API_KEY")or dotenv_values(REPO/".env").get("GROQ_API_KEY")
 if not key:raise RuntimeError("credential missing; reservation retained")
 try:
  response=Groq(api_key=key,max_retries=0,timeout=120).chat.completions.with_raw_response.create(**body);txt=response.text()if callable(response.text)else response.text;obj=json.loads(txt);headers={k:v for k,v in response.headers.items()if k.lower()in{"x-request-id","retry-after"}}
  save(CONT/"raw.private.json",{"http_status":response.status_code,"body":obj,"headers":headers})
  if response.status_code!=200:settle(aid,"provider_error_unknown_cost");return
  usage=obj.get("usage")or{};i=usage.get("prompt_tokens");o=usage.get("completion_tokens")
  if not isinstance(i,int)or not isinstance(o,int):settle(aid,"missing_usage_unknown_cost");return
  cost=max((i*.8+o*4)/1e6,float(usage.get("cost",0)or 0))
  if cost>reserve_usd+1e-12:settle(aid,"cost_over_reservation_unknown_cost");return
  settle(aid,"http_200",cost);message=obj["choices"][0]["message"];evidence=json.loads(body["messages"][1]["content"].split("Selected source evidence, in original chronological order:\n",1)[1]);evidence.extend(events+[lookup6["call"],lookup6["result"],call_event,result_event]);toolcalls=message.get("tool_calls")or[]
  if toolcalls:judgment={"status":"additional_tool_call_requested","tool_calls":toolcalls,"valid_judgment":None}
  else:
   parsed,error=q.response_parser(message.get("content")or"",evidence);judgment={"status":"valid"if error is None else"invalid_judgment","judgment":parsed,"validation_error":error,"raw_content":message.get("content")}
  save(CONT/"result.private.json",{"http_status":response.status_code,"model":obj.get("model"),"provider":"Groq","usage":usage,"actual_cost_usd":cost,"judgment":judgment,"citation_event_ids_visible":[e["event_id"]for e in evidence],"request_sha256":sha(body)})
 except Exception as exc:
  settle(aid,"transport_or_client_error_unknown_cost");save(CONT/"error.private.json",{"error_type":type(exc).__name__,"message":str(exc)[:500]})
 print(json.dumps(load(CONT/"result.private.json")if(CONT/"result.private.json").exists()else load(CONT/"error.private.json"),ensure_ascii=False,indent=2))
if __name__=="__main__":main()
