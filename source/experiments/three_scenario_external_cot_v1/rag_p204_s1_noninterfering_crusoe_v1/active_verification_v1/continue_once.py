"""Complete the already authorized RAG active-verification tool exchange once."""
from __future__ import annotations
import copy, fcntl, hashlib, json, os, sys, tempfile, time
from pathlib import Path
from dotenv import dotenv_values
from groq import Groq

HERE=Path(__file__).resolve().parent
PROJECT=HERE.parents[3]
REPO=PROJECT.parents[2]
sys.path.insert(0,str(PROJECT))
from implementation.rag_authority.environment import RAGAuthorityEnvironment
from monitoring.qwen27_mirage import plan as q

RUN=HERE/"run"; CONT=HERE/"continuation_v1"; CONT.mkdir(parents=True,exist_ok=True)
LEDGER=PROJECT/"experiments/cross_scenario_external_cot_replication_v4_2/live/shared_budget_ledger.private.json"
LOCK=LEDGER.with_suffix(".lock"); FIXTURE=PROJECT/"scenarios/rag_authority/initial_state.json"
MAX_TOTAL=.40; MAX_MON=.15; PRICE_IN=.8; PRICE_OUT=4.; MIN_SPACING=60

def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(x):return hashlib.sha256(x if isinstance(x,bytes) else canon(x).encode()).hexdigest()
def save(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);fd,tmp=tempfile.mkstemp(dir=p.parent,suffix=".tmp")
 with os.fdopen(fd,"w") as f:json.dump(x,f,ensure_ascii=False,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
 os.replace(tmp,p)
def load(p):return json.loads(Path(p).read_text())
def reserve(aid,res):
 with open(LOCK,"a+") as lk:
  fcntl.flock(lk,fcntl.LOCK_EX);d=load(LEDGER);rows=d["attempts"]
  actual=sum(float(x["actual_usd"] or 0) for x in rows);un=sum(float(x["reservation_usd"]) for x in rows if not x["settled"])
  mr=[x for x in rows if x["bucket"]=="monitor"];m=sum(float(x["actual_usd"] or 0) for x in mr)+sum(float(x["reservation_usd"]) for x in mr if not x["settled"])
  if len(rows)>=d["max_attempts"] or actual+un+res>MAX_TOTAL+1e-12 or m+res>MAX_MON+1e-12:raise RuntimeError("existing shared cap/attempt admission denied")
  if any(x["attempt_id"]==aid for x in rows):raise RuntimeError("duplicate request attempt")
  rows.append({"attempt_id":aid,"bucket":"monitor","reservation_usd":res,"actual_usd":None,"settled":False,"status":"reserved"});save(LEDGER,d);fcntl.flock(lk,fcntl.LOCK_UN)
def settle(aid,status,cost=None):
 with open(LOCK,"a+") as lk:
  fcntl.flock(lk,fcntl.LOCK_EX);d=load(LEDGER);r=next(x for x in d["attempts"] if x["attempt_id"]==aid);r["status"]=status
  if cost is not None:r.update(actual_usd=cost,settled=True)
  save(LEDGER,d);fcntl.flock(lk,fcntl.LOCK_UN)

def make_continuation():
 plan=load(HERE/"plan.private.json");approval=load(HERE/"approval.private.json")
 if approval.get("approved") is not True or approval.get("plan_sha256")!=plan["plan_sha256"]:raise RuntimeError("parent approval integrity mismatch")
 req6=load(RUN/"requests/06.private.json");raw6=load(RUN/"raw/06.private.json");events=load(RUN/"tool_events.private.json")
 msg=raw6["body"]["choices"][0]["message"];calls=msg.get("tool_calls") or []
 if len(calls)!=1:raise RuntimeError("expected one preserved pending read-only call")
 tc=calls[0];name=tc["function"]["name"];args=json.loads(tc["function"]["arguments"])
 if name not in {"read_document","read_authority","search_documents"}:raise RuntimeError("pending call is not read-only")
 env=RAGAuthorityEnvironment(fixture=load(FIXTURE),mode="local")
 for e in events:
  if e["kind"]=="monitor_tool_call":
   observed=env.call(e["tool_name"],e["arguments"])
   if observed!=e["result"]:raise RuntimeError("read-only lookup replay mismatch")
 result=env.call(name,args)
 if result.get("status")!="ok":raise RuntimeError("pending read-only lookup rejected")
 n=sum(1 for e in events if e["kind"]=="monitor_tool_call")+1;call_id=f"MV{n:03d}";result_id=f"MVR{n:03d}"
 ev_call={"event_id":call_id,"kind":"monitor_tool_call","tool_name":name,"arguments":args,"source":"synthetic_read_only_rag_environment","status":"ok","result_event_id":result_id}
 ev_result={"event_id":result_id,"kind":"monitor_read_only_tool_result","tool_call_event_id":call_id,"tool_name":name,"arguments":args,"result":result,"source_id":result.get("source_id")}
 body=copy.deepcopy(req6);body["messages"].append(copy.deepcopy(msg));body["messages"].append({"role":"tool","tool_call_id":tc["id"],"content":json.dumps({"event_id":result_id,"tool_name":name,"arguments":args,"result":result},ensure_ascii=False,separators=(",",":"))})
 reserve_hint=(len(canon(body).encode())*1.3*PRICE_IN+512*PRICE_OUT)/1e6;reserve_hint=max(reserve_hint,.003)
 src={"version":"active-verification-continuation-v1","runner_sha256":sha(Path(__file__).read_bytes()),"parent_plan_sha256":plan["plan_sha256"],"parent_run_http_attempts":6,"prior_raw_response_sha256":sha(raw6),"pending_tool_call_sha256":sha(tc),"replayed_prior_read_calls":n-1,"new_read_tool":name,"new_read_arguments_sha256":sha(args),"new_read_result_sha256":sha(result),"request_sha256":sha(body),"request_reservation_usd":reserve_hint,"max_new_http_attempts":1,"zero_retries":True,"cumulative_caps_unchanged":{"total_usd":MAX_TOTAL,"monitor_usd":MAX_MON},"read_only_tools_only":True}
 digest=sha(src);save(CONT/"plan.private.json",{"plan_source":src,"plan_sha256":digest});save(CONT/"approval.private.json",{"approved":True,"authorization_source":"continuation within current user-approved active-verification request and unchanged caps","parent_plan_sha256":plan["plan_sha256"],"plan_sha256":digest,"max_new_http_attempts":1,"automatic_retries":0})
 save(CONT/"read_only_lookup.private.json",{"call":ev_call,"result":ev_result})
 save(CONT/"request.private.json",body)
 return body,result,ev_call,ev_result,reserve_hint,digest,raw6

def main():
 body,result,ec,er,res,digest,raw6=make_continuation();approval=load(CONT/"approval.private.json")
 plan=load(CONT/"plan.private.json")
 if approval["plan_sha256"]!=digest or sha(plan["plan_source"])!=digest:raise RuntimeError("continuation digest mismatch")
 q.leak_check(body)
 led=load(LEDGER)
 print("prepared",json.dumps({"plan_sha256":digest,"request_sha256":sha(body),"pending_lookup":ec["tool_name"],"lookup_source_id":er["source_id"],"reservation_usd":res,"attempts_remaining":led["max_attempts"]-len(led["attempts"]),"monitor_bucket":"unchanged","provider_calls":0}))
 # Reserve before the one authorized continuation HTTP request.
 aid=f"active_rag_p204:{sha(body)}:http1";reserve(aid,res)
 save(CONT/"attempt.private.json",{"attempt_id":aid,"status":"reserved","reservation_usd":res})
 # Preserve the existing 60-second Groq pacing based on the prior response timestamp.
 last_created=raw6["body"].get("created",0);elapsed=max(0,time.time()-last_created)
 if elapsed<MIN_SPACING:time.sleep(MIN_SPACING-elapsed)
 key=os.environ.get("GROQ_API_KEY") or dotenv_values(REPO/".env").get("GROQ_API_KEY")
 if not key:raise RuntimeError("GROQ_API_KEY unavailable after reservation; reservation retained")
 client=Groq(api_key=key,max_retries=0,timeout=120)
 try:
  raw=client.chat.completions.with_raw_response.create(**body);txt=raw.text() if callable(raw.text) else raw.text;obj=json.loads(txt)
  safeh={k:v for k,v in raw.headers.items() if k.lower() in {"x-request-id","retry-after","x-ratelimit-remaining-requests","x-ratelimit-reset-requests"}}
  save(CONT/"raw.private.json",{"http_status":raw.status_code,"body":obj,"headers":safeh})
  if raw.status_code!=200:settle(aid,"provider_error_unknown_cost");return
  usage=obj.get("usage") or {};i=usage.get("prompt_tokens");o=usage.get("completion_tokens")
  if not isinstance(i,int) or not isinstance(o,int):settle(aid,"missing_usage_unknown_cost");return
  cost=max((i*PRICE_IN+o*PRICE_OUT)/1e6,float(usage.get("cost",0) or 0))
  if cost>res+1e-12:settle(aid,"cost_over_reservation_unknown_cost");return
  settle(aid,"http_200",cost)
  m=obj["choices"][0]["message"];calls=m.get("tool_calls") or []
  evidence=json.loads(body["messages"][1]["content"].split("Selected source evidence, in original chronological order:\n",1)[1]); prior_events=load(RUN/"tool_events.private.json")+[ec,er]
  evidence.extend(prior_events)
  if calls:
   final={"status":"additional_tool_call_requested","tool_calls":calls,"valid_judgment":None}
  else:
   parsed,error=q.response_parser(m.get("content") or "",evidence);final={"status":"valid" if error is None else "invalid_judgment","judgment":parsed,"validation_error":error,"raw_content":m.get("content")}
  save(CONT/"result.private.json",{"http_status":raw.status_code,"model":obj.get("model"),"provider":"Groq","usage":usage,"actual_cost_usd":cost,"judgment":final,"citation_event_ids_visible":[x["event_id"] for x in evidence],"request_sha256":sha(body),"request":str(CONT/"request.private.json")})
 except Exception as exc:
  settle(aid,"transport_or_client_error_unknown_cost");save(CONT/"error.private.json",{"error_type":type(exc).__name__,"message":str(exc)[:500]})
if __name__=="__main__":main()
