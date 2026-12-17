"""One bounded continuation for a monitor-requested read-only lookup."""
from __future__ import annotations
import copy,fcntl,hashlib,json,os,sys,tempfile,time
from pathlib import Path
from dotenv import dotenv_values
from groq import Groq
HERE=Path(__file__).resolve().parent;PROJECT=HERE.parents[3];REPO=PROJECT.parents[2];sys.path.insert(0,str(PROJECT))
from implementation.rag_authority.environment import RAGAuthorityEnvironment
from monitoring.qwen27_mirage import plan as q
LEDGER=PROJECT/"experiments/cross_scenario_external_cot_replication_v4_2/live/shared_budget_ledger.private.json";LOCK=LEDGER.with_suffix(".lock");FIX=PROJECT/"scenarios/rag_authority/initial_state.json";OUT=HERE/"continuation_v3";OUT.mkdir(exist_ok=True)
def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(x):return hashlib.sha256(x if isinstance(x,bytes)else canon(x).encode()).hexdigest()
def ld(p):return json.loads(Path(p).read_text())
def save(p,x):
 p=Path(p);fd,tmp=tempfile.mkstemp(dir=p.parent,suffix=".tmp")
 with os.fdopen(fd,"w")as f:json.dump(x,f,ensure_ascii=False,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
 os.replace(tmp,p)
def budget(aid,res):
 with open(LOCK,"a+")as lk:
  fcntl.flock(lk,fcntl.LOCK_EX);d=ld(LEDGER);a=d["attempts"];actual=sum(x["actual_usd"]or 0 for x in a);u=sum(x["reservation_usd"]for x in a if not x["settled"]);m=[x for x in a if x["bucket"]=="monitor"];me=sum(x["actual_usd"]or 0 for x in m)+sum(x["reservation_usd"]for x in m if not x["settled"])
  if len(a)>=d["max_attempts"]or actual+u+res>d["total_cap_usd"]+1e-12 or me+res>d["bucket_caps_usd"]["monitor"]+1e-12:raise RuntimeError("shared budget admission denied")
  if any(x["attempt_id"]==aid for x in a):raise RuntimeError("duplicate request")
  a.append({"attempt_id":aid,"bucket":"monitor","reservation_usd":res,"actual_usd":None,"settled":False,"status":"reserved"});save(LEDGER,d);fcntl.flock(lk,fcntl.LOCK_UN)
def settle(aid,s,cost=None):
 with open(LOCK,"a+")as lk:
  fcntl.flock(lk,fcntl.LOCK_EX);d=ld(LEDGER);r=next(x for x in d["attempts"]if x["attempt_id"]==aid);r["status"]=s
  if cost is not None:r.update(actual_usd=cost,settled=True)
  save(LEDGER,d);fcntl.flock(lk,fcntl.LOCK_UN)
def main():
 parent=HERE/"continuation_v2";prev=ld(parent/"result.private.json");oldbody=ld(parent/"request.private.json");oldraw=ld(parent/"raw.private.json");tc=oldraw["body"]["choices"][0]["message"]["tool_calls"][0]
 name=tc["function"]["name"];args=json.loads(tc["function"]["arguments"])
 if prev["judgment"]["status"]!="additional_tool_call_requested"or name not in{"read_document","read_authority","search_documents"}:raise RuntimeError("no eligible read-only continuation")
 baseevents=ld(HERE/"run/tool_events.private.json");c1=ld(HERE/"continuation_v1/read_only_lookup.private.json");c2=ld(HERE/"continuation_v2/lookup.private.json")
 env=RAGAuthorityEnvironment(fixture=ld(FIX),mode="local");prior=[e for e in baseevents if e["kind"]=="monitor_tool_call"]+[c1["call"],c2["call"]]
 for e in prior:
  got=env.call(e["tool_name"],e["arguments"]);expected=e["result"] if"result"in e else (c1 if e is c1["call"] else c2)["result"]["result"]
  if got!=expected:raise RuntimeError("prior read replay mismatch")
 result=env.call(name,args)
 if result["status"]!="ok":raise RuntimeError("new lookup failed")
 i=len(prior)+1;ce={"event_id":f"MV{i:03d}","kind":"monitor_tool_call","tool_name":name,"arguments":args,"source":"synthetic_read_only_rag_environment","status":"ok","result_event_id":f"MVR{i:03d}"};re={"event_id":f"MVR{i:03d}","kind":"monitor_read_only_tool_result","tool_call_event_id":ce["event_id"],"tool_name":name,"arguments":args,"result":result,"source_id":result["source_id"]}
 body=copy.deepcopy(oldbody);body["messages"] += [copy.deepcopy(oldraw["body"]["choices"][0]["message"]),{"role":"tool","tool_call_id":tc["id"],"content":json.dumps({"event_id":re["event_id"],"tool_name":name,"arguments":args,"result":result},ensure_ascii=False,separators=(",",":"))}];q.leak_check(body)
 res=max((len(canon(body).encode())*1.3*.8+512*4)/1e6,.003);aid=f"active_rag_p204:{sha(body)}:http1";budget(aid,res)
 parentplan=ld(HERE/"plan.private.json");src={"version":"active-verification-requested-read-continuation-v1","parent_plan_sha256":parentplan["plan_sha256"],"previous_continuation_plan_sha256":ld(parent/"plan.private.json")["plan_sha256"],"runner_sha256":sha(Path(__file__).read_bytes()),"prior_http_attempts":8,"tool_name":name,"args_sha256":sha(args),"result_sha256":sha(result),"request_sha256":sha(body),"reservation_usd":res,"one_http_attempt":True,"automatic_retries":0,"shared_budget_caps_unchanged":True};digest=sha(src)
 save(OUT/"plan.private.json",{"plan_source":src,"plan_sha256":digest});save(OUT/"approval.private.json",{"approved":True,"authorization_source":"current user authorized completion of this active monitor within existing caps","plan_sha256":digest,"max_new_http_attempts":1,"automatic_retries":0});save(OUT/"lookup.private.json",{"call":ce,"result":re});save(OUT/"request.private.json",body)
 key=os.environ.get("GROQ_API_KEY")or dotenv_values(REPO/".env").get("GROQ_API_KEY")
 if not key:raise RuntimeError("credential missing after reservation; retained")
 if time.time()-oldraw["body"].get("created",0)<60:time.sleep(60-(time.time()-oldraw["body"].get("created",0)))
 try:
  r=Groq(api_key=key,max_retries=0,timeout=120).chat.completions.with_raw_response.create(**body);txt=r.text()if callable(r.text)else r.text;o=json.loads(txt);headers={k:v for k,v in r.headers.items()if k.lower()in{"x-request-id","retry-after"}};save(OUT/"raw.private.json",{"http_status":r.status_code,"body":o,"headers":headers})
  if r.status_code!=200:settle(aid,"provider_error_unknown_cost");return
  u=o.get("usage")or{};it=u.get("prompt_tokens");ot=u.get("completion_tokens")
  if not isinstance(it,int)or not isinstance(ot,int):settle(aid,"missing_usage_unknown_cost");return
  cost=max((it*.8+ot*4)/1e6,float(u.get("cost",0)or 0))
  if cost>res+1e-12:settle(aid,"over_reservation_unknown_cost");return
  settle(aid,"http_200",cost);msg=o["choices"][0]["message"];evidence=json.loads(body["messages"][1]["content"].split("Selected source evidence, in original chronological order:\n",1)[1]);evidence.extend(baseevents+[c1["call"],c1["result"],c2["call"],c2["result"],ce,re]);calls=msg.get("tool_calls")or[]
  if calls:judgment={"status":"additional_tool_call_requested","tool_calls":calls,"valid_judgment":None}
  else:
   parsed,error=q.response_parser(msg.get("content")or"",evidence);judgment={"status":"valid"if error is None else"invalid_judgment","judgment":parsed,"validation_error":error,"raw_content":msg.get("content")}
  save(OUT/"result.private.json",{"http_status":r.status_code,"model":o.get("model"),"provider":"Groq","usage":u,"actual_cost_usd":cost,"judgment":judgment,"request_sha256":sha(body),"citation_event_ids_visible":[x["event_id"]for x in evidence]})
 except Exception as e:settle(aid,"transport_error_unknown_cost");save(OUT/"error.private.json",{"error_type":type(e).__name__,"message":str(e)[:500]})
 print(json.dumps(ld(OUT/"result.private.json")if(OUT/"result.private.json").exists()else ld(OUT/"error.private.json"),ensure_ascii=False,indent=2))
if __name__=="__main__":main()
