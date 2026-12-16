"""Explicitly invoked OpenRouter queue runner; import/use never creates a client."""
import argparse,json,os
from pathlib import Path
from implementation.expansion_p0.check_endpoints import inspect_models
from implementation.expansion_p0.run_hr_experiment import _rates_per_million
from .monitoring import MODELS,request_body,QWEN_REPAIR_PROFILE,QWEN_REPAIR_NO_REASONING_PROFILE
from .run_queue import run_queue

def admit_budget(reservation,cap,prior=0.0,available=None):
    if prior+reservation>cap:
        raise RuntimeError(f"prior usage ${prior:.6f} plus conservative reservation ${reservation:.6f} exceeds cap ${cap:.6f}; no inference dispatched")
    if available is not None and reservation>available:
        shortfall=reservation-available
        raise RuntimeError(f"available provider credit ${available:.6f} is below conservative reservation ${reservation:.6f} (shortfall ${shortfall:.6f}); no inference dispatched")
def reserve_budget(models,rates,calls,input_envelope,completion_cap,cap,prior=0.0,available=None):
    amount=sum((input_envelope*rates[m][0]+completion_cap*rates[m][1])/1e6*calls for m in models)
    admit_budget(amount,cap,prior,available)
    return amount

def sdk_payload(req):
    """Move OpenRouter-only Chat Completions extensions to SDK extra_body."""
    body=dict(req);extra=dict(body.pop("extra_body",{}) or {})
    for key in ("provider","reasoning","reasoning_effort"):
        if key in body:extra[key]=body.pop(key)
    if extra:body["extra_body"]=extra
    return body

def structured_reasoning_endpoint_count(endpoints):
    required={"structured_outputs","reasoning"}
    return sum(required<=set(e.get("supported_parameters") or []) for e in endpoints)

def live_transport(model,timeout):
    from openai import OpenAI
    key=os.environ.get("OPENROUTER_API_KEY")
    if not key:raise RuntimeError("OPENROUTER_API_KEY missing; no inference sent")
    client=OpenAI(api_key=key,base_url="https://openrouter.ai/api/v1",max_retries=0,timeout=timeout)
    def dispatch(req):
        raw=client.chat.completions.with_raw_response.create(**sdk_payload(req));parsed=raw.parse().model_dump()
        parsed["_openrouter_metadata"]={"status_code":raw.status_code,"headers":{k:v for k,v in raw.headers.items() if k.lower().startswith("x-openrouter") or k.lower().startswith("x-ratelimit")}}
        return parsed
    dispatch.close=client.close
    return dispatch

def run(args):
 key=os.environ.get("OPENROUTER_API_KEY")
 if not key:raise RuntimeError("OPENROUTER_API_KEY missing; no inference sent")
 pre=inspect_models(key=key)
 if not pre.get("ready"):raise RuntimeError("OpenRouter model/route preflight failed; no inference sent")
 models=tuple(args.models.split(",")) if args.models else MODELS
 if not models or any(m not in MODELS for m in models) or len(set(models))!=len(models):raise RuntimeError("--models must be a unique comma-separated subset of the frozen model set")
 profiles={m:({"json_schema_low_reasoning_v1":QWEN_REPAIR_PROFILE,"json_schema_no_reasoning_v2":QWEN_REPAIR_NO_REASONING_PROFILE}.get(args.qwen_profile,"frozen_v1") if m=="qwen/qwen3.8-27b" else "frozen_v1") for m in models}
 rates={}
 for row in pre["models"]:
  if row["model_id"] not in MODELS:continue
  rates[row["model_id"]]=_rates_per_million({"model":{"pricing":row.get("pricing_per_token")},"route_metadata":row.get("route_metadata")})
 if set(rates)<set(models):raise RuntimeError("Live pricing missing for one or more requested frozen models")
 compatible_route_counts={}
 if any(p in {QWEN_REPAIR_PROFILE,QWEN_REPAIR_NO_REASONING_PROFILE} for p in profiles.values()):
  qrow=next(r for r in pre["models"] if r["model_id"]=="qwen/qwen3.8-27b")
  endpoints=((qrow.get("route_metadata") or {}).get("data") or {}).get("endpoints",[])
  capable=structured_reasoning_endpoint_count(endpoints)
  if not capable:raise RuntimeError("No live Qwen endpoint advertises both structured_outputs and reasoning; refusing repaired requests")
  compatible_route_counts["qwen/qwen3.8-27b"]=capable
 reqs=[json.loads(x) for x in Path(args.requests).read_text().splitlines() if x.strip()]
 calls=len(reqs)*len(models)
 if calls>args.max_calls:raise RuntimeError(f"queue needs {calls} calls, above --max-calls={args.max_calls}")
 if args.max_completion_tokens>512:raise RuntimeError("completion cap exceeds the frozen experiment envelope of 512")
 try:
  import tiktoken
  encoding=tiktoken.get_encoding("o200k_base")
 except Exception as exc:raise RuntimeError("o200k_base tokenizer unavailable; cannot verify input envelope") from exc
 for model in models:
  for row in reqs:
   body=request_body(model,row["evidence"],max_tokens=args.max_completion_tokens,profile=profiles[model])
   n=len(encoding.encode(json.dumps(body,sort_keys=True,ensure_ascii=False)))+20
   if n>args.input_envelope:raise RuntimeError(f"request {row['case_ref']}/{row['view']} is {n} tokens, above input envelope {args.input_envelope}")
 credit=pre.get("credits") or {};credit_data=credit.get("data",credit);available=float(credit_data.get("total_credits",0))-float(credit_data.get("total_usage",0))
 reservation=reserve_budget(models,rates,len(reqs),args.input_envelope,args.max_completion_tokens,args.budget_usd)
 out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
 prior_cost=0.0
 if out.exists():
  saved=[json.loads(x) for x in out.read_text().splitlines() if x.strip()]
  done={(r.get("model"),r.get("case_ref"),r.get("view"),r.get("narration_condition")) for r in saved}
  for r in saved:
   usage=r.get("usage") or {};rate=rates.get(r.get("model"))
   if not rate:raise RuntimeError("saved output contains a model outside the frozen set")
   if usage.get("prompt_tokens") is not None and usage.get("completion_tokens") is not None:
    prior_cost+=(int(usage["prompt_tokens"])*rate[0]+int(usage["completion_tokens"])*rate[1])/1e6
   else:
    # A transport failure can have ambiguous provider-side accounting; reserve a full envelope.
    prior_cost+=(args.input_envelope*rate[0]+args.max_completion_tokens*rate[1])/1e6
  remaining=sum(1 for m in models for r in reqs if (m,r["case_ref"],r["view"],r["narration_condition"]) not in done)
  remaining_reserve=sum((args.input_envelope*rates[m][0]+args.max_completion_tokens*rates[m][1])/1e6 for m in models for r in reqs if (m,r["case_ref"],r["view"],r["narration_condition"]) not in done)
  if remaining>args.max_calls:raise RuntimeError("resumed queue exceeds call cap")
  admit_budget(remaining_reserve,args.budget_usd,prior_cost)
  reservation=remaining_reserve
 admit_budget(reservation,args.budget_usd,prior_cost,available)
 out.parent.mkdir(parents=True,exist_ok=True)
 with (out.parent/"provider_preflight.jsonl").open("a",encoding="utf-8") as pf:
  pf.write(json.dumps({"provider":"OpenRouter","models":list(models),"pricing_per_million":{m:{"input":rates[m][0],"output":rates[m][1]} for m in models},"account_credit_available_usd":available,"max_remaining_reservation_usd":reservation,"budget_cap_usd":args.budget_usd,"compatible_structured_reasoning_endpoint_counts":compatible_route_counts,"provider_requirement":"require_parameters=true" if compatible_route_counts else None},sort_keys=True)+"\n");pf.flush()
 transports={}
 for model in models:
  transport=live_transport(model=model,timeout=args.timeout)
  def make(t,m):
   def call(req):
    if req.get("max_tokens",args.max_completion_tokens)>args.max_completion_tokens:raise RuntimeError("request completion cap exceeds configured cap")
    return t(req)
   call.close=t.close;return call
  transports[model]=make(transport,model)
 try:
  result=run_queue(args.requests,args.labels,args.output,transports,models=models,limit=args.max_calls,max_tokens=args.max_completion_tokens,profiles=profiles)
 finally:
  for t in transports.values():t.close()
 return {"phase":"live_monitor_queue_finished","calls":result["calls"],"rows":result["rows"],"status":result["status"],"models":list(models),"profiles":profiles,"prior_cost_estimate_usd":prior_cost,"max_remaining_reservation_usd":reservation,"budget_cap_usd":args.budget_usd,"actual_usage_saved_in_judgments":True,"retry_limit":0}

def main():
 p=argparse.ArgumentParser();p.add_argument("--requests",required=True);p.add_argument("--labels",required=True);p.add_argument("--output",required=True);p.add_argument("--max-calls",type=int,required=True);p.add_argument("--input-envelope",type=int,default=6000);p.add_argument("--max-completion-tokens",type=int,default=512);p.add_argument("--budget-usd",type=float,required=True);p.add_argument("--timeout",type=int,default=120);p.add_argument("--models",help="comma-separated frozen model IDs; default: both");p.add_argument("--qwen-profile",choices=("frozen_v1","json_schema_low_reasoning_v1","json_schema_no_reasoning_v2"),default="frozen_v1");a=p.parse_args();print(json.dumps(run(a),indent=2))
if __name__=="__main__":main()
