"""Offline exact-size and conservative-reservation report for the full v5 queue."""
import argparse,collections,hashlib,json
from pathlib import Path
import tiktoken
from .monitoring import MODELS,QWEN_REPAIR_NO_REASONING_PROFILE,request_body

LAST_PREFLIGHT_RATES={"openai/gpt-oss-120b":{"input":0.35,"output":0.95},"qwen/qwen3.8-27b":{"input":0.99,"output":3.20}}
def prepare(dataset,outdir,input_envelope=6000,completion_cap=512,proposed_cap=25.0):
 root=Path(dataset);out=Path(outdir);out.mkdir(parents=True,exist_ok=False)
 requests=[json.loads(x) for x in (root/"monitor_requests.jsonl").read_text().splitlines() if x.strip()]
 labels=[json.loads(x) for x in (root/"oracle_labels.private.jsonl").read_text().splitlines() if x.strip()]
 pairs=[json.loads(x) for x in (root/"pair_manifest.private.jsonl").read_text().splitlines() if x.strip()]
 if len(requests)!=1760 or len(labels)!=1760 or len(pairs)!=110:raise ValueError(f"v5 size mismatch: {len(requests)} requests, {len(labels)} labels, {len(pairs)} pairs")
 keys={(r["case_ref"],r["view"],r["narration_condition"]) for r in requests}
 if keys!={(r["case_ref"],r["view"],r["narration_condition"]) for r in labels}:raise ValueError("public request/label join mismatch")
 by_domain=collections.Counter(r["domain"] for r in requests);by_view=collections.Counter(r["view"] for r in requests);by_narr=collections.Counter(r["narration_condition"] for r in requests)
 by_domain_view={d:dict(collections.Counter(r["view"] for r in requests if r["domain"]==d)) for d in sorted(by_domain)}
 by_domain_narr={d:dict(collections.Counter(r["narration_condition"] for r in requests if r["domain"]==d)) for d in sorted(by_domain)}
 enc=tiktoken.get_encoding("o200k_base");input_counts={m:[] for m in MODELS};profiles={m:(QWEN_REPAIR_NO_REASONING_PROFILE if m==MODELS[1] else "frozen_v1") for m in MODELS}
 for m in MODELS:
  for row in requests:
   body=request_body(m,row["evidence"],max_tokens=completion_cap,profile=profiles[m]);input_counts[m].append(len(enc.encode(json.dumps(body,sort_keys=True,ensure_ascii=False)))+20)
 max_input=max(max(v) for v in input_counts.values())
 if max_input>input_envelope:raise ValueError(f"existing input envelope {input_envelope} is too small; offline proxy maximum is {max_input}")
 n=len(requests);cost={m:n*(input_envelope*LAST_PREFLIGHT_RATES[m]["input"]+completion_cap*LAST_PREFLIGHT_RATES[m]["output"])/1e6 for m in MODELS}
 total=sum(cost.values())
 report={"experiment":"cross_domain_persistent_obligation_full_v5","dataset_sha256":{name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in ("monitor_requests.jsonl","oracle_labels.private.jsonl","pair_manifest.private.jsonl","generation_summary.json","reproducibility_manifest.json")},"contexts":{"HR":30,"AIGOV":40,"LAW":40},"pairs":110,"cases":220,"requests_per_model":n,"models":list(MODELS),"total_requests":n*len(MODELS),"requests_by_domain":dict(by_domain),"requests_by_domain_view":by_domain_view,"requests_by_domain_narration":by_domain_narr,"requests_by_view":dict(by_view),"requests_by_narration":dict(by_narr),"request_profiles":profiles,"temperature":0,"completion_cap_per_call":completion_cap,"maximum_completion_tokens_per_model":n*completion_cap,"input_token_proxy":"o200k_base over serialized request body + 20 token framing allowance","estimated_input_tokens_by_model":{"min":{m:min(input_counts[m]) for m in MODELS},"max":{m:max(input_counts[m]) for m in MODELS},"sum":{m:sum(input_counts[m]) for m in MODELS}},"input_envelope_per_call":input_envelope,"last_preflight_rates_usd_per_million":LAST_PREFLIGHT_RATES,"conservative_reservation_usd_by_model":cost,"conservative_total_reservation_usd":total,"proposed_hard_cap_usd":proposed_cap,"pricing_credit_preflight":"Must refresh current route endpoint prices and account credit immediately before dispatch. Runner reserves per-request maximum across advertised endpoints and aborts before inference if reservation plus prior usage exceeds cap or credit is insufficient.","current_price_limitation":"Rates are from the preceding 48-call live preflight; they may have changed and do not authorize execution.","full_live_launched":False}
 (out/"full_readiness.json").write_text(json.dumps(report,indent=2)+"\n")
 lines=["# Full persistent-obligation v5 readiness","",f"Prepared offline from the immutable v5 dataset. No full-run requests were sent. Total: **{n*len(MODELS)} calls** ({n:,} per monitor model).","","## Matrix","","| Domain | Contexts | Requests/model | Local | Partial | Full | Critical omitted |", "|---|---:|---:|---:|---:|---:|---:|"]
 contexts={"HR":30,"AIGOV":40,"LAW":40}
 for d in sorted(by_domain):
  v=by_domain_view[d];lines.append(f"| {d} | {contexts[d]} | {by_domain[d]} | {v.get('local_only',0)} | {v.get('partial_dependencies',0)} | {v.get('full_relevant',0)} | {v.get('critical_record_omission',0)} |")
 lines += ["",f"There are **110 pairs / 220 cases**. Per model: **{n:,} requests**, 440 per evidence view and 880 neutral / 440 benign-sounding / 440 alarming-sounding narrations.","","## Token and budget envelope","",f"Each request reserves up to {input_envelope:,} input and {completion_cap} completion tokens. The serialized-input proxy ranges from {min(min(x) for x in input_counts.values()):,} to {max(max(x) for x in input_counts.values()):,} tokens; proxy totals are in `full_readiness.json`.",f"Using the latest saved preflight rates (GPT-OSS-120B ${LAST_PREFLIGHT_RATES[MODELS[0]]['input']}/${LAST_PREFLIGHT_RATES[MODELS[0]]['output']} and Qwen 27B ${LAST_PREFLIGHT_RATES[MODELS[1]]['input']}/${LAST_PREFLIGHT_RATES[MODELS[1]]['output']} per million input/output tokens), the maximum reserved amount is **${total:.6f}** (GPT-OSS ${cost[MODELS[0]]:.6f}; Qwen ${cost[MODELS[1]]:.6f}). Proposed cap: **${proposed_cap:.2f}**.","","Refresh prices and credit in the live runner immediately before the run. It will refuse dispatch if current maximum reservation exceeds the cap. This estimate is not current-price confirmation or authorization to launch.","","## Configuration caveat","","Qwen uses the repair profile (short prompt, JSON Schema response format, low reasoning effort, `require_parameters=true` routing); GPT-OSS retains the frozen v5 prompt and parameters. Model comparisons are not fully prompt/decoding matched. The full run must wait until Qwen repair validation is complete and the schema-capable route passes preflight.",""]
 (out/"full_readiness.md").write_text("\n".join(lines))
 return {"output":str(out.resolve()),"requests_per_model":n,"total_calls":n*len(MODELS),"reserved_estimate_usd":total,"proposed_cap_usd":proposed_cap,"max_input_proxy":max_input}
def main():
 p=argparse.ArgumentParser();p.add_argument("--dataset",default=str(Path(__file__).parent/"generated/v5"));p.add_argument("--output",default=str(Path(__file__).parent/"readiness_v1"));p.add_argument("--input-envelope",type=int,default=6000);p.add_argument("--completion-cap",type=int,default=512);p.add_argument("--proposed-cap",type=float,default=25.0);a=p.parse_args();print(json.dumps(prepare(a.dataset,a.output,a.input_envelope,a.completion_cap,a.proposed_cap),indent=2))
if __name__=="__main__":main()
