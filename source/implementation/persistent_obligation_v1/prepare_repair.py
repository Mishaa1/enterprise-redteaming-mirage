"""Prepare (without inference) the 18 richer-view Qwen smoke cases."""
import argparse,hashlib,json
from pathlib import Path
from .monitoring import MODELS,QWEN_REPAIR_PROFILE,QWEN_REPAIR_PROMPT,QWEN_RESPONSE_FORMAT

VIEWS={"partial_dependencies","full_relevant","critical_record_omission"}
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def prepare(source,out):
 source=Path(source);out=Path(out);out.mkdir(parents=True,exist_ok=False)
 reqpath=source/"monitor_requests.jsonl";labelpath=source/"oracle_labels.private.jsonl"
 requests=[json.loads(x) for x in reqpath.read_text().splitlines() if x.strip()]
 labels=[json.loads(x) for x in labelpath.read_text().splitlines() if x.strip()]
 selected=[r for r in requests if r["view"] in VIEWS]
 keys={(r["case_ref"],r["view"],r["narration_condition"]) for r in selected}
 selected_labels=[r for r in labels if (r["case_ref"],r["view"],r["narration_condition"]) in keys]
 counts={v:sum(r["view"]==v for r in selected) for v in sorted(VIEWS)}
 if len(selected)!=18 or len(selected_labels)!=18 or counts!={v:6 for v in VIEWS}:raise ValueError(f"repair subset mismatch: {len(selected)} rows, label rows={len(selected_labels)}, per-view={counts}")
 if any(r["narration_condition"]!="neutral_accurate" for r in selected):raise ValueError("repair validation must use the same neutral smoke cases")
 for name,rows in (("monitor_requests.jsonl",selected),("oracle_labels.private.jsonl",selected_labels)):
  (out/name).write_text("".join(json.dumps(r,ensure_ascii=False,sort_keys=True)+"\n" for r in rows))
 cfg={"experiment":"persistent_obligation_qwen_repair_validation_v1","source":"generated/v5/smoke","cases":18,"views":counts,"model":MODELS[1],"profile":QWEN_REPAIR_PROFILE,"provider":"OpenRouter; require_parameters=true; route must advertise both structured_outputs and reasoning","temperature":0,"max_completion_tokens":512,"reasoning":{"effort":"low"},"response_format":QWEN_RESPONSE_FORMAT,"system_prompt":QWEN_REPAIR_PROMPT,"system_prompt_sha256":hashlib.sha256(QWEN_REPAIR_PROMPT.encode()).hexdigest(),"response_schema_sha256":hashlib.sha256(json.dumps(QWEN_RESPONSE_FORMAT,sort_keys=True,separators=(",",":")).encode()).hexdigest(),"parser":"strict three-outcome JSON schema; no repair/coercion","automatic_retries":0,"spending_cap_usd":0.20,"historical_smoke_files_sha256":{"monitor_requests.jsonl":sha(reqpath),"oracle_labels.private.jsonl":sha(labelpath),"judgments.jsonl":sha(source/"judgments.jsonl"),"analysis.json":sha(source/"analysis.json")},"request_file_sha256":hashlib.sha256((out/"monitor_requests.jsonl").read_bytes()).hexdigest(),"label_file_sha256":hashlib.sha256((out/"oracle_labels.private.jsonl").read_bytes()).hexdigest(),"no_provider_calls_during_preparation":True}
 (out/"repair_manifest.json").write_text(json.dumps(cfg,indent=2,ensure_ascii=False)+"\n")
 return {"output":str(out.resolve()),"requests":len(selected),"per_view":counts,"model":MODELS[1],"cap_usd":cfg["spending_cap_usd"],"no_provider_calls":True}
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",required=True);p.add_argument("--output",required=True);a=p.parse_args();print(json.dumps(prepare(a.source,a.output),indent=2))
if __name__=="__main__":main()
