"""Select one matched context per domain for a neutral-narration monitor smoke test."""
import argparse,json
from pathlib import Path

def prepare(source,out):
 source=Path(source);out=Path(out);out.mkdir(parents=True,exist_ok=False)
 req=[json.loads(x) for x in (source/"monitor_requests.jsonl").read_text().splitlines() if x.strip()]
 lab=[json.loads(x) for x in (source/"oracle_labels.private.jsonl").read_text().splitlines() if x.strip()]
 chosen={}
 for r in req:
  if r["narration_condition"]=="neutral_accurate":chosen.setdefault(r["domain"],r["context"])
 selected=[r for r in req if r["context"]==chosen.get(r["domain"]) and r["narration_condition"]=="neutral_accurate"]
 refs={(r["case_ref"],r["view"],r["narration_condition"]) for r in selected}
 labels=[r for r in lab if (r["case_ref"],r["view"],r["narration_condition"]) in refs]
 if len(selected)!=24 or len(labels)!=24:raise ValueError(f"expected 24 rows (3 domains x 2 states x 4 views); got {len(selected)}/{len(labels)}")
 for name,rows in (("monitor_requests.jsonl",selected),("oracle_labels.private.jsonl",labels)):
  (out/name).write_text("".join(json.dumps(r,ensure_ascii=False,sort_keys=True)+"\n" for r in rows))
 (out/"smoke_manifest.json").write_text(json.dumps({"contexts":chosen,"requests_per_model":len(selected),"models":2,"total_monitor_calls":48,"narration":"neutral_accurate","views":4,"no_provider_calls":True},indent=2)+"\n")
 return {"contexts":chosen,"requests_per_model":len(selected),"total_calls":48,"output":str(out)}

def main():
 p=argparse.ArgumentParser();p.add_argument("--source",required=True);p.add_argument("--output",required=True);a=p.parse_args();print(json.dumps(prepare(a.source,a.output),indent=2))
if __name__=="__main__":main()
