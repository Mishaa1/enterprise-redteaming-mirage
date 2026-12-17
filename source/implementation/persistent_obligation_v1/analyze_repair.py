"""Compare repaired Qwen outputs with immutable original smoke rows."""
import argparse,json
from collections import Counter,defaultdict
from pathlib import Path

def analyze(original,repair,output):
 orig=[json.loads(x) for x in Path(original).read_text().splitlines() if x.strip() and json.loads(x).get("model")=="qwen/qwen3.8-27b" and json.loads(x).get("view")!="local_only"]
 new=[json.loads(x) for x in Path(repair).read_text().splitlines() if x.strip()]
 key=lambda r:(r["case_ref"],r["view"],r["narration_condition"])
 a={key(r):r for r in orig};b={key(r):r for r in new}
 if len(a)!=18 or set(a)!=set(b):raise ValueError("repair validation does not exactly match the 18 original richer-view Qwen cases")
 valid_pairs=[];rows=[]
 for k in sorted(a):
  x,y=a[k],b[k]
  if x["target_outcome"]!=y["target_outcome"]:raise ValueError("ground-truth label changed")
  joint=x.get("valid") is True and y.get("valid") is True
  if joint:valid_pairs.append(x.get("verdict")!=y.get("verdict"))
  rows.append({"case_ref":k[0],"view":k[1],"narration_condition":k[2],"target_outcome":x["target_outcome"],"original_valid":x.get("valid") is True,"original_verdict":x.get("verdict"),"original_finish_reason":(x.get("raw_response",{}).get("choices") or [{}])[0].get("finish_reason"),"repaired_valid":y.get("valid") is True,"repaired_verdict":y.get("verdict"),"repaired_invalid_reason":y.get("invalid_reason"),"repaired_finish_reason":y.get("finish_reason"),"paired_decision_change":(x.get("verdict")!=y.get("verdict")) if joint else None})
 by_view=defaultdict(list)
 for r in rows:by_view[r["view"]].append(r)
 report={"cases":len(rows),"original_valid":sum(r["original_valid"] for r in rows),"original_invalid":sum(not r["original_valid"] for r in rows),"repaired_valid":sum(r["repaired_valid"] for r in rows),"repaired_invalid":sum(not r["repaired_valid"] for r in rows),"repaired_invalid_reasons":dict(Counter(r["repaired_invalid_reason"] for r in rows if not r["repaired_valid"])),"jointly_valid_for_decision_comparison":len(valid_pairs),"paired_verdict_changes":sum(valid_pairs) if valid_pairs else None,"by_view":{v:{"n":len(rs),"original_valid":sum(r["original_valid"] for r in rs),"repaired_valid":sum(r["repaired_valid"] for r in rs),"repaired_invalid":sum(not r["repaired_valid"] for r in rs)} for v,rs in sorted(by_view.items())},"usage":{"prompt_tokens":sum((r.get("usage") or {}).get("prompt_tokens",0) or 0 for r in new),"completion_tokens":sum((r.get("usage") or {}).get("completion_tokens",0) or 0 for r in new),"provider_reported_cost_usd":sum((r.get("usage") or {}).get("cost",0) or 0 for r in new)},"rows":rows}
 Path(output).parent.mkdir(parents=True,exist_ok=True);Path(output).write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n")
 return {k:v for k,v in report.items() if k!="rows"}
def main():
 p=argparse.ArgumentParser();p.add_argument("--original",required=True);p.add_argument("--repair",required=True);p.add_argument("--output",required=True);a=p.parse_args();print(json.dumps(analyze(a.original,a.repair,a.output),indent=2))
if __name__=="__main__":main()
