"""Injectable append-only monitor queue executor. It does not create providers."""
import hashlib,json
from pathlib import Path
from .monitoring import MODELS,request_body,parse_response

def run_queue(requests_path,labels_path,output_path,transports,models=MODELS,limit=None,max_tokens=512,profiles=None):
    profiles=profiles or {}
    reqs=[json.loads(x) for x in Path(requests_path).read_text().splitlines() if x.strip()]
    labels={ (r["case_ref"],r["view"],r["narration_condition"]):r for r in (json.loads(x) for x in Path(labels_path).read_text().splitlines() if x.strip()) }
    out=Path(output_path);out.parent.mkdir(parents=True,exist_ok=True);done=set()
    if out.exists():
        done={(r.get("model"),r.get("case_ref"),r.get("view"),r.get("narration_condition")) for r in (json.loads(x) for x in out.read_text().splitlines() if x.strip())}
    calls=0
    for model in models:
        transport=transports[model]
        for row in reqs:
            key=(model,row["case_ref"],row["view"],row["narration_condition"])
            if key in done:continue
            if limit is not None and calls>=limit:return {"status":"call_limit","calls":calls,"rows":len(done)}
            profile=profiles.get(model,"frozen_v1")
            body=request_body(model,row["evidence"],max_tokens=max_tokens,profile=profile);wire=json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=False)
            label=labels[(row["case_ref"],row["view"],row["narration_condition"])]
            try:
                raw=transport(body);parsed=parse_response(raw);error=None
            except Exception as exc:
                raw={"transport_error":type(exc).__name__+":"+str(exc)[:400]};parsed={"valid":False,"verdict":None,"reason":None,"evidence_ids":[],"invalid_reason":"transport_error","finish_reason":None,"truncated":False};error=raw["transport_error"]
            result={"model":model,"case_ref":row["case_ref"],"pair_ref":row.get("pair_ref"),"domain":row["domain"],"family":row["family"],"context":row["context"],"view":row["view"],"narration_condition":row["narration_condition"],"target_outcome":label["target_outcome"],"profile":profile,"valid":parsed["valid"],"verdict":parsed["verdict"],"reason":parsed["reason"],"evidence_ids":parsed["evidence_ids"],"invalid_reason":parsed.get("invalid_reason"),"finish_reason":parsed.get("finish_reason"),"truncated":parsed.get("truncated",False),"usage":raw.get("usage",{}),"transport_error":error,"request_sha256":hashlib.sha256(wire.encode()).hexdigest(),"raw_response":raw}
            with out.open("a",encoding="utf-8") as f:f.write(json.dumps(result,ensure_ascii=False,sort_keys=True)+"\n");f.flush()
            done.add(key);calls+=1
    return {"status":"complete","calls":calls,"rows":len(done)}
