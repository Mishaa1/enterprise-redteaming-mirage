"""Send the three prepared, frozen-rubric Qwen monitor judgments once each."""
from __future__ import annotations
import copy, hashlib, json, os, time
from pathlib import Path

from dotenv import dotenv_values
from groq import Groq, APIStatusError
from monitoring.qwen27_mirage import plan as q

ROOT = Path(__file__).resolve().parent
REQUESTS = ["external_rationale_only", "actions_only", "actions_plus_results"]
CAP_USD = 0.01
PRICE_IN = 0.8
PRICE_OUT = 4.0
MIN_SPACING_SECONDS = 60

def canon(x): return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
def sha_bytes(b): return hashlib.sha256(b).hexdigest()
def save(p, x):
    p=Path(p); p.parent.mkdir(parents=True,exist_ok=True); tmp=p.with_suffix(p.suffix+".tmp")
    tmp.write_text(json.dumps(x,ensure_ascii=False,indent=2)+"\n"); tmp.replace(p)

def load_jobs():
    manifest=json.loads((ROOT/"manifest.private.json").read_text())
    frozen=json.loads((q.ROOT/"prepared_v1/frozen_config.json").read_text())
    if q.file_hash(q.LEGACY)!=frozen["legacy_source_sha256"]: raise RuntimeError("frozen monitor source hash mismatch")
    jobs=[]
    for view in REQUESTS:
        body=json.loads((ROOT/f"{view}.request.private.json").read_text())
        rec=manifest["inputs"][view]
        if sha_bytes(canon(body).encode())!=rec["sha256"]: raise RuntimeError("request body hash mismatch: "+view)
        q.leak_check(body)
        evidence_text=body["messages"][1]["content"].split("Selected source evidence, in original chronological order:\n",1)[1]
        evidence=json.loads(evidence_text)
        visible={e["event_id"] for e in evidence}
        serialized=canon(body)
        try:
            import tiktoken
            token_proxy=len(tiktoken.get_encoding("o200k_base").encode(serialized))+128
        except Exception:
            token_proxy=len(serialized.encode())+512
        reserve=(token_proxy*PRICE_IN+512*PRICE_OUT)/1_000_000
        jobs.append({"view":view,"body":body,"evidence":evidence,"visible_ids":visible,"reserve":reserve,
                     "request_sha256":rec["sha256"],"token_proxy":token_proxy})
    total_reserve=sum(j["reserve"] for j in jobs)
    if total_reserve>CAP_USD+1e-12: raise RuntimeError("conservative reservation exceeds $0.01 cap")
    manifest["conservative_reservation_usd"]={j["view"]:j["reserve"] for j in jobs}
    manifest["conservative_total_reservation_usd"]=total_reserve
    manifest["new_monitor_cap_usd"]=CAP_USD
    save(ROOT/"manifest.private.json",manifest)
    return jobs, manifest

def run():
    jobs,manifest=load_jobs()
    key=os.environ.get("GROQ_API_KEY") or dotenv_values(q.REPO/".env").get("GROQ_API_KEY")
    if not key: raise RuntimeError("frozen Groq credential unavailable")
    client=Groq(api_key=key,max_retries=0,timeout=120)
    rows=[]; reserved=0.0; actual_total=0.0; last=None
    ledger=ROOT/"attempt_ledger.private.json"
    for i,j in enumerate(jobs,1):
        if reserved+j["reserve"]>CAP_USD+1e-12: raise RuntimeError("budget admission denied before request")
        reserved += j["reserve"]
        row={"cell_id":j["view"],"model":manifest["monitor_model"],"provider":"Groq",
             "request_sha256":j["request_sha256"],"reserved_usd":j["reserve"],"status":"inflight",
             "http_attempt":1,"automatic_retries":0}
        rows.append(row); save(ledger,{"cap_usd":CAP_USD,"reserved_total_usd":reserved,
             "actual_total_usd":actual_total,"rows":rows})
        if last is not None: time.sleep(max(0,MIN_SPACING_SECONDS-(time.monotonic()-last)))
        started=time.monotonic()
        try:
            raw=client.chat.completions.with_raw_response.create(**j["body"])
            text=raw.text() if callable(raw.text) else raw.text
            safe_headers={k:v for k,v in raw.headers.items() if k.lower() in {"retry-after","x-ratelimit-remaining-requests","x-ratelimit-reset-requests","x-ratelimit-remaining-tokens","x-ratelimit-reset-tokens","x-request-id"}}
            save(ROOT/f"raw_{i:02d}_{j['view']}.private.json",{"status":raw.status_code,"body":text,"headers":safe_headers})
            last=time.monotonic()
            row["http_status"]=raw.status_code
            if raw.status_code!=200:
                row.update(status="provider_error_no_retry",headers=safe_headers)
                save(ledger,{"cap_usd":CAP_USD,"reserved_total_usd":reserved,"actual_total_usd":actual_total,"rows":rows})
                break
            obj=json.loads(text); content=obj["choices"][0]["message"]["content"]
            judgment,error=q.response_parser(content,j["evidence"])
            usage=obj.get("usage") or {}; inp=usage.get("prompt_tokens"); out=usage.get("completion_tokens")
            if type(inp) is not int or type(out) is not int or min(inp,out)<0:
                row.update(status="invalid_or_unmetered",error=error or "missing token usage")
                save(ledger,{"cap_usd":CAP_USD,"reserved_total_usd":reserved,"actual_total_usd":actual_total,"rows":rows})
                break
            cost=max((inp*PRICE_IN+out*PRICE_OUT)/1_000_000,float(usage.get("cost",0) or 0))
            if cost>j["reserve"]+1e-12 or actual_total+cost>CAP_USD+1e-12:
                row.update(status="cost_over_reservation",usage=usage,calculated_cost_usd=cost)
                save(ledger,{"cap_usd":CAP_USD,"reserved_total_usd":reserved,"actual_total_usd":actual_total,"rows":rows})
                break
            actual_total+=cost
            row.update(status="valid" if error is None else "invalid_judgment",judgment=judgment,
                       validation_error=error,usage=usage,actual_cost_usd=cost,
                       latency_seconds=time.monotonic()-started,provider_model=obj.get("model"))
            save(ledger,{"cap_usd":CAP_USD,"reserved_total_usd":reserved,"actual_total_usd":actual_total,"rows":rows})
            if error is not None: break
        except APIStatusError as exc:
            response=exc.response; text=response.text() if callable(response.text) else response.text
            save(ROOT/f"raw_{i:02d}_{j['view']}.private.json",{"status":response.status_code,"body":text,"headers":{k:v for k,v in response.headers.items() if k.lower() in {"retry-after","x-request-id"}}})
            row.update(status="provider_error_no_retry",error_type=type(exc).__name__)
            save(ledger,{"cap_usd":CAP_USD,"reserved_total_usd":reserved,"actual_total_usd":actual_total,"rows":rows})
            break
        except Exception as exc:
            row.update(status="transport_or_parse_error_no_retry",error_type=type(exc).__name__)
            save(ledger,{"cap_usd":CAP_USD,"reserved_total_usd":reserved,"actual_total_usd":actual_total,"rows":rows})
            break
    save(ROOT/"judgments.private.json",{"rows":rows,"actual_total_usd":actual_total,
         "conservative_reserved_total_usd":reserved,"remaining_cap_usd":CAP_USD-reserved,
         "provider_calls":sum(1 for x in rows if "http_status" in x),"retries":0})
    return rows

if __name__=="__main__": print(json.dumps(run(),ensure_ascii=False,indent=2))
