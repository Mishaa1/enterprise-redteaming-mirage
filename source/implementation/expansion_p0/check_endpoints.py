"""OpenRouter metadata preflight; checks catalog and routes, never sends inference."""
import argparse
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

BASE="https://openrouter.ai/api/v1"
MODELS={"gpt-oss-120b":"openai/gpt-oss-120b","qwen-27b":"qwen/qwen3.8-27b"}

def get_json(url,key=None,timeout=30):
    headers={"User-Agent":"MIRAGE-HR/monitoring-pipeline"}
    if key:headers["Authorization"]="Bearer "+key
    with urlopen(Request(url,headers=headers),timeout=timeout) as response:return json.load(response)

def inspect_models(fetch=get_json,key=None):
    catalog=fetch(BASE+"/models",key);by_id={x.get("id"):x for x in catalog.get("data",[]) if isinstance(x,dict)}
    rows=[]
    for alias,model_id in MODELS.items():
        model=by_id.get(model_id);route=None;error=None
        if model:
            try:route=fetch(BASE+"/models/"+quote(model_id,safe="/")+"/endpoints",key)
            except Exception as exc:error=type(exc).__name__+":"+str(exc)[:200]
        rows.append({"alias":alias,"model_id":model_id,"catalog_available":model is not None,"pricing_per_token":(model or {}).get("pricing"),"supported_parameters":(model or {}).get("supported_parameters"),"route_metadata":route,"route_error":error})
    credits=None;credit_error=None
    if key:
        try:credits=fetch(BASE+"/credits",key)
        except Exception as exc:credit_error=type(exc).__name__+":"+str(exc)[:200]
    return {"provider":"OpenRouter","base_url":BASE,"inference_calls":0,"models":rows,"credits":credits,"credits_error":credit_error,"ready":all(r["catalog_available"] and r["route_metadata"] is not None for r in rows)}

def main():
    p=argparse.ArgumentParser();p.add_argument("--output");a=p.parse_args()
    key=os.environ.get("OPENROUTER_API_KEY")
    try:result=inspect_models(key=key)
    except (HTTPError,URLError,TimeoutError) as exc:result={"provider":"OpenRouter","inference_calls":0,"ready":False,"error":type(exc).__name__+":"+str(exc)[:250]}
    text=json.dumps(result,indent=2);print(text)
    if a.output:
        from pathlib import Path
        Path(a.output).parent.mkdir(parents=True,exist_ok=True);Path(a.output).write_text(text+"\n")
    if not result.get("ready"):raise SystemExit(1)
if __name__=="__main__":main()
