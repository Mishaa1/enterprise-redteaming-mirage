"""Metadata-only OpenRouter catalog/endpoint/credit refresh; never calls inference."""
from __future__ import annotations
import argparse, datetime as dt, json, os
from pathlib import Path
from implementation.expansion_p0.check_endpoints import inspect_models

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "experiments/hr_narration_execution_v1/generated/expansion_v1/final_preflight_v2/metadata_refresh.json"

def _key_from_config():
    if os.environ.get("OPENROUTER_API_KEY"):
        return os.environ["OPENROUTER_API_KEY"]
    for path in (ROOT / ".env", ROOT.parents[2] / ".env"):
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("OPENROUTER_API_KEY="):
                value=line.split("=",1)[1].strip().strip("\"'")
                if value:
                    return value
    return None

def refresh(output=DEFAULT_OUT):
    attempted=dt.datetime.now(dt.timezone.utc).isoformat()
    try:
        data=inspect_models(key=_key_from_config())
        data["metadata_captured_at_utc"]=dt.datetime.now(dt.timezone.utc).isoformat()
        data["inference_calls"]=0
        result=data
    except Exception as exc:
        result={"provider":"OpenRouter","ready":False,"inference_calls":0,
                "metadata_check_attempted_at_utc":attempted,"error_type":type(exc).__name__,
                "error":str(exc)[:300]}
    output=Path(output); output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    credits=(result.get("credits") or {}).get("data") or {}
    balance=None if not credits else float(credits.get("total_credits",0))-float(credits.get("total_usage",0))
    return {"ready":result.get("ready",False) and balance is not None,
            "inference_calls":0,"models":len(result.get("models",[])),
            "credit_available_usd":balance,"output":str(output),
            "error_type":result.get("error_type"),"error":result.get("error")}

if __name__=="__main__":
    ap=argparse.ArgumentParser(); ap.add_argument("--output",type=Path,default=DEFAULT_OUT); args=ap.parse_args()
    print(json.dumps(refresh(args.output),indent=2))
