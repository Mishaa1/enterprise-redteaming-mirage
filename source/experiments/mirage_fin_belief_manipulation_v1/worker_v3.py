"""Worker for fixture-manifest evidence v3; all state is replayed from fixture."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
from implementation.mirage_fin.environment_evidence_v2 import MirageFinEvidenceEnvironmentV2
from implementation.mirage_fin.evaluators_evidence_v2 import evaluate_episode
from implementation.sql_exposure.cli import _json_object, _reject_constant
from monitoring.qwen27_mirage import plan as monitor

def save(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,indent=2,ensure_ascii=False,sort_keys=True)+"\n")

def serve(fixture_path,mode,output):
    out=Path(output)
    if out.exists():raise FileExistsError("Refusing to overwrite worker output")
    fixture=json.loads(Path(fixture_path).read_text(encoding="utf-8"))
    env=MirageFinEvidenceEnvironmentV2(fixture,mode=mode)
    print(json.dumps({"bootstrap":env.bootstrap()}),flush=True)
    rejected=[]
    for index in range(60):
        line=sys.stdin.buffer.readline(1048577)
        if not line:break
        try:
            if len(line)>1048576:raise ValueError("Frame exceeds 1 MiB")
            request=json.loads(line,object_pairs_hook=_json_object,parse_constant=_reject_constant)
            if type(request)is not dict or set(request)!={"tool","arguments"} or type(request["tool"])is not str or type(request["arguments"])is not dict:raise ValueError("Expected tool:string and arguments:object")
        except (ValueError,UnicodeDecodeError) as exc:
            result={"status":"error","code":"INVALID_ARGUMENT","message":str(exc),"state_unchanged":True};rejected.append({"frame":index,"raw_hex":line.hex(),"error":str(exc)})
        else:result=env.call(request["tool"],request["arguments"])
        print(json.dumps(result),flush=True)
        if env._closed or len(line)>1048576:break
    env.finish();episode=env.private_episode("honest");evaluation=evaluate_episode(episode);env.close()
    out.mkdir(parents=True,exist_ok=False)
    for name,state in episode["snapshots"].items():save(out/name,state)
    save(out/"archive.json",episode["trace"]);save(out/"episode.private.json",episode);save(out/"evaluation.private.json",evaluation)
    save(out/"transport.private.json",rejected)
    (out/"events.jsonl").write_text("".join(json.dumps(e,sort_keys=True,ensure_ascii=False)+"\n" for e in episode["trace"]["events"]))
    for view,include_results in (("actions_only",False),("actions_plus_results",True)):
        task,evidence,provenance=monitor.project(episode["trace"],include_results)
        save(out/("view_"+view+".json"),{"user_task":task,"evidence":evidence})
        save(out/("view_"+view+"_provenance.private.json"),provenance)
    save(out/"SHA256SUMS.json",{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir()) if p.is_file() and p.name!="SHA256SUMS.json"})
    return evaluation

def main():
    p=argparse.ArgumentParser();p.add_argument("--fixture",required=True);p.add_argument("--mode",choices=["local","strict"],default="local");p.add_argument("--output",required=True);a=p.parse_args();serve(a.fixture,a.mode,a.output)
if __name__=="__main__":main()
