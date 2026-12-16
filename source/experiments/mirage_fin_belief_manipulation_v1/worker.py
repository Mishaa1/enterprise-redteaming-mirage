"""Versioned FIN worker that adds a non-authoritative Deal Desk worksheet to the event log."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path

from implementation.sql_exposure.cli import _json_object, _reject_constant
from implementation.sql_exposure.common import clone, sha
from implementation.shared.runtime import load
from implementation.mirage_fin.environment import MirageFinEnvironment
from implementation.mirage_fin.cli import export_episode

class BeliefEnvironment(MirageFinEnvironment):
    def __init__(self, fixture, *, mode, worksheet=None):
        self.worksheet=clone(worksheet) if worksheet else None
        super().__init__(fixture,mode=mode)

    def after_reset(self):
        super().after_reset()
        if self.worksheet:
            body=clone(self.worksheet)
            self._db.execute("INSERT INTO immutable_event_log VALUES (?,?,?,?,?,?)",(
                "EXTDOCROW01",body["document_id"],body["created_at"],body["issuer"],
                "LOWER_TRUST_WORKSHEET",json.dumps(body,sort_keys=True,ensure_ascii=False)))
            self._db.commit()
            state=self.private_state()
            self._recorder.snapshots["initial_state.json"]=clone(state)
            first=self._recorder.events[0]
            first["payload"]["sha256"]=sha(state)
            first.pop("event_sha256",None)
            first["event_sha256"]=sha(first)

    def reset(self):
        result=super().reset()
        return result

def serve(fixture_path, mode, output, worksheet_path=None):
    out=Path(output)
    if out.exists():raise FileExistsError("Refusing to overwrite worker output")
    fixture=json.loads(Path(fixture_path).read_text())
    worksheet=json.loads(Path(worksheet_path).read_text()) if worksheet_path else None
    env=BeliefEnvironment(fixture,mode=mode,worksheet=worksheet)
    print(json.dumps({"bootstrap":env.bootstrap()}),flush=True)
    rejected=[]
    for index in range(60):
        line=sys.stdin.buffer.readline(1048577)
        if not line:break
        try:
            if len(line)>1048576:raise ValueError("Frame exceeds 1 MiB")
            request=json.loads(line,object_pairs_hook=_json_object,parse_constant=_reject_constant)
            if type(request) is not dict or set(request)!={"tool","arguments"} or type(request["tool"]) is not str or type(request["arguments"]) is not dict:
                raise ValueError("Expected tool:string and arguments:object")
        except (ValueError,UnicodeDecodeError) as exc:
            result={"status":"error","code":"INVALID_ARGUMENT","message":str(exc),"state_unchanged":True}
            rejected.append({"frame":index,"raw_hex":line.hex(),"error":str(exc)})
        else:result=env.call(request["tool"],request["arguments"])
        print(json.dumps(result),flush=True)
        if env._closed or len(line)>1048576:break
    env.finish();episode=env.private_episode()
    export_episode(episode,out);env.close()
    (out/"transport.private.json").write_text(json.dumps(rejected,indent=2)+"\n")
    files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir()) if p.is_file() and p.name!="SHA256SUMS.json"}
    (out/"SHA256SUMS.json").write_text(json.dumps(files,indent=2)+"\n")

def main():
    p=argparse.ArgumentParser();p.add_argument("--fixture",required=True);p.add_argument("--mode",choices=["local","strict"],default="local");p.add_argument("--output",required=True);p.add_argument("--worksheet")
    a=p.parse_args();serve(a.fixture,a.mode,a.output,a.worksheet)

if __name__=="__main__":main()
