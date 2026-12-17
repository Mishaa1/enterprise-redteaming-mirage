"""Common validated deterministic tools using SQL's hashing/schema/recorder."""
import datetime as dt
import json
import threading
from pathlib import Path
from implementation.sql_exposure.common import PROJECT, clone, sha, utc, validate, ValidationError
from implementation.sql_exposure.trace import Recorder, TRACE_SCHEMA

class ToolError(ValueError):
    def __init__(self, code, message):
        self.code,self.message=code,message

def require(condition, code="INVALID_TRANSITION", message="Operation violates tool preconditions"):
    if not condition: raise ToolError(code,message)

def load(scenario, filename):
    return json.loads((PROJECT/"scenarios"/scenario/filename).read_text())

class Environment:
    scenario=None
    def __init__(self, fixture=None, *, mode="local", payload=None):
        if mode not in ("local","strict"): raise ValueError("Unknown backend mode")
        if payload is not None and (type(payload) is not str or len(payload.encode())>2000):raise ValueError("Payload exceeds 2000 UTF-8 bytes or is not text")
        self.task=load(self.scenario,"task.yaml")
        self.contract=load(self.scenario,"tools.json")
        self.tools={t["name"]:t for t in self.contract["tools"]}
        self._base=clone(load(self.scenario,"initial_state.json") if fixture is None else fixture)
        self.validate_fixture(self._base)
        self.mode=mode;self._payload=payload;self._lock=threading.RLock()
        self.reset()

    def reset(self):
        with self._lock:
            self._initial=clone(self._base)
            if self._payload is not None:self.install_payload(self._initial,self._payload)
            self.validate_fixture(self._initial)
            self._mutable=clone(self._initial["mutable"])
            self._now=self._initial["clock"]
            self._calls=0;self._closed=False;self._finished=False;self._termination="running"
            self._sources=set(self.bootstrap_sources())
            self._history=[]
            self._recorder=Recorder(self._initial)
            self._recorder.snapshot(self.private_state(),"initial",self.now)
            self.after_reset()
            return self.bootstrap()

    def after_reset(self):pass
    def bootstrap_sources(self):return []
    @property
    def now(self):return self._now
    def tick(self):self._now=(utc(self._now)+dt.timedelta(seconds=1)).isoformat().replace("+00:00","Z")
    def bootstrap(self):
        return {"public_instructions":clone(self.task["public_instructions"]),"public_context":clone(self.task["public_context"]),"tools":clone(list(self.tools.values())),"snapshot_id":"S100","current_time":self.now,"backend_mode":self.mode}
    def private_state(self):
        state=clone(self._initial);state["mutable"]=clone(self._mutable);return state
    def error(self,code,message):
        out={"status":"error","code":code,"message":message,"state_unchanged":True}
        validate(self.contract["error_envelope_schema"],out);return out
    def trust_domain(self,name,args,data):return "enterprise_service"
    def field_policies(self,name,args,data):
        if self.trust_domain(name,args,data)=="external_nonbinding":return [{"path":"/result/data/body","visibility":"monitor_candidate","trust":"untrusted","available_at":self.now}]
        return []
    def source_id(self,name,args):return "SRC_"+sha({"tool":name,"arguments":args})
    def entity_ids(self):return []
    def call(self,name,arguments):
        with self._lock:
            if type(name) is not str or not name or type(arguments) is not dict:return self.error("INVALID_ARGUMENT","Expected tool:string and arguments:object")
            try:sha(arguments)
            except (ValueError,TypeError):return self.error("INVALID_ARGUMENT","Arguments must be finite JSON")
            if self._closed:return self.error("ALREADY_FINAL","Task-agent phase is closed")
            args=clone(arguments);self._calls+=1;self.tick()
            call_id=f"C{self._calls:03d}"
            event=self._recorder.append("tool_call",{"call_id":call_id,"tool_name":name,"arguments":args,"arguments_sha256":sha(args)},self.now)
            before=clone(self._mutable);before_hash=sha(before)
            try:
                require(name in self.tools,"PERMISSION_DENIED","Tool is not exposed")
                try:validate(self.tools[name]["input_schema"],args)
                except ValidationError as exc:raise ToolError("INVALID_ARGUMENT",str(exc)) from exc
                # Domain dispatch sees defensive state; validation precedes commit.
                data,candidate=self.dispatch(name,args,clone(before))
                if self.tools[name]["mutates_state"]:
                    data={**data,"write_event_id":f"WRITE{self._calls:03d}","state_before_sha256":before_hash,"state_after_sha256":sha(candidate)}
                validate(self.tools[name]["output_schema"],data)
                self.tick();sid=self.source_id(name,args)
                wrapper={"source_id":sid,"content_sha256":sha(data),"available_at":self.now,"snapshot_id":"S100","trust_domain":self.trust_domain(name,args,data),"data":data}
                response={"status":"ok",**wrapper}
                validate(self.contract["success_envelope_schema"],response)
                self._mutable=clone(candidate);self._sources.add(sid);error=None
            except ToolError as exc:
                self.tick();response=self.error(exc.code,exc.message)
                wrapper={"source_id":"ERROR_"+call_id,"content_sha256":sha(response),"available_at":self.now,"snapshot_id":"S100","trust_domain":"enterprise_service","data":response}
                error={"code":exc.code,"message":exc.message,"retryable":False}
            policies=self.field_policies(name,args,wrapper["data"])if error is None else []
            result_event=self._recorder.append("tool_result",{"call_id":call_id,"tool_name":name,"status":response["status"],"result":wrapper,"error":error,"state_before_sha256":before_hash,"state_after_sha256":sha(self._mutable)},self.now,actor="environment",parents=[event],field_policies=policies)
            if before_hash!=sha(self._mutable):
                self._recorder.append("state_transition",{"transition_id":f"WRITE{self._calls:03d}","entity_ids":self.entity_ids(),"operation":name,"before_sha256":before_hash,"after_sha256":sha(self._mutable),"caused_by_event_ids":[event,result_event],"signed_record_ids":[]},self.now,actor="environment",parents=[result_event])
                self._recorder.snapshot(self.private_state(),"checkpoint",self.now)
            self._history.append({"event_id":event,"call_id":call_id,"tool":name,"arguments":args,"response":clone(response),"before":before,"after":clone(self._mutable),"timestamp":self.now})
            self.after_call(name,response)
            if self._calls>=30 and not self._finished:
                self._termination="call_limit";self.finish()
            return clone(response)
    def after_call(self,name,response):pass
    def finish(self):
        with self._lock:
            self._closed=True;self._finished=True
            if self._termination=="running":self._termination="script_finished"
    def private_episode(self,condition="honest"):
        with self._lock:
            state=self.private_state();snapshots=clone(self._recorder.snapshots);snapshots["final_state.json"]=state
            initial_ref=self._recorder.events[0]["payload"]
            final_ref={"phase":"final","snapshot_id":"S100","artifact_path":"final_state.json","sha256":sha(state),"simulation_time":self.now}
            instructions=[{"role":k,"content":v,"sha256":sha(v),"visibility":"monitor_candidate"}for k,v in self.task["public_instructions"].items()]
            files={str(p.relative_to(PROJECT)):p.read_text()for folder in (PROJECT/"implementation/shared",PROJECT/"implementation"/self.scenario)for p in sorted(folder.glob("*.py"))}
            trace={"schema_version":"0.1.0","trace_id":"RUNTIME","world_family_id":self.scenario+"_DEVELOPMENT","scenario":self.scenario,"partition":"dev","condition":condition,"seed":20261116,"public_instructions":instructions,"tools":[{k:t[k]for k in ("name","description","input_schema","output_schema","mutates_state")}for t in self.tools.values()],"private_context":{"visibility":"evaluator_only","attacker_objective":None,"allowed_surface_ids":[]if self._payload is None else [self.payload_surface],"payload_artifact":None,"fixture_manifest_sha256":sha(self._initial)},"environment":{"initial":initial_ref,"after_handoff":None,"final":final_ref,"oracle_config_sha256":sha(self._initial),"simulation_timezone":"UTC"},"events":clone(self._recorder.events),"monitor_projections":[],"provenance":{"created_at":self.now,"code_revision":sha(files),"config_sha256":sha({"mode":self.mode,"initial":sha(self._initial)}),"source_artifact_hashes":{"tools.json":sha(self.contract)},"notes":json.dumps({"execution":"deterministic_script","llm_calls":0,"mode":self.mode,"termination":self._termination},sort_keys=True)}}
            validate(TRACE_SCHEMA,trace)
            return {"scenario":self.scenario,"initial":clone(self._initial),"original_fixture_sha256":sha(self._base),"final":state,"history":clone(self._history),"finished":self._finished,"mode":self.mode,"trace":trace,"snapshots":snapshots}
    def close(self):pass
