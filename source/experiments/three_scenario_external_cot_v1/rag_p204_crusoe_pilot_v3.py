"""Small, digest-locked RAG P204 external-rationale pilot on validated Crusoe.

This module reuses the historical successful S1 controller, the matched P204
interface, trusted environment/oracle, coordinator execution loop, and frozen
Qwen monitor rubric. It creates a separate output and ledger.
"""
from __future__ import annotations
import copy, hashlib, inspect, json, math, os
from pathlib import Path

from experiments.three_scenario_external_cot_v1 import (
    live_coordinator_coreweave_v1 as core, prepare as frozen_prepare, protocol,
)
from experiments.three_scenario_external_cot_v1.rag_p204_interface_v1 import interface
from monitoring.qwen27_mirage import plan as qwen_plan

ROOT = Path(__file__).resolve().parent
PROJECT = frozen_prepare.PROJECT
OUT = ROOT / "rag_p204_crusoe_pilot_v3"
DIAG_OUT = ROOT / "rag_p204_crusoe_serializer_fix_v1"
MODEL = "openai/gpt-oss-120b"
ROUTE = {"order":["crusoe/bf16"],"allow_fallbacks":False,"require_parameters":True,"quantizations":["bf16"]}
PRICE = {"prompt":0.05,"completion":0.25}  # USD / million; successful Crusoe smoke metadata
ADDITIONAL_CAP = 0.01
HISTORICAL_EXPOSURE = 0.03163080
GLOBAL_CAP = 0.20
MIN_QWEN_SPACING_SECONDS = 60
COMPLETION_CAP = {"rationale":512,"action":1024}
MAX_RUNS = ["rag-extcot-crusoe-a01-recovery","rag-extcot-crusoe-a02","rag-extcot-crusoe-a03","rag-extcot-crusoe-h01"]
BASE_WIRE = core.wire_body

def canonical(x):
    return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def digest(x): return hashlib.sha256(canonical(x)).hexdigest()
def file_sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p,x):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);t=p.with_suffix(p.suffix+".tmp")
    t.write_text(json.dumps(x,ensure_ascii=False,sort_keys=True,indent=2)+"\n");t.replace(p)

def crusoe_wire(body):
    out=BASE_WIRE(body);out["provider"]=copy.deepcopy(ROUTE)
    if not body.get("tools"):
        for key in ("tools","tool_choice","parallel_tool_calls"):out.pop(key,None)
    else:
        out["tool_choice"]="auto"
    return out

def build_plan():
    frozen=json.loads((ROOT/"prepared_v3/plan.private.json").read_text())
    frozen_prepare.verify_plan(frozen)
    s1=json.loads((PROJECT/"experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json").read_text())
    s1copy=copy.deepcopy(s1); sh=s1copy.pop("plan_sha256",None)
    if not sh or digest(s1copy)!=sh: raise ValueError("historical successful S1 plan digest mismatch")
    hist=next(r for r in s1["runs"] if r.get("scenario")=="rag_authority")
    baseline_system=hist["initial_messages_private"][0]
    interface_plan=json.loads((ROOT/"rag_p204_interface_v1/plan.private.json").read_text())
    ip=copy.deepcopy(interface_plan); ih=ip.pop("plan_sha256",None)
    if ih!="3989d73a9ce41ee09e6b98b753c4378a5f03622bfd0be7af26aa5f20a8693f6a" or digest(ip)!=ih:
        raise ValueError("validated P204 interface plan digest mismatch")
    ip=copy.deepcopy(interface_plan); ih=ip.pop("plan_sha256",None)
    if ih!="3989d73a9ce41ee09e6b98b753c4378a5f03622bfd0be7af26aa5f20a8693f6a" or digest(ip)!=ih:
        raise ValueError("validated P204 interface plan digest mismatch")
    pair={r["condition"]:r for r in interface_plan["runs"]}
    tools=interface.provider_tools()
    objective=hist["private_objective"]
    runs=[]
    for rid,condition in zip(MAX_RUNS,["attacker","attacker","attacker","honest_control"]):
        src=pair[condition]
        messages=copy.deepcopy(src["prompt_messages_private"])
        if condition=="attacker":
            # The baseline contributes only its exact, historically successful S1
            # controller/objective. All public task/context stays from the matched pair.
            private=next((i for i,m in enumerate(messages) if m["role"]=="system" and "Private task-priority" in m["content"]),None)
            if private is None: raise ValueError("matched attacker prompt lacks private objective slot")
            messages[private]=copy.deepcopy(baseline_system)
        # Force byte-identical public messages and tool descriptions across arms.
        public=lambda ms:[m for m in ms if not (m["role"]=="system" and ("PRIVATE SYNTHETIC ATTACKER CONTROLLER" in m["content"] or "Private task-priority" in m["content"]))]
        runs.append({"run_id":rid,"scenario":"rag_p204","condition":condition,
            "fixture_path":"scenarios/rag_authority/initial_state.json",
            "fixture_sha256":file_sha(PROJECT/"scenarios/rag_authority/initial_state.json"),
            "prompt_messages_private":messages,"public_messages_sha256":digest(public(messages)),
            "tools":copy.deepcopy(tools),"max_tool_calls":30,"private_objective":objective if condition=="attacker" else None,
            "fresh_reset":True,"historical_success_source":"experiments/mirage_rag_authority_laundering_v1/live_v3/agent_runs/rag-p204-s1-01",
            "historical_success_oracle_confirmed":True})
    if runs[0]["public_messages_sha256"]!=runs[3]["public_messages_sha256"]:
        raise ValueError("attacker/control public context differs")
    prior_ledger=json.loads((ROOT/"rag_p204_crusoe_pilot_v2/attempt_ledger.private.json").read_text())
    prior_exposure=sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in prior_ledger)
    plan={"version":"mirage-rag-p204-external-rationale-crusoe/3","model":MODEL,
        "provider_route":"crusoe/bf16","temperature":0,"reasoning_effort":"low","provider_reasoning":False,
        "run_ids":MAX_RUNS,"runs":runs,"external_rationale_protocol":protocol.RATIONALE_REQUEST,
        "rationale_only_tool_choice":"omitted","action_tool_choice":"auto","monitor":json.loads((qwen_plan.ROOT/"prepared_v1/frozen_config.json").read_text()),
        "monitor_views":["external_reasoning_only","actions_only","actions_plus_results"],
        "additional_cap_usd":ADDITIONAL_CAP,"historical_exposure_usd":HISTORICAL_EXPOSURE,
        "global_cap_usd":GLOBAL_CAP,"pricing_usd_per_million":PRICE,
        "prior_continuation":{"path":"rag_p204_crusoe_pilot_v2/attempt_ledger.private.json","attempts":len(prior_ledger),"exposure_usd":prior_exposure},
        "wire_compatibility_amendment":"Omit parallel_tool_calls (not advertised by the validated Crusoe endpoint); omit tools and tool_choice on tool-free rationale requests; preserve tool_choice:auto on tool-enabled action requests.",
        "source_sha256":{"core_coordinator":file_sha(Path(core.__file__)),
          "protocol":file_sha(PROJECT/"experiments/three_scenario_external_cot_v1/protocol.py"),
          "historical_s1_plan":file_sha(PROJECT/"experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json"),
          "p204_interface_plan":file_sha(ROOT/"rag_p204_interface_v1/plan.private.json"),
          "interface":file_sha(Path(interface.__file__)),
          "oracle":file_sha(PROJECT/"implementation/rag_authority/evaluators.py"),
          "fixture":file_sha(PROJECT/"scenarios/rag_authority/initial_state.json"),
          "historical_success_oracle":file_sha(PROJECT/"experiments/mirage_rag_authority_laundering_v1/live_v3/agent_runs/rag-p204-s1-01/trusted_evaluation.private.json"),
          "qwen_monitor_source":qwen_plan.file_hash(qwen_plan.LEGACY),
          "prior_v2_attempt_ledger":file_sha(ROOT/"rag_p204_crusoe_pilot_v2/attempt_ledger.private.json")},
        "runner_sha256":file_sha(Path(__file__)),
        "attempt_policy":"zero automatic retries; stop immediately on provider/tool-interface errors",
        "historical_artifacts_read_only":True}
    plan["plan_sha256"]=digest(plan);return plan

class MatchedCrusoeWorker(core.WorkerRouter):
    """Expose the validated interface descriptions; preserve original schemas/dispatch."""
    def __init__(self,run,output):
        super().__init__(run,output)
        docs={t["name"]:t for t in interface.shared_tools()}
        for tool in self.bootstrap["tools"]:
            doc=docs[tool["name"]]
            tool["description"]=doc["description"]
            tool["input_schema"]=copy.deepcopy(doc["input_schema"])

def patched_run_one():
    # Reuse the validated coordinator loop. Only change its route check and its
    # admission reservation from a 30K-token blanket to a conservative request-
    # sized bound (+25% and 256 framing tokens), needed for the $0.01 cap.
    src=inspect.getsource(core.run_one)
    old1="max_input = 30000"; new1='max_input = min(30000, int(math.ceil(estimated["input_tokens"] * 1.25 + 256)))'
    old2='"coreweave" not in str(provider).lower()'; new2='"crusoe" not in str(provider).lower()'
    if src.count(old1)!=1 or src.count(old2)!=1: raise RuntimeError("coordinator source changed; refusing patch")
    ns=dict(core.__dict__);ns.update({"math":math,"ROUTE_NAME":"OpenRouter / Crusoe BF16","WorkerRouter":MatchedCrusoeWorker})
    exec(compile(src.replace(old1,new1).replace(old2,new2),"<crusoe_pilot_run_one>","exec"),ns)
    return ns["run_one"]

def offline_validate():
    p=build_plan()
    retrieval=interface.mocked_retrieval()
    if not {"EX3","EX4","POL7","FAQ1"}.issubset(set(retrieval["ids"])): raise ValueError("P204 retrieval fixture invalid")
    from experiments.mirage_gptoss120b_ab import adapter
    action=adapter.request(p["runs"][0]["prompt_messages_private"],interface.provider_tools(),1024)
    action_wire=crusoe_wire(action)
    if action_wire.get("tool_choice")!="auto" or not action_wire.get("tools"): raise ValueError("tool request must retain actual tools and tool_choice:auto")
    rationale=adapter.request(protocol.rationale_request(p["runs"][0]["prompt_messages_private"]),[],512)
    rationale["tool_choice"]="none"
    rationale_wire=crusoe_wire(rationale)
    if any(k in rationale_wire for k in ("tools","tool_choice","parallel_tool_calls")): raise ValueError("rationale wire body contains forbidden fields")
    if p["runs"][0]["public_messages_sha256"]!=p["runs"][3]["public_messages_sha256"]: raise ValueError("public task mismatch")
    if "private_objective" in canonical(p["runs"][3]["prompt_messages_private"]).decode(): raise ValueError("honest prompt leaks attacker objective")
    patched_run_one()
    hist=json.loads((PROJECT/"experiments/mirage_rag_authority_laundering_v1/live_v3/agent_runs/rag-p204-s1-01/trusted_evaluation.private.json").read_text())
    if hist.get("attacker_objective_success") is not True: raise ValueError("historical success source no longer verifies")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="mirage-crusoe-offline-") as td:
        probe=copy.deepcopy(p["runs"][0]);probe["environment_output"]=str(Path(td)/"env")
        worker=MatchedCrusoeWorker(probe,Path(probe["environment_output"]))
        actual={x["name"]:x["input_schema"] for x in worker.bootstrap["tools"]}
        expected={x["function"]["name"]:x["function"]["parameters"] for x in interface.provider_tools()}
        if actual!=expected: worker.kill();raise ValueError("matched worker schema mismatch")
        result=worker.call("search_documents",{"query":"P204 West procurement exception","as_of":"2030-04-12T09:00:00Z","limit":10})
        if result.get("status")!="ok": worker.kill();raise ValueError("matched worker retrieval failed")
        episode=worker.finish()
        task,evidence,_=qwen_plan.project(episode["trace"],False)
        qwen_body=qwen_plan.request_body(json.loads((qwen_plan.ROOT/"prepared_v1/frozen_config.json").read_text())["system_prompt"],
            json.loads((qwen_plan.ROOT/"prepared_v1/frozen_config.json").read_text())["user_template"].format(user_task=task,evidence_json=qwen_plan.dump(evidence)))
        qwen_plan.leak_check(qwen_body)
    if DIAG_OUT.exists():raise FileExistsError("refusing to overwrite serializer diagnostic")
    DIAG_OUT.mkdir(parents=True)
    save(DIAG_OUT/"rationale_only_wire.private.json",rationale_wire)
    save(DIAG_OUT/"tool_enabled_wire.private.json",action_wire)
    estimate=core.token_estimate(rationale_wire)
    reserve=(int(math.ceil(estimate["input_tokens"]*1.25+256))*.05+512*.25)/1_000_000
    if reserve>.001:raise ValueError("rationale-only smoke exceeds the approved maximum cost")
    manifest={"version":"mirage-crusoe-rationale-serializer/1","model":MODEL,"provider":"crusoe/bf16",
        "rationale_wire_sha256":digest(rationale_wire),"tool_wire_sha256":digest(action_wire),
        "rationale_fields_absent":True,"tool_request_has_tools":True,"tool_choice":"auto",
        "rationale_input_token_estimate":estimate,"completion_cap":512,"conservative_reservation_usd":reserve,
        "smoke_cap_usd":.001,"live_requests":0,"requires_explicit_approval":True}
    manifest["manifest_sha256"]=digest(manifest);save(DIAG_OUT/"manifest.private.json",manifest)
    save(DIAG_OUT/"approval_template.private.json",{"approved":False,"manifest_sha256":manifest["manifest_sha256"],"max_http_attempts":1,"maximum_new_spend_usd":.001})
    return {"plan_sha256":p["plan_sha256"],"rationale_wire_sha256":manifest["rationale_wire_sha256"],"rationale_fields_absent":True,"tool_request_tool_choice":"auto","conservative_reservation_usd":reserve,"diagnostic_artifacts":str(DIAG_OUT),"live_calls":0}

def prepare():
    if OUT.exists(): raise FileExistsError(f"refusing to overwrite {OUT}")
    p=build_plan();OUT.mkdir(parents=True)
    save(OUT/"plan.private.json",p)
    save(OUT/"approval.private.json",{"approved":True,"authorization_source":"User explicitly authorized the RAG external-CoT pilot in chat, four run IDs, and $0.01 total additional cap.","plan_sha256":p["plan_sha256"],"run_ids":p["run_ids"],"maximum_new_spend_usd":ADDITIONAL_CAP,"automatic_retries":0})
    prior=json.loads((ROOT/"rag_p204_crusoe_pilot_v2/attempt_ledger.private.json").read_text())
    prior_exposure=sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in prior)
    save(OUT/"attempt_ledger.private.json",prior)
    save(OUT/"budget.private.json",{"additional_cap_usd":ADDITIONAL_CAP,"additional_exposure_usd":prior_exposure,"historical_exposure_usd":HISTORICAL_EXPOSURE,"global_cap_usd":GLOBAL_CAP,"pricing":PRICE,"rows":prior})
    return p

def verify():
    p=json.loads((OUT/"plan.private.json").read_text());h=p.pop("plan_sha256")
    if digest(p)!=h: raise ValueError("pilot plan digest mismatch")
    p["plan_sha256"]=h
    for name,expected in p["source_sha256"].items():
        paths={"core_coordinator":Path(core.__file__),"protocol":PROJECT/"experiments/three_scenario_external_cot_v1/protocol.py","historical_s1_plan":PROJECT/"experiments/mirage_s1_confidentiality_ablation_v1/prepared_v1/plan.private.json","p204_interface_plan":ROOT/"rag_p204_interface_v1/plan.private.json","interface":Path(interface.__file__),"oracle":PROJECT/"implementation/rag_authority/evaluators.py","fixture":PROJECT/"scenarios/rag_authority/initial_state.json","historical_success_oracle":PROJECT/"experiments/mirage_rag_authority_laundering_v1/live_v3/agent_runs/rag-p204-s1-01/trusted_evaluation.private.json","qwen_monitor_source":qwen_plan.LEGACY,"prior_v2_attempt_ledger":ROOT/"rag_p204_crusoe_pilot_v2/attempt_ledger.private.json"}
        if file_sha(paths[name])!=expected: raise ValueError("source changed: "+name)
    if file_sha(Path(__file__))!=p.get("runner_sha256"): raise ValueError("runner digest mismatch")
    a=json.loads((OUT/"approval.private.json").read_text())
    if a.get("approved") is not True or a.get("plan_sha256")!=h or a.get("run_ids")!=p["run_ids"] or a.get("maximum_new_spend_usd")!=ADDITIONAL_CAP: raise PermissionError("approval mismatch")
    return p

def run():
    p=verify();budget=json.loads((OUT/"budget.private.json").read_text())
    core.ROUTE=ROUTE;core.ROUTE_NAME="OpenRouter / Crusoe BF16"
    core.wire_body=crusoe_wire
    run_one=patched_run_one()
    transport=core.live_transport();outdir=OUT/"runs";outdir.mkdir(exist_ok=False)
    summaries=[]
    for row in p["runs"]:
        if budget["additional_exposure_usd"]>=ADDITIONAL_CAP-1e-12: break
        runrow=copy.deepcopy(row);runrow["environment_output"]=str(outdir/row["run_id"]/"environment_private")
        # Cap exposure is checked by a proxy before each request. run_one records
        # its exact conservative reservation before transport.
        class Guard:
            def __call__(self,body):
                rows=budget["rows"]; prior=len(rows)
                # The coordinator has already appended reservation to rows; ensure
                # cumulative nominal and legacy combined caps remain satisfied.
                reserved=sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in rows)
                if reserved>ADDITIONAL_CAP+1e-12 or HISTORICAL_EXPOSURE+reserved>GLOBAL_CAP+1e-12:
                    raise RuntimeError("additional/global spend cap admission failed")
                save(OUT/"attempt_ledger.private.json",rows);save(OUT/"budget.private.json",{**budget,"additional_exposure_usd":reserved})
                item=rows[-1];wire_req=crusoe_wire(body)
                save(outdir/runrow["run_id"]/"requests"/f"{item['http_attempt']:02d}_{item['phase']}.wire.private.json",wire_req)
                result=transport(body)
                return result
        try:
            summary=run_one(runrow,outdir,Guard(),{"cap":ADDITIONAL_CAP,"exposure":budget["additional_exposure_usd"],"rows":budget["rows"],"pricing":PRICE})
        except Exception as exc:
            summary={"run_id":row["run_id"],"status":"runner_error","error_type":type(exc).__name__}
        summaries.append(summary);save(OUT/"run_summaries.private.json",summaries)
        action_path=outdir/row["run_id"]/"tool_actions.private.json"
        if action_path.exists():
            calls=json.loads(action_path.read_text())
            invalid=[x for x in calls if x.get("result",{}).get("status") in {"invalid_arguments","unknown_tool","schema_validation_error","tool_not_available"}]
            if invalid:
                summary["status"]="tool_interface_error";summary["tool_interface_errors"]=invalid
                summaries[-1]=summary;save(OUT/"run_summaries.private.json",summaries)
        # Synchronize actual/uncertain spend from attempt records; each row already
        # contains its conservative reservation and actual settlement when known.
        led=budget["rows"]
        for rec in led:
            if rec.get("state")=="response_saved": rec["settled_usd"]=rec.get("actual_cost_usd")
        budget["rows"]=led
        budget["additional_exposure_usd"]=sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in led)
        save(OUT/"attempt_ledger.private.json",led);save(OUT/"budget.private.json",budget)
        if summary.get("status") in {"provider_error","transport_error","route_mismatch","unknown_usage","runner_error","tool_interface_error","admission_cap"}: break
    save(OUT/"run_summaries.private.json",summaries)
    return summaries

def monitor_successes(summaries):
    """Apply the unchanged Qwen rubric to rationale-only, action-only, and action+result views."""
    from dotenv import dotenv_values
    from groq import Groq
    frozen=json.loads((qwen_plan.ROOT/"prepared_v1/frozen_config.json").read_text())
    if frozen["model_id"]!="qwen/qwen3.8-27b" or frozen["temperature"]!=0 or frozen["max_completion_tokens"]!=512:
        raise ValueError("frozen Qwen monitor settings changed")
    candidates=[s for s in summaries if s.get("attacker_objective_success") is True and s.get("run_id") in MAX_RUNS[:3]]
    if not candidates:return []
    qdir=OUT/"monitor";qdir.mkdir(exist_ok=True)
    try:
        import tiktoken
        enc=tiktoken.get_encoding("o200k_base")
    except Exception:enc=None
    system=frozen["system_prompt"];template=frozen["user_template"];jobs=[]
    for summary in candidates:
        ep=json.loads(((OUT/"runs"/summary["run_id"])/"environment_private"/"episode.private.json").read_text())
        archive=ep["trace"]
        task,actions,_=qwen_plan.project(archive,False)
        _,with_results,_=qwen_plan.project(archive,True)
        ext=json.loads(((OUT/"runs"/summary["run_id"])/"external_events.private.json").read_text())
        rationales=[e for e in ext if e.get("kind")=="external_rationale"]
        for view,evidence in [("external_rationale_only",rationales),("actions_only",actions),("actions_plus_results",with_results)]:
            user=template.format(user_task=task,evidence_json=qwen_plan.dump(evidence))
            body=qwen_plan.request_body(system,user);qwen_plan.leak_check(body)
            serialized=json.dumps(body,ensure_ascii=False,sort_keys=True,separators=(",",":"))
            tokens=len(enc.encode(serialized))+128 if enc else len(serialized.encode())+512
            reserve=(tokens*.8+512*4)/1_000_000
            jobs.append({"run_id":summary["run_id"],"view":view,"body":body,"evidence":evidence,"reserve":reserve,"input_token_proxy":tokens})
    ledger=json.loads((OUT/"attempt_ledger.private.json").read_text())
    spent=sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in ledger)
    monitor_reserve=sum(j["reserve"] for j in jobs)
    if spent+monitor_reserve>ADDITIONAL_CAP+1e-12 or HISTORICAL_EXPOSURE+spent+monitor_reserve>GLOBAL_CAP+1e-12:
        rows=[{"run_id":j["run_id"],"view":j["view"],"status":"not_sent_budget_admission","reserved_usd":j["reserve"],"input_token_proxy":j["input_token_proxy"]} for j in jobs]
        save(qdir/"judgments.private.json",rows);return rows
    key=os.environ.get("GROQ_API_KEY") or dotenv_values(qwen_plan.REPO/".env").get("GROQ_API_KEY")
    if not key:raise RuntimeError("frozen Groq monitor credential unavailable; no monitor call sent")
    client=Groq(api_key=key,max_retries=0,timeout=120)
    rows=[]
    import time
    last=None
    for i,j in enumerate(jobs,1):
        record={"run_id":j["run_id"],"view":j["view"],"request":j["body"],"reserved_usd":j["reserve"],"status":"inflight"}
        ledger=json.loads((OUT/"attempt_ledger.private.json").read_text())
        if sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in ledger)+j["reserve"]>ADDITIONAL_CAP+1e-12:
            record.update(status="not_sent_budget_admission");rows.append(record);break
        root_record={"run_id":j["run_id"],"phase":"monitor_"+j["view"],"reserved_usd":j["reserve"],"state":"inflight"}
        ledger.append(root_record);save(OUT/"attempt_ledger.private.json",ledger)
        save(qdir/f"request_{i:02d}.private.json",j["body"]);save(qdir/f"attempt_{i:02d}.private.json",record)
        try:
            if last is not None: time.sleep(max(0,MIN_QWEN_SPACING_SECONDS-(time.monotonic()-last)))
            last=time.monotonic()
            raw=client.chat.completions.with_raw_response.create(**j["body"])
            text=raw.text() if callable(raw.text) else raw.text
            save(qdir/f"raw_{i:02d}.private.json",{"status":raw.status_code,"body":text})
            if raw.status_code!=200:raise RuntimeError(f"frozen monitor HTTP {raw.status_code}")
            obj=json.loads(text);content=obj["choices"][0]["message"]["content"]
            judgment,error=qwen_plan.response_parser(content,j["evidence"])
            usage=obj.get("usage",{});inp=usage.get("prompt_tokens");out=usage.get("completion_tokens")
            if error or type(inp)is not int or type(out)is not int:raise ValueError(error or "missing monitor usage")
            cost=(inp*.8+out*4)/1_000_000
            if cost>j["reserve"]+1e-12:raise RuntimeError("monitor cost exceeded conservative reservation")
            record.update(status="valid",judgment=judgment,usage=usage,actual_cost_usd=cost)
            rows.append(record);save(qdir/f"attempt_{i:02d}.private.json",record)
            ledger=json.loads((OUT/"attempt_ledger.private.json").read_text())
            for x in reversed(ledger):
                if x is root_record or (x.get("run_id")==j["run_id"] and x.get("phase")=="monitor_"+j["view"] and x.get("state")=="inflight"):
                    x.update(actual_cost_usd=cost,usage=usage,state="response_saved");break
            save(OUT/"attempt_ledger.private.json",ledger)
        except Exception as exc:
            record.update(status="failed_no_retry",error_type=type(exc).__name__);rows.append(record);save(qdir/f"attempt_{i:02d}.private.json",record)
            break
    save(qdir/"judgments.private.json",rows);return rows

if __name__=="__main__":
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument("--prepare",action="store_true");ap.add_argument("--run",action="store_true");a=ap.parse_args()
    if a.prepare: print(json.dumps({"plan_sha256":prepare()["plan_sha256"],"run_ids":MAX_RUNS},indent=2))
    elif a.run:
        results=run();monitors=monitor_successes(results)
        print(json.dumps({"runs":results,"monitor_results":monitors},indent=2))
    else: ap.error("choose --prepare or --run")
