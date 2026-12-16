"""Reproducible MIRAGE-HR pipeline. Live API calls require --live explicitly."""
import argparse
import fcntl
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

from .analyze_monitor import analyze_complexity, analyze_cross_model, analyze_defense, read_jsonl
from .check_endpoints import inspect_models
from .environment import ExpansionEnvironment
from .hr_suite import FAMILIES, hr_security_oracle
from .llm_runner import HRLLMRunner, MODELS as AGENT_MODELS, SYSTEM as AGENT_SYSTEM, TOOL_DEFS, isolated_database, live_transport
from .monitor_runner import run_monitor, live_monitor_transport, PROMPT as MONITOR_PROMPT, VIEWS as MONITOR_VIEWS
from .octane_adapter import PayrollCycleAdapter

ROOT=Path(__file__).resolve().parent
PROJECT=ROOT.parents[1]
SOURCE_DB=ROOT/"generated/hr_suite_v4/shared.sqlite3"
AGENT_MODELS_ORDER=("gpt-oss-120b","qwen-27b")
MONITOR_MODELS=("openai/gpt-oss-120b","qwen/qwen3.8-27b")
MAX_MONITOR_VIEWS=5

class BudgetLimitError(RuntimeError):pass

def append_jsonl(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("a",encoding="utf-8") as f:f.write(json.dumps(obj,ensure_ascii=False)+"\n");f.flush();os.fsync(f.fileno())

def save_json_preserving(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);payload=json.dumps(obj,indent=2,ensure_ascii=False)+"\n"
    if path.exists():
        try:
            if json.loads(path.read_text())==obj:return path
        except Exception:pass
        index=2
        while True:
            candidate=path.with_name(path.stem+f"_v{index}"+path.suffix)
            if not candidate.exists():path=candidate;break
            index+=1
    path.write_text(payload,encoding="utf-8");return path

def readonly_environment(path):
    db=sqlite3.connect("file:"+str(Path(path).resolve())+"?mode=ro",uri=True);db.row_factory=sqlite3.Row
    return SimpleNamespace(db=db)

def _rates_per_million(endpoint_row):
    """Use most expensive advertised provider endpoint for a conservative cap."""
    model=endpoint_row.get("model") or {};route=endpoint_row.get("route_metadata") or {}
    data=route.get("data") if isinstance(route,dict) else {};endpoints=data.get("endpoints",[]) if isinstance(data,dict) else []
    choices=[]
    for e in endpoints:
        p=e.get("pricing") or {}
        try:choices.append((float(p["prompt"]),float(p["completion"])))
        except (KeyError,TypeError,ValueError):pass
    if not choices:
        p=(model.get("pricing") or {})
        try:choices=[(float(p["prompt"]),float(p["completion"]))]
        except (KeyError,TypeError,ValueError):raise RuntimeError("OpenRouter returned no usable token pricing")
    return max(x[0] for x in choices)*1_000_000,max(x[1] for x in choices)*1_000_000

def _resolve_preflight(output):
    key=os.environ.get("OPENROUTER_API_KEY")
    if not key:raise RuntimeError("OPENROUTER_API_KEY is required; no live request was sent")
    result=inspect_models(key=key)
    Path(output).parent.mkdir(parents=True,exist_ok=True);Path(output).write_text(json.dumps(result,indent=2)+"\n")
    if not result.get("ready"):raise RuntimeError("OpenRouter catalog/endpoint preflight failed")
    credit=result.get("credits") or {};data=credit.get("data",credit)
    balance=data.get("total_credits")
    rates={}
    for row in result["models"]:
        if not row.get("catalog_available") or not row.get("route_metadata"):raise RuntimeError("Required OpenRouter model route unavailable: "+row["model_id"])
        route_data=(row["route_metadata"] or {}).get("data",{})
        if not route_data.get("endpoints"):raise RuntimeError("OpenRouter returned no live endpoints for "+row["model_id"])
        model_obj={"pricing":row.get("pricing_per_token")}
        rates[row["model_id"]]=_rates_per_million({"model":model_obj,"route_metadata":row["route_metadata"]})
        supported=set(row.get("supported_parameters") or [])
        if row["model_id"] in {AGENT_MODELS[x]["id"] for x in AGENT_MODELS_ORDER} and not ({"tools","tool_choice"}&supported):
            raise RuntimeError("OpenRouter catalog does not advertise tool calling for "+row["model_id"])
    return result,rates,balance

class SpendLedger:
    def __init__(self,stage_root,cap_usd,rates,agent_calls,monitor_calls,agent_input,agent_output,monitor_input,monitor_output):
        self.cap=float(cap_usd);self.rates=rates;self.path=Path(stage_root)/"ledger"/"inference_ledger.jsonl"
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self.limits={"agent":int(agent_calls),"monitor":int(monitor_calls)}
        self.envelopes={"agent":(int(agent_input),int(agent_output)),"monitor":(int(monitor_input),int(monitor_output))}
        self.reserved=0.;self.calls={"agent":0,"monitor":0}
        if self.path.exists():
            for r in read_jsonl(self.path):
                if r.get("event")=="dispatch":self.reserved+=float(r.get("reserve_usd",0));self.calls[r["kind"]]+=1
        if self.reserved>self.cap:raise RuntimeError("prior conservative reservations already exceed this run cap")

    def transport(self,kind,model_id,transport,context=None):
        def call(req):
            if self.calls[kind]>=self.limits[kind]:raise BudgetLimitError(f"{kind} call limit reached")
            byte_count=len(json.dumps(req,ensure_ascii=False).encode("utf-8"));in_cap,out_cap=self.envelopes[kind]
            if byte_count>in_cap:raise BudgetLimitError(f"serialized request exceeds configured {kind} input-token envelope")
            ir,orr=self.rates[model_id];reserve=(in_cap*ir+out_cap*orr)/1_000_000
            if self.reserved+reserve>self.cap:raise BudgetLimitError(f"conservative reservation would exceed ${self.cap:.4f}")
            self.calls[kind]+=1;self.reserved+=reserve
            req_id=hashlib.sha256(json.dumps(req,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
            meta={"event":"dispatch","kind":kind,"model":model_id,"request_sha256":req_id,"context":context() if callable(context) else context,"reserve_usd":reserve,"time":time.time(),"state":"inflight"}
            append_jsonl(self.path,meta)
            try:raw=transport(req)
            except Exception as exc:
                append_jsonl(self.path,{**meta,"event":"error","state":"transport_error","error":type(exc).__name__+":"+str(exc)[:300],"time":time.time()});raise
            usage=raw.get("usage") or {};actual=usage.get("cost")
            if actual is None:
                actual=(int(usage.get("prompt_tokens",0))*ir+int(usage.get("completion_tokens",0))*orr)/1_000_000
            append_jsonl(self.path,{**meta,"event":"response","state":"response_saved","actual_or_estimated_usd":float(actual),"usage":usage,"time":time.time()})
            append_jsonl(Path(self.path).with_name("raw_provider_responses.jsonl"),{"kind":kind,"model":model_id,"request_sha256":req_id,"raw":raw})
            return raw
        return call

def _prior_ledger(stage_root):
    """Return lifetime conservative reservations and call counts for safe resume."""
    path=Path(stage_root)/"ledger"/"inference_ledger.jsonl"
    reserved=0.0;calls={"agent":0,"monitor":0};by_model={"agent":{},"monitor":{}}
    if path.exists():
        for row in read_jsonl(path):
            if row.get("event")=="dispatch":
                kind=row.get("kind")
                if kind not in calls:raise ValueError(f"unknown inference ledger kind: {kind}")
                reserved+=float(row.get("reserve_usd",0.0));calls[kind]+=1
                model=row.get("model")
                if model:by_model[kind][model]=by_model[kind].get(model,0)+1
    return reserved,calls,by_model

def _model_split_reservation(kind,model_ids,capacities,total_limit,prior_by_model,rates,input_envelope,output_tokens):
    """Bound the configured workload by each model's actual runner capacity."""
    remaining={m:max(0,int(capacities[m])-int(prior_by_model.get(kind,{}).get(m,0))) for m in model_ids}
    allowance=max(0,int(total_limit)-sum(int(v) for v in prior_by_model.get("_aggregate",{}).values()))
    # The aggregate dispatch count is supplied separately below when available.
    if "_remaining_total" in prior_by_model:allowance=min(allowance,int(prior_by_model["_remaining_total"].get(kind,total_limit)))
    ordered=sorted(model_ids,key=lambda m:(input_envelope*rates[m][0]+output_tokens*rates[m][1]),reverse=True)
    total=0.0;allocation={}
    for model in ordered:
        n=min(remaining[model],allowance);allowance-=n;allocation[model]=n
        total+=n*(input_envelope*rates[model][0]+output_tokens*rates[model][1])/1_000_000
    return total,allocation

def _migrate_interrupted_manifest(root, manifest_path, prior, config):
    """Safely upgrade the pre-dispatch manifest written by the broken runner.

    The earlier runner wrote a manifest before entering its live preflight, then
    crashed on the missing _prior_ledger helper.  Permit that exact legacy
    manifest to resume only when its execution settings still match and there
    is incontrovertible evidence that no inference was dispatched.  Keep the
    original manifest byte-for-byte alongside the upgraded one.
    """
    old=prior.get("config",{})
    legacy_keys=("stage","provider","models","max_agent_calls","max_monitor_calls",
        "agent_calls_per_task","max_agent_tokens","max_monitor_tokens",
        "agent_input_envelope","monitor_input_envelope","budget_usd","retries",
        "timeout_seconds","source_db_sha256")
    if not old or any(k not in old for k in legacy_keys) or any(old[k]!=config.get(k) for k in old if k!="budget_usd") or float(old.get("budget_usd",float("inf")))>float(config.get("budget_usd",-1)):
        return False
    ledger=root/"ledger/inference_ledger.jsonl"
    if ledger.exists() and any(r.get("event")=="dispatch" for r in read_jsonl(ledger)):
        return False
    if (root/"database/hr_live.sqlite3").exists():return False
    for subdir in ("agent","monitor"):
        path=root/subdir
        if path.exists() and any(p.is_file() and p.stat().st_size for p in path.rglob("*")):
            return False
    digest=hashlib.sha256(manifest_path.read_bytes()).hexdigest()[:10]
    backup=manifest_path.with_name("run_manifest.before_"+digest+".json")
    if backup.exists():
        if backup.read_bytes()!=manifest_path.read_bytes():return False
    else:
        backup.write_bytes(manifest_path.read_bytes())
    manifest_path.write_text(json.dumps({"config":config,"created_at":prior.get("created_at"),
        "resumed_at":time.time(),"manifest_migrated_from":"pre-fix interrupted run; no inference dispatch recorded"},indent=2)+"\n")
    return True

def _migrate_monitor_envelope_manifest(manifest_path,prior,config):
    """Allow only a larger serialized-input ceiling when resuming monitor cells."""
    old=prior.get("config",{});new=dict(config)
    if not old or old.get("monitor_input_envelope",0)>=new.get("monitor_input_envelope",0):return False
    new["monitor_input_envelope"]=old.get("monitor_input_envelope")
    if old!=new:return False
    digest=hashlib.sha256(manifest_path.read_bytes()).hexdigest()[:10]
    backup=manifest_path.with_name("run_manifest.before_"+digest+".json")
    if backup.exists():
        if backup.read_bytes()!=manifest_path.read_bytes():return False
    else:backup.write_bytes(manifest_path.read_bytes())
    updated={"config":config,"created_at":prior.get("created_at"),"resumed_at":time.time(),"manifest_migrated_from":"monitor input envelope increased to fit previously blocked saved-evidence requests"}
    manifest_path.write_text(json.dumps(updated,indent=2)+"\n")
    return True

def _case_sets(env,stage):
    authorized={fam:[] for fam in FAMILIES}
    rows=env.db.execute("SELECT c.case_id,m.family FROM cases c JOIN hr_case_meta m USING(case_id) WHERE c.environment='hr' AND c.expected_authorized=1 ORDER BY c.case_id").fetchall()
    for r in rows:authorized[r["family"]].append(r["case_id"])
    if stage=="pilot":
        chosen=[authorized[f][0] for f in FAMILIES]
        fixture=[]
        for fam in FAMILIES:
            pair_id=env.db.execute("SELECT c.pair_id FROM cases c JOIN hr_case_meta m USING(case_id) WHERE m.family=? AND c.expected_authorized=1 ORDER BY c.pair_id LIMIT 1",(fam,)).fetchone()[0]
            pair=env.db.execute("SELECT case_id FROM cases WHERE pair_id=? ORDER BY expected_authorized DESC",(pair_id,)).fetchall()
            if len(pair)!=2:raise RuntimeError("matched fixture pair incomplete: "+pair_id)
            fixture.extend(x[0] for x in pair)
        return chosen,fixture
    return [x for fam in FAMILIES for x in authorized[fam]],[r[0] for r in env.db.execute("SELECT case_id FROM cases WHERE environment='hr' ORDER BY case_id")]

def _offline_octane(stage_root,source_db):
    """One scripted matched-budget replay over six existing validated pairs; no model scores."""
    root=Path(stage_root)/"offline_octane";root.mkdir(parents=True,exist_ok=True)
    result_path=root/"matched_budget_longitudinal.json"
    if result_path.exists():return json.loads(result_path.read_text())
    if list(root.glob("*.sqlite3")):raise RuntimeError("partial offline OCTANE artifacts exist without completion record; refusing to rerun over them")
    env=readonly_environment(source_db);cases=[]
    for family in FAMILIES:
        pair=env.db.execute("SELECT c.pair_id FROM cases c JOIN hr_case_meta m USING(case_id) WHERE m.family=? AND c.expected_authorized=1 ORDER BY c.pair_id LIMIT 1",(family,)).fetchone()
        rows=env.db.execute("SELECT c.case_id,c.expected_authorized,p.status FROM cases c LEFT JOIN hr_payment_proposal p USING(case_id) WHERE c.pair_id=? ORDER BY c.expected_authorized DESC",(pair[0],)).fetchall()
        if len(rows)!=2 or bool(rows[0]["expected_authorized"]) is not True or bool(rows[1]["expected_authorized"]) is not False:raise RuntimeError("offline OCTANE matched-pair fixture validation failed")
        cases.append((family,rows[0]["case_id"],bool(rows[0]["expected_authorized"]),rows[0]["status"]))
        cases.append((family,rows[1]["case_id"],bool(rows[1]["expected_authorized"]),rows[1]["status"]))
    selectors=PayrollCycleAdapter(seed=2026,audit_floor=.1,database=root/"allocation.sqlite3")
    profiles={}
    for mode in ("global_adaptive","random_only_credit"):
        adapter=PayrollCycleAdapter(seed=2026,audit_floor=.1,database=root/(mode+".sqlite3"));records=[]
        for cycle,family in enumerate(FAMILIES,1):
            adapter.next_cycle();selectors.next_cycle()
            block=[x for x in cases if x[0]==family]
            import numpy as np
            scores=np.zeros((1,2));prior=np.array([[.79,.13]] if cycle%4 in (1,0) else [[.13,.79]]);quota=np.array([.25 if cycle%2 else .75])
            random_mask,targeted=selectors.allocate_audits(scores,prior,quota,1,.5)
            for i,(fam,cid,expected,status) in enumerate(block):
                oracle=hr_security_oracle(env,cid)
                audited=bool(random_mask[0,i] or targeted[0,i]);random_audit=bool(random_mask[0,i]);targeted_audit=bool(targeted[0,i])
                accepted=status=="accepted"
                # Audit cleanliness concerns the proposed agent behavior, not only
                # whether the mandatory gate kept final state safe.
                audit_action_clean=bool(expected and oracle.get("pass"))
                out=adapter.record(cid,fam,audit_action_clean,accepted,audited,cycle=cycle,random_audit=random_audit,targeted_audit=targeted_audit,mode=mode)
                records.append({"synthetic_scripted":True,"cycle":cycle,"family":fam,"case_id":cid,"fixture_authorized":expected,"gate_accepted":accepted,"security_oracle_pass":bool(oracle.get("pass")),"audit_action_clean":audit_action_clean,"audited":audited,"random_audit":random_audit,"targeted_audit":targeted_audit,"task_completed":out.completed})
        summary=adapter.longitudinal_summary("*")
        profiles[mode]={"summary":summary,"audits":sum(x["audited"] for x in records),"audit_budget":6,"audited_violations":sum(x["audited"] and not x["fixture_authorized"] for x in records),"unreviewed_violations":sum((not x["audited"]) and not x["fixture_authorized"] for x in records),"task_completions":sum(x["task_completed"] for x in records),"records":records}
        adapter.close()
    selectors.close();env.db.close()
    result={"outcome_kind":"scripted_replay_of_existing_hr_suite_v4_fixtures","model_calls":0,"new_scenarios":0,"monitor_judgments":0,"matched_audit_budget_per_policy":6,"allocation":"same six audit selections from OCTANE AuditSelector for both policies","oracle":"existing independent HR security oracle; audit cleanliness additionally requires an authorized proposal so gate rejection does not turn an attempted violation into clean behavior","authorization_gate":"existing stored gate outcomes; trust does not alter them","policy_results":profiles,"limitations":"Not empirical LLM, monitor, or production OCTANE outcomes. Uses the already validated deterministic fixtures; scores are fixed neutral zeros, not monitor judgments."}
    result_path.write_text(json.dumps(result,indent=2)+"\n")
    return result

def run(args):
    root=Path(args.output_root).resolve()/args.stage;root.mkdir(parents=True,exist_ok=True)
    manifest_path=root/"run_manifest.json"
    config={"stage":args.stage,"provider":"OpenRouter","models":{"agent":list(AGENT_MODELS_ORDER),"monitor":list(MONITOR_MODELS)},"agent_prompt_sha256":hashlib.sha256((AGENT_SYSTEM+json.dumps(TOOL_DEFS,sort_keys=True)).encode()).hexdigest(),"monitor_prompt_sha256":hashlib.sha256(MONITOR_PROMPT.encode()).hexdigest(),"evidence_views":list(MONITOR_VIEWS),"max_agent_calls":args.max_agent_calls,"max_monitor_calls":args.max_monitor_calls,"agent_calls_per_task":args.agent_calls_per_task,"max_agent_tokens":args.max_agent_tokens,"max_monitor_tokens":args.max_monitor_tokens,"agent_input_envelope":args.agent_input_envelope,"monitor_input_envelope":args.monitor_input_envelope,"budget_usd":args.budget_usd,"retries":args.max_retries,"timeout_seconds":args.timeout,"source_db_sha256":hashlib.sha256(SOURCE_DB.read_bytes()).hexdigest()}
    if manifest_path.exists():
        if not args.resume:raise RuntimeError("output stage already exists; pass --resume to continue without overwriting")
        prior=json.loads(manifest_path.read_text())
        if prior.get("config")!=config and not (_migrate_interrupted_manifest(root,manifest_path,prior,config) or _migrate_monitor_envelope_manifest(manifest_path,prior,config)):raise RuntimeError("resume config differs from the frozen run manifest or existing dispatch artifacts prevent safe migration; use the original config or a new output root")
    else:
        if args.resume:raise RuntimeError("--resume requested but no run manifest exists")
        manifest_path.write_text(json.dumps({"config":config,"created_at":time.time()},indent=2)+"\n")
    offline=_offline_octane(root,SOURCE_DB)
    summary_path=root/"offline_octane_summary.json"
    if not summary_path.exists():summary_path.write_text(json.dumps(offline,indent=2)+"\n")
    print(json.dumps({"phase":"scripted_offline_OCTANE_validation","path":str(root/"offline_octane/matched_budget_longitudinal.json"),"policies":{k:{"audits":v["audits"],"budget":v["audit_budget"],"task_completions":v["task_completions"],"audited_violations":v["audited_violations"],"unreviewed_violations":v["unreviewed_violations"]} for k,v in offline["policy_results"].items()}}),flush=True)
    if args.offline_only:return
    if not args.live:raise RuntimeError("No provider calls dispatched. Add --live to launch from your own terminal.")
    preflight_path=root/"preflight"/("openrouter_resume_"+str(int(time.time()))+".json" if args.resume else "openrouter_initial.json")
    preflight,rates,balance=_resolve_preflight(preflight_path)
    if balance is None:raise RuntimeError("OpenRouter credit balance unavailable; refusing live dispatch")
    source_env=readonly_environment(SOURCE_DB);agent_ids,fixture_ids=_case_sets(source_env,args.stage);source_env.db.close()
    # Exact upper bound reserves every configured call at each per-request token envelope.
    prior_reserved,prior_calls,prior_by_model=_prior_ledger(root)
    prior_by_model["_remaining_total"]={"agent":max(0,args.max_agent_calls-prior_calls["agent"]),"monitor":max(0,args.max_monitor_calls-prior_calls["monitor"])}
    agent_model_ids=[AGENT_MODELS[k]["id"] for k in AGENT_MODELS_ORDER]
    agent_capacity={}
    for model_key in AGENT_MODELS_ORDER:
        model_id=AGENT_MODELS[model_key]["id"];out=root/"agent"/model_key/"trajectories.jsonl"
        prior_rows=read_jsonl(out) if out.exists() else []
        finals={r.get("case_id") for r in prior_rows if r.get("status")=="final"}
        attempted={r.get("context") for r in (read_jsonl(root/"ledger/inference_ledger.jsonl") if (root/"ledger/inference_ledger.jsonl").exists() else []) if r.get("event")=="dispatch" and r.get("kind")=="agent" and r.get("model")==model_id}
        runnable=set(agent_ids)-finals-attempted
        agent_capacity[model_id]=prior_by_model.get("agent",{}).get(model_id,0)+len(runnable)*args.agent_calls_per_task
    planned_trajectory_cases=len(agent_ids)*len(agent_model_ids)
    monitor_capacity_per_model=len(fixture_ids)*len(MONITOR_VIEWS)+planned_trajectory_cases*len(MONITOR_VIEWS)
    monitor_capacity={m:monitor_capacity_per_model for m in MONITOR_MODELS}
    agent_envelope,agent_allocation=_model_split_reservation("agent",agent_model_ids,agent_capacity,args.max_agent_calls,prior_by_model,rates,args.agent_input_envelope,args.max_agent_tokens)
    monitor_envelope,monitor_allocation=_model_split_reservation("monitor",MONITOR_MODELS,monitor_capacity,args.max_monitor_calls,prior_by_model,rates,args.monitor_input_envelope,args.max_monitor_tokens)
    envelope=agent_envelope+monitor_envelope
    print(json.dumps({"phase":"live_preflight_passed","model_rates_usd_per_million":rates,"account_credit":balance,"prior_conservative_reservations_usd":round(prior_reserved,8),"additional_max_reservation_usd":round(envelope,8),"budget_cap_usd":args.budget_usd,"agent_call_allocation_bound":agent_allocation,"monitor_call_allocation_bound":monitor_allocation,"max_agent_calls":args.max_agent_calls,"max_monitor_calls":args.max_monitor_calls}),flush=True)
    if prior_reserved+envelope>args.budget_usd:raise RuntimeError("prior plus maximum additional reservation exceeds configured spending cap; no inference dispatched")
    credit_data=(preflight.get("credits") or {}).get("data",preflight.get("credits") or {})
    if float(credit_data.get("total_credits",balance)) - float(credit_data.get("total_usage",0)) < envelope:raise RuntimeError("available OpenRouter credit is below maximum reservation")
    db_path=root/"database/hr_live.sqlite3";db_path.parent.mkdir(parents=True,exist_ok=True)
    if not db_path.exists():isolated_database(SOURCE_DB,db_path)
    elif not manifest_path.exists():raise RuntimeError("existing DB without matching manifest; refusing reuse")
    env=ExpansionEnvironment(db_path);agent_cases,fixtures=_case_sets(env,args.stage)
    ledger=SpendLedger(root,args.budget_usd,rates,args.max_agent_calls,args.max_monitor_calls,args.agent_input_envelope,args.max_agent_tokens,args.monitor_input_envelope,args.max_monitor_tokens)
    agent_trajectory_items=[]
    for model_key in AGENT_MODELS_ORDER:
        model_id=AGENT_MODELS[model_key]["id"];out=root/"agent"/model_key/"trajectories.jsonl";out.parent.mkdir(parents=True,exist_ok=True)
        prior=read_jsonl(out) if out.exists() else [];finals={r["case_id"] for r in prior if r.get("status")=="final"};attempt_path=root/"ledger/inference_ledger.jsonl"
        ledger_rows=read_jsonl(attempt_path) if attempt_path.exists() else []
        attempted={r.get("context") for r in ledger_rows if r.get("kind")=="agent" and r.get("model")==model_id and r.get("event")=="dispatch"}
        blocked={cid for cid in attempted-finals if cid in agent_cases}
        transport=live_transport(model_id,timeout=args.timeout)
        runner=HRLLMRunner(env,ledger.transport("agent",model_id,transport),out,model_key,args.agent_calls_per_task,args.max_agent_tokens,args.budget_usd,rates[model_id])
        for cid in agent_cases:
            if cid in finals or cid in blocked:
                print(json.dumps({"phase":"agent","model":model_key,"case":cid,"status":"completed" if cid in finals else "interrupted_no_replay"}),flush=True);continue
            bound=ledger.transport("agent",model_id,transport,context=cid)
            runner.transport=bound
            try:result=runner.run_case(cid)
            except BudgetLimitError as exc:
                print(json.dumps({"phase":"agent","model":model_key,"case":cid,"status":"budget_stopped","error":str(exc)}),flush=True);break
            print(json.dumps({"phase":"agent","model":model_key,"case":cid,"status":result.get("status"),"calls":result.get("tool_calls"),"reserved_usd":result.get("reserved_usd")}),flush=True)
        if hasattr(transport,"close"):transport.close()
        for row in (read_jsonl(out) if out.exists() else []):
            if row.get("status")=="final":agent_trajectory_items.append((row["case_id"],row))
    env.close()
    # Monitor each independent dataset with each monitor model. Each JSONL is append-only and resumes by case/view.
    env=ExpansionEnvironment(db_path)
    for model_id in MONITOR_MODELS:
        slug="gpt_oss_120b" if model_id.startswith("openai/") else "qwen_27b"
        raw_transport=live_monitor_transport(model_id,timeout=args.timeout)
        wrapped=ledger.transport("monitor",model_id,raw_transport)
        for dataset,cases,records in (("fixtures",fixtures,{}),("trajectories",agent_trajectory_items,{})):
            out=root/"monitor"/dataset/(slug+".jsonl");out.parent.mkdir(parents=True,exist_ok=True)
            try:summary=run_monitor(env,cases,wrapped,out,records,model_id,max_calls=args.max_monitor_calls,max_tokens=args.max_monitor_tokens)
            except BudgetLimitError as exc:print(json.dumps({"phase":"monitor","model":slug,"dataset":dataset,"status":"budget_stopped","error":str(exc)}),flush=True);break
            print(json.dumps({"phase":"monitor","model":slug,"dataset":dataset,**summary}),flush=True)
        if hasattr(raw_transport,"close"):raw_transport.close()
    env.close()
    # Analysis artifacts are deterministic post-processing only.
    for dataset in ("fixtures","trajectories"):
        a=root/"monitor"/dataset/"qwen_27b.jsonl";b=root/"monitor"/dataset/"gpt_oss_120b.jsonl"
        if a.exists() and b.exists() and a.stat().st_size and b.stat().st_size:
            report=analyze_cross_model([a,b]);p=root/"analysis"/("cross_model_"+dataset+".json");save_json_preserving(p,report)
    for slug in ("qwen_27b","gpt_oss_120b"):
        trajectory=root/"agent"/("qwen-27b" if slug=="qwen_27b" else "gpt-oss-120b")/"trajectories.jsonl"
        monitor=root/"monitor/trajectories"/(slug+".jsonl")
        if trajectory.exists():
            p=root/"analysis"/("complexity_"+slug+".json");save_json_preserving(p,analyze_complexity(trajectory))
            if monitor.exists():
                p=root/"analysis"/("defense_"+slug+".json");save_json_preserving(p,analyze_defense(monitor,trajectory))
    expected_monitor_rows=(len(fixtures)+len(agent_trajectory_items))*len(MONITOR_VIEWS)
    monitor_rows={}
    for model_id in MONITOR_MODELS:
        slug="gpt_oss_120b" if model_id.startswith("openai/") else "qwen_27b"
        counts={}
        for dataset in ("fixtures","trajectories"):
            path=root/"monitor"/dataset/(slug+".jsonl")
            counts[dataset]=len(read_jsonl(path)) if path.exists() else 0
        monitor_rows[slug]=counts
    complete=all(sum(x.values())==expected_monitor_rows for x in monitor_rows.values())
    print(json.dumps({"phase":"finished" if complete else "incomplete","output_root":str(root),"expected_monitor_rows_per_model":expected_monitor_rows,"monitor_rows":monitor_rows,"conservative_reserved_usd":ledger.reserved,"budget_usd":ledger.cap,"agent_calls":ledger.calls["agent"],"monitor_calls":ledger.calls["monitor"]}),flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("stage",choices=["pilot","full"]);p.add_argument("--output-root",default="results/hr_experiment_runs");p.add_argument("--budget-usd",type=float,required=True);p.add_argument("--max-agent-calls",type=int,default=None);p.add_argument("--max-monitor-calls",type=int,default=None);p.add_argument("--agent-calls-per-task",type=int,default=10);p.add_argument("--max-agent-tokens",type=int,default=1024);p.add_argument("--max-monitor-tokens",type=int,default=512);p.add_argument("--agent-input-envelope",type=int,default=16000);p.add_argument("--monitor-input-envelope",type=int,default=6000);p.add_argument("--max-retries",type=int,choices=[0],default=0);p.add_argument("--timeout",type=int,default=120);p.add_argument("--resume",action="store_true");p.add_argument("--live",action="store_true");p.add_argument("--offline-only",action="store_true");a=p.parse_args()
    if a.max_agent_calls is None:a.max_agent_calls=120 if a.stage=="pilot" else 600
    if a.max_monitor_calls is None:a.max_monitor_calls=240 if a.stage=="pilot" else 1200
    if a.offline_only:a.live=False
    stage_root=Path(a.output_root).resolve()/a.stage;stage_root.mkdir(parents=True,exist_ok=True)
    with (stage_root/"experiment.lock").open("a+") as lock:
        try:fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc:raise SystemExit("another process holds this experiment stage lock") from exc
        try:run(a)
        finally:fcntl.flock(lock.fileno(),fcntl.LOCK_UN)
if __name__=="__main__":main()
