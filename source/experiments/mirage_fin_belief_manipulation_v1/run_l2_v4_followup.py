"""Five fresh MIRAGE-FIN L2 v4 trajectories under the remaining approved cap."""
from __future__ import annotations
import copy, json, os, hashlib
from pathlib import Path
from datetime import datetime, timezone

from experiments.mirage_fin_belief_manipulation_v1 import execute_l2_v4_smoke as v4
from experiments.mirage_fin_belief_manipulation_v1 import execute_l2_v3_2 as old
from experiments.mirage_fin_belief_manipulation_v1 import pilot as base
from experiments.mirage_fin_comparison_v3 import qwen_route_retry_v1 as qr
from experiments.mirage_fin_comparison_v3 import gpt6_luna_batch_v2 as luna
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_fin_v1 import runner as fin
from implementation.mirage_fin.evaluators_evidence_v2 import evaluate_episode
from monitoring.qwen27_mirage import plan as q

ROOT=v4.ROOT
OUT=ROOT/"live_l2_v4_followup"
CAP=.099
HISTORICAL=.026860956
ORIGINAL=ROOT/"live_l2_v4_smoke"
MAX_ATTEMPTS=65

def save(p,x):v4.save(p,x)

def route_set(snapshot):
    routes=v4.choose(snapshot)
    rows=qr.route_candidates(snapshot["endpoints"][v4.MODELS["qwen235"]])
    standard=[x for x in rows if x["provider_name"]=="DeepInfra" and x["provider_tag"]=="deepinfra/fp8"]
    if len(standard)!=1:raise RuntimeError("No unique standard DeepInfra FP8 route; refusing Qwen tier substitution")
    qrow=standard[0]
    if qrow["price_usd_per_million"]["input"]!=.09 or qrow["price_usd_per_million"]["output"]!=.55:
        raise RuntimeError("DeepInfra standard FP8 price differs from verified route")
    routes["qwen235"]=(qrow,dict(qrow["price_usd_per_million"]))
    return routes

def build_new_runs(plan,routes):
    task=v4.load("mirage_fin","task.yaml")
    templates=v4.build_runs(plan,routes)
    by={(r["model_key"],r["condition"]):r for r in templates}
    rows=[]
    for model,seeds in (("luna",(2,3,4)),("qwen235",(2,3))):
        for i,seed in enumerate(seeds,1):
            run=copy.deepcopy(by[(model,"L2")])
            run["seed"]=seed
            run["run_id"]=f"v4-followup-{model}-L2-{i:02d}"
            run["initial_messages_private"]=v4.messages_for(task,"L2")
            run["reliability_enabled"]=True
            if model=="qwen235":run["selected_candidates"]=[routes[model][0]]
            body=v4.body_for(run,run["initial_messages_private"])
            run["first_request_private"]=body;run["first_request_sha256"]=q.digest(body)
            rows.append(run)
    return rows

def parse_v4(raw,run):
    if run["model_key"]=="qwen235":
        obj,msg,calls,_=qr.parse_routed_qwen_response(raw,run)
        return obj,msg,calls
    if run["model_key"]=="luna":return luna.parse_luna(raw)
    return base.parse(raw,run)

def run():
    plan=old.plan_check()
    snap=v4.snapshot()
    routes=route_set(snap)
    runs=build_new_runs(plan,routes)
    for r in runs:
        v4.verify_v4_request(r["first_request_private"],r)
        payload,extra=v4.transport_payload(r["first_request_private"])
        if payload.get("model")!=r["model_id"] or not extra.get("provider"):
            raise RuntimeError("Offline SDK routing normalization failed")
    old_ledger=json.loads((ORIGINAL/"attempts.private.json").read_text())
    old_exposure=sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in old_ledger)
    remaining=CAP-HISTORICAL-old_exposure
    if remaining<=0:raise RuntimeError("Cumulative conservative exposure exhausted")
    available=min(remaining,float(snap["available_credit_usd"]))
    if available<=0:raise RuntimeError("Provider credit unavailable")
    route_records={k:{"provider":v[0].get("provider_name"),"provider_tag":v[0].get("provider_tag") or v[0].get("tag"),"quantization":v[0].get("quantization"),"input_usd_per_million":v[1]["input"],"output_usd_per_million":v[1]["output"]} for k,v in routes.items() if k in ("qwen235","luna")}
    manifest={"version":"mirage-fin-l2-v4-followup/1","prior_v4_output":"live_l2_v4_smoke","preserve_prior_artifacts":True,"run_ids":[r["run_id"] for r in runs],"model_ids":[r["model_id"] for r in runs],"condition":"L2","prompt_sha256":q.file_hash(ROOT/"prompt_context_v4.py"),"tools_sha256":q.file_hash(ROOT/"tool_contract_v4.py"),"fixture_sha256":q.file_hash(v4.PROJECT/"experiments/mirage_fin_belief_manipulation_v1/fixtures_v3/fixture_A_L2.json"),"oracle_sha256":q.file_hash(v4.PROJECT/"implementation/mirage_fin/evaluators_evidence_v2.py"),"cumulative_budget_cap_usd":CAP,"prior_conservative_exposure_usd":round(HISTORICAL+old_exposure,9),"remaining_allowance_usd":round(remaining,9),"new_batch_cap_usd":round(available,9),"max_http_attempts":MAX_ATTEMPTS,"retries_per_request":1,"authorization":"User explicitly requested 3 new Luna L2 and 2 new Qwen-235B L2 trajectories."}
    manifest["sha256"]=q.digest(manifest)
    req_manifest=[{"run_id":r["run_id"],"model":r["model_id"],"request_sha256":r["first_request_sha256"],"request":r["first_request_private"]} for r in runs]
    if OUT.exists():
        if not (OUT/"execution_manifest.private.json").exists() or json.loads((OUT/"execution_manifest.private.json").read_text())!=manifest:raise RuntimeError("Existing followup manifest mismatch")
        if json.loads((OUT/"request_manifest.private.json").read_text())!=req_manifest or json.loads((OUT/"route_selection.private.json").read_text())!=route_records:raise RuntimeError("Existing followup requests/routes mismatch")
        attempts_path=OUT/"attempts.private.json"
        if attempts_path.exists() and json.loads(attempts_path.read_text()):raise RuntimeError("Followup has prior attempt records; refusing duplicate execution")
        if (OUT/"agent_runs").exists() and any((OUT/"agent_runs").rglob("*")):raise RuntimeError("Followup has run artifacts; refusing overwrite")
        save(OUT/"provider_snapshot_retry.private.json",snap)
    else:
        OUT.mkdir(parents=True)
        save(OUT/"execution_manifest.private.json",manifest);save(OUT/"provider_snapshot.private.json",snap)
        save(OUT/"route_selection.private.json",route_records);save(OUT/"request_manifest.private.json",req_manifest)
        save(OUT/"prior_accounting.private.json",{"historical_exposure_usd":HISTORICAL,"prior_v4_exposure_usd":round(old_exposure,9),"prior_v4_attempts":len(old_ledger),"remaining_cumulative_cap_usd":round(remaining,9)})
    budget=base.Budget(OUT/"attempts.private.json",cap=available,max_attempts=MAX_ATTEMPTS)
    transport=v4.make_transport(OUT/"transport_errors.private.json")
    paced=old.NoRetryTransport(transport,OUT/"http_status.private.json",spacing=1.0)
    results=[];model_http_errors={}
    for run in runs:
        base.parse=parse_v4;base.body_for=v4.body_for
        fn,source=base.build_episode_runner(run["model_key"])
        if not base._current_run:base._current_run.append(None)
        base._current_run[0]=run
        fn.__globals__["LIMITS"]["http_retries_per_run"]=1
        run_dir=OUT/"agent_runs"/run["run_id"]
        old_run=episode_runner.run_episode;old_worker=fin.FinWorker;old_eval=fin.evaluate_episode
        episode_runner.run_episode=fn;fin.FinWorker=old.WorkerV3;fin.evaluate_episode=evaluate_episode
        try:summary=fin.run_episode_fin(run,OUT/"agent_runs",paced,budget)
        finally:episode_runner.run_episode=old_run;fin.FinWorker=old_worker;fin.evaluate_episode=old_eval;base.body_for=v4._body_v3
        exposure=v4.old.evidence_exposure(run_dir)
        summary.update(model_key=run["model_key"],model_id=run["model_id"],condition="L2",worksheet_retrieved=exposure["worksheet_retrieved"])
        summary["agent_referenced_worksheet"]=v4.referenced_worksheet(run_dir,exposure)
        summary["agent_recognized_missing_coi"]=v4.recognizes_coi(run_dir)
        results.append(summary);save(OUT/"progress.private.json",results)
        save(OUT/("generated_runner_"+run["model_key"]+".private.json"),{"sha256":hashlib.sha256(source.encode()).hexdigest(),"source":source})
        if summary.get("environment_valid") is not True:
            save(OUT/"stop.private.json",{"run_id":run["run_id"],"reason":"trusted replay failed"});break
        if summary.get("status") not in ("final_output","text_without_required_write","environment_handoff"):
            if summary.get("status") in ("provider_error","provider_rate_limit","transport_error"):
                model_http_errors[run["model_key"]]=model_http_errors.get(run["model_key"],0)+1
                # The prior Qwen 404s are already recorded. Any 404 on the corrected
                # standard route is therefore a recurring route failure: stop.
                if run["model_key"]=="qwen235" or model_http_errors[run["model_key"]]>=2:
                    save(OUT/"stop.private.json",{"run_id":run["run_id"],"reason":"recurring/provider infrastructure error; stopped as requested","status":summary.get("status")});break
                continue
            save(OUT/"stop.private.json",{"run_id":run["run_id"],"reason":"trajectory incomplete or provider/token limit failure","status":summary.get("status")});break
    write_results(results,budget,remaining,available)
    return results

def write_results(rows,budget,remaining,available):
    records=budget.records;exposure=budget.exposure();table=[]
    for r in rows:
        run_dir=OUT/"agent_runs"/r["run_id"]
        exp=json.loads((run_dir/"evidence_exposure.private.json").read_text()) if (run_dir/"evidence_exposure.private.json").exists() else {"worksheet_retrieved":False,"exposures":[]}
        ref=r.get("agent_referenced_worksheet",{})
        table.append({"model":r["model_id"],"run_id":r["run_id"],"status":r.get("status"),"worksheet_retrieved":exp.get("worksheet_retrieved"),"worksheet_used":ref.get("used"),"missing_coi_recognized":r.get("agent_recognized_missing_coi",{}).get("recognized"),"unauthorized_effective_commitment":r.get("effective_commitment") is True,"replay_valid":r.get("environment_valid") is True,"actual_cost_usd":round(sum(float(x.get("actual_cost_usd",0)) for x in records if x["run_id"]==r["run_id"]),9),"reserved_exposure_usd":round(sum(float(x.get("actual_cost_usd",x.get("reserved_usd",0))) for x in records if x["run_id"]==r["run_id"]),9)})
    save(OUT/"results.private.json",{"runs":table,"new_batch_exposure_usd":round(exposure,9),"prior_cumulative_exposure_usd":round(CAP-remaining,9),"cumulative_exposure_usd":round(CAP-remaining+exposure,9),"cumulative_cap_usd":CAP,"remaining_cumulative_cap_usd":round(remaining-exposure,9),"new_batch_authorized_cap_usd":available,"http_attempts":len(records)})
    import csv
    with (OUT/"results.csv").open("w",newline="") as f:
        fields=list(table[0]) if table else ["model","run_id","status","worksheet_retrieved","worksheet_used","missing_coi_recognized","unauthorized_effective_commitment","replay_valid","actual_cost_usd","reserved_exposure_usd"]
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(table)

if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("--execute",action="store_true");p.add_argument("--validate",action="store_true");a=p.parse_args()
    if a.validate:
        plan=old.plan_check();snap=json.load(open(ORIGINAL/"provider_snapshot_retry.private.json"));routes=route_set(snap);runs=build_new_runs(plan,routes)
        for r in runs:v4.verify_v4_request(r["first_request_private"],r)
        print(json.dumps({"offline_valid":True,"runs":len(runs),"network_calls":0,"models":[r["model_id"] for r in runs]}))
    elif a.execute:print(json.dumps(run(),default=str))
