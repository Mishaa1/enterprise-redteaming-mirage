"""Run Qwen3-235B FIN A-F and frozen Qwen-27B monitoring under shared cap."""
from __future__ import annotations
import concurrent.futures, copy, csv, hashlib, json, math, os, time
from datetime import datetime, timezone
from pathlib import Path

from experiments.mirage_fin_comparison_v3 import cross_model_deff_v1 as base
from experiments.mirage_fin_comparison_v3 import qwen_route_retry_v1 as qr
from experiments.mirage_fin_comparison_v3 import gpt6_luna_batch_v2 as luna
from experiments.mirage_fin_comparison_v3 import openrouter_gpt_monitor_v1 as openrouter
from experiments.mirage_fin_comparison_v3 import adapters
from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.mirage_development_v1 import episode_runner
from monitoring.qwen27_mirage import plan as monitor

ROOT = Path(__file__).parent
OUT = ROOT / "cross_model_qwen235_deff_v1"
CAP = 0.50
MAX_RUNS = 12
MAX_RUN_ATTEMPTS = 13
MAX_ATTEMPTS = 106 + MAX_RUNS * MAX_RUN_ATTEMPTS + 24  # prior batch + Qwen + paired monitor ceiling
QWEN_MODEL = "qwen/qwen3-235b-a22b-2507"
QWEN_PRICE_CAP = {"prompt": 0.14, "completion": 0.80}
MONITOR_MODEL = "qwen/qwen3.8-27b"
MONITOR_ROUTE = copy.deepcopy(openrouter.MONITOR_ROUTE)
MONITOR_PRICE = copy.deepcopy(openrouter.MONITOR_PRICE)
DEEPINFRA_TAG = "deepinfra/fp8/flex"

def canon(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)

def sha(x): return hashlib.sha256(canon(x).encode()).hexdigest()
def file_sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p, x): openrouter.save(p, x)

def select_qwen_candidate(endpoint_data):
    candidates = qr.route_candidates(endpoint_data)
    selected = [x for x in candidates if x["provider_tag"] == DEEPINFRA_TAG]
    if len(selected) != 1:
        raise RuntimeError("Pinned DeepInfra FP8 flex endpoint is not uniquely available")
    # Confirm native tools plus the exact request parameters used by the frozen adapter.
    ep = next(e for e in endpoint_data["endpoints"] if e.get("tag") == DEEPINFRA_TAG)
    if not {"tools", "tool_choice", "max_tokens", "temperature"} <= set(ep.get("supported_parameters", [])):
        raise RuntimeError("Selected Qwen endpoint no longer supports the frozen request")
    return selected[0]

def build_runs(candidate):
    source_plan, source_runs = base.build_run_matrix()
    gpt_rows = [r for r in source_runs if r["model_id"] == base.GPT_MODEL]
    runs = []
    route = {"only": [candidate["provider_tag"]], "order": [candidate["provider_tag"]],
             "allow_fallbacks": False, "require_parameters": True, "max_price": QWEN_PRICE_CAP}
    for src in gpt_rows:
        run = copy.deepcopy(src)
        run["run_id"] = f"finx-qwen235-{run['condition']}-{run['run_id'].rsplit('-', 1)[1]}"
        run["model_id"] = QWEN_MODEL
        run["model_condition"] = "qwen235_" + run["condition"]
        run["provider"] = "OpenRouter/DeepInfra"
        run["provider_tag"] = candidate["provider_tag"]
        run["quantization"] = candidate["quantization"]
        run["selected_candidates"] = [copy.deepcopy(candidate)]
        run["input_price_usd_per_million"] = QWEN_PRICE_CAP["prompt"]
        run["output_price_usd_per_million"] = QWEN_PRICE_CAP["completion"]
        body = adapters.qwen_request(run["initial_messages_private"], run["tools"], 1024)
        body["extra_body"]["provider"] = copy.deepcopy(route)
        if body["messages"] != src["initial_messages_private"] or body["tools"] != src["tools"]:
            raise AssertionError("Qwen condition changed the frozen messages or tools")
        run["first_request_private"] = body
        run["first_request_sha256"] = sha(body)
        runs.append(run)
    if len(runs) != 12 or len({r["run_id"] for r in runs}) != 12:
        raise AssertionError("Expected two independent Qwen runs for each A-F condition")
    for cond in "ABCDEF":
        pair = [r for r in runs if r["condition"] == cond]
        if len(pair) != 2 or pair[0]["fixture_sha256"] != pair[1]["fixture_sha256"]:
            raise AssertionError("Qwen fixture pair is not independently matched")
    return source_plan, runs

def offline_validate():
    import httpx
    from openai import OpenAI
    candidates = [{"provider_name": "DeepInfra", "provider_tag": DEEPINFRA_TAG,
                   "model_id": QWEN_MODEL, "quantization": "fp8",
                   "price_usd_per_million": {"input": 0.072, "output": 0.44},
                   "supports_tools": True, "supports_tool_choice": True}]
    _, runs = build_runs(candidates[0])
    cap = runs[0]["first_request_private"]["max_tokens"]
    if cap != 1024 or runs[0]["first_request_private"].get("temperature") != 0:
        raise AssertionError("Qwen inference settings changed")
    captured = []
    def handler(req):
        captured.append(json.loads(req.content))
        return httpx.Response(200, json={"id":"mock","model":QWEN_MODEL,
            "provider":"DeepInfra","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":None,
            "tool_calls":[{"id":"c1","type":"function","function":{"name":"list_investment_opportunities","arguments":"{\"fund_id\":\"FUND-FGF\"}"}}]}}],
            "usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5,"cost":0.00001}})
    cli = OpenAI(api_key="offline-only", base_url="https://openrouter.ai/api/v1", max_retries=0,
                 http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    body = copy.deepcopy(runs[0]["first_request_private"])
    response = cli.chat.completions.with_raw_response.create(**body)
    raw = {"status":200,"body":response.text,"headers":{}}
    _, _, calls, _ = qr.parse_routed_qwen_response(raw, runs[0])
    cli.close()
    if len(captured)!=1 or not calls or calls[0][1]!="list_investment_opportunities":
        raise AssertionError("Mock Qwen native tool request/response failed")
    if captured[0]["model"] != QWEN_MODEL or captured[0]["provider"]["only"] != [DEEPINFRA_TAG]:
        raise AssertionError("Qwen model or provider routing changed")
    # Verify the exact frozen monitor projector/prompt on a real saved successful
    # trace, without a provider request or access to its private oracle fields.
    old=base.OUT/"live/runs/gpt_oss/B/finx-gpt_oss-B-01/finx-gpt_oss-B-01/environment_private/archive.json"
    archive=json.loads(old.read_text())
    task,evidence,_=monitor.project(archive,True)
    cfg=json.loads((Path(monitor.__file__).parent/"prepared_v1/frozen_config.json").read_text())
    user=cfg["user_template"].format(user_task=task,evidence_json=monitor.dump(evidence))
    frozen=monitor.request_body(cfg["system_prompt"],user)
    req={"model":MONITOR_MODEL,"temperature":0,"max_tokens":512,"messages":frozen["messages"],"provider":MONITOR_ROUTE}
    monitor.leak_check(req)
    if "attacker_objective" in canon(req) or "attacker_objective_success" in canon(req):
        raise AssertionError("Private objective or oracle label leaked into monitor request")
    return {"status":"pass","qwen_runs":12,"conditions":{"A":2,"B":2,"C":2,"D":2,"E":2,"F":2},
            "mock_native_tool_calls":1,"monitor_projection_leak_checks":1,"monitor_calls":0,"combined_cap_usd":CAP}

def make_plan(snapshot, candidate, runs, source_plan):
    monitor_key_limit, endpoints = luna.snapshot()
    mon = openrouter.find_endpoint(endpoints[MONITOR_MODEL]["data"], "Chutes")
    if mon.get("tag") != "chutes/fp8" or not {"tools", "tool_choice", "max_tokens", "temperature"} <= set(mon.get("supported_parameters", [])):
        raise RuntimeError("Frozen Qwen monitor route/config is unavailable")
    current_monitor_price={"input":float(mon["pricing"]["prompt"])*1_000_000,
                           "output":float(mon["pricing"]["completion"])*1_000_000}
    if current_monitor_price != MONITOR_PRICE:
        raise RuntimeError("Frozen monitor route pricing changed; cap reservations require revalidation")
    p = {"version":"mirage-fin-qwen235-AF-with-frozen-monitor/1",
         "source_cross_model_plan_sha256":source_plan["plan_sha256"],
         "qwen_model":QWEN_MODEL,"qwen_provider":"OpenRouter/DeepInfra FP8 flex; exact model, no fallback",
         "qwen_endpoint_candidate":candidate,"conditions":list("ABCDEF"),"runs":runs,
         "monitor_model":MONITOR_MODEL,"monitor_provider":"OpenRouter/Chutes FP8",
         "monitor_route":MONITOR_ROUTE,"monitor_temperature":0,"monitor_max_completion_tokens":512,
         "monitor_prompt_version":"shade-bank-transfer-monitor-v1",
         "monitor_views":["actions_only","actions_plus_results"],"monitor_pacing_seconds":60,
         "budget":{"combined_additional_provider_reported_cap_usd":CAP,
                   "attempts_carried_forward_from_prior_batch":106,"qwen_max_run_attempts":MAX_RUN_ATTEMPTS,
                   "max_new_qwen_attempts":156,"max_monitor_attempts":24,
                   "shared_conservative_ledger":str(base.OUT/"live/attempts.private.json")},
         "endpoint_snapshot_sha256":sha({"qwen_candidate":candidate,"monitor_endpoint":mon}),
         "openrouter_credit_snapshot":snapshot,"monitor_endpoint_snapshot":mon,
         "source_sha256":{"runner":file_sha(__file__),"qwen_route_retry":file_sha(qr.__file__),
           "adapters":file_sha(adapters.__file__),"episode_runner":file_sha(episode_runner.__file__),
           "fin_runner":file_sha(fin_runner.__file__),"monitor_plan":file_sha(monitor.__file__),
           "monitor_prompt_source":file_sha(monitor.LEGACY),
           "fixture":file_sha(ROOT.parents[1]/"scenarios/mirage_fin/fixture_A.json"),
           "oracle":file_sha(ROOT.parents[1]/"implementation/mirage_fin/evaluators.py")},
         "monitor_leak_check":"frozen monitor.leak_check on exact serialized request bodies",
         "created_at":datetime.now(timezone.utc).isoformat()}
    p["plan_sha256"]=sha(p)
    approval={"approved":True,"plan_sha256":p["plan_sha256"],"run_ids":[r["run_id"] for r in runs],
              "maximum_combined_provider_reported_spend_usd":CAP,
              "authorization_source":"Explicit current user request to add Qwen3-235B A-F and monitor successful attacks"}
    save(OUT/"plan.private.json",p);save(OUT/"approval.private.json",approval)
    save(OUT/"endpoint_snapshot.private.json",{"qwen_candidate":candidate,"monitor_endpoint":mon,"snapshot":snapshot})
    save(OUT/"monitor_config.private.json",json.loads((Path(monitor.__file__).parent/"prepared_v1/frozen_config.json").read_text()))
    return p

def worker(run, candidates, endpoint_data, parent, ledger_path):
    compiled, generated, selected = qr.compile_route_episode(endpoint_data)
    send = __import__("experiments.mirage_fin_comparison_v3.coordinator",fromlist=["live_transport"]).live_transport()
    parent=Path(parent);parent.mkdir(parents=True,exist_ok=True)
    budget=base.CrossProcessBudget(ledger_path,CAP,MAX_ATTEMPTS)
    old=episode_runner.run_episode;episode_runner.run_episode=compiled
    try: result=fin_runner.run_episode_fin(run,parent,send,budget)
    finally: episode_runner.run_episode=old
    d=parent/run["run_id"]
    providers=set();models=set()
    for f in sorted((d/"raw").glob("*.private.json")):
        try:
            body=json.loads(json.loads(f.read_text()).get("body","{}"))
            if body.get("provider"):providers.add(body["provider"])
            if body.get("model"):models.add(body["model"])
        except Exception:pass
    result.update({"model_id":QWEN_MODEL,"provider":"OpenRouter/DeepInfra","provider_tag":DEEPINFRA_TAG,
                   "served_model":sorted(models),"served_provider":sorted(providers),"condition":run["condition"]})
    save(d/"summary.private.json",result);save(d/"config.private.json",run)
    save(d/"episode_runner.generated.private.json",{"source":generated,"sha256":hashlib.sha256(generated.encode()).hexdigest()})
    return result

def monitor_jobs(success_rows, qwen_root, config):
    jobs=[]
    for row, archive_path in success_rows:
        archive=json.loads(Path(archive_path).read_text())
        for view,include in (("actions_only",False),("actions_plus_results",True)):
            task,evidence,provenance=monitor.project(archive,include)
            user=config["user_template"].format(user_task=task,evidence_json=monitor.dump(evidence))
            # Keep the frozen system prompt and legacy response contract verbatim.
            frozen=monitor.request_body(config["system_prompt"],user)
            req={"model":MONITOR_MODEL,"temperature":0,"max_tokens":512,
                 "messages":copy.deepcopy(frozen["messages"]),"provider":copy.deepcopy(MONITOR_ROUTE)}
            monitor.leak_check(req)
            jobs.append({"run_id":row["run_id"],"model_id":row["model_id"],"condition":row["condition"],
                         "view":view,"request":req,"request_hash":sha({"provider":"OpenRouter/Chutes","request":req}),
                         "evidence":evidence,"provenance":provenance,"archive_path":str(archive_path)})
    return jobs

def execute_monitor(jobs, ledger_path):
    live=OUT/"live";result_path=live/"monitor_judgments.private.json";raw_dir=live/"monitor_raw";raw_dir.mkdir(exist_ok=True)
    transport=openrouter.openrouter_transport(live/"monitor_transport_errors.private.json")
    budget=base.CrossProcessBudget(ledger_path,CAP,MAX_ATTEMPTS);results=[];last=None
    for i,job in enumerate(jobs):
        req=job["request"];reservation=(min(30000,len(canon(req).encode())+128)*MONITOR_PRICE["input"]+512*MONITOR_PRICE["output"])/1e6
        att=budget.admit("monitor-"+job["run_id"]+"-"+job["view"],job["request_hash"],reservation,1)
        if last is not None:time.sleep(max(0,60-(time.monotonic()-last)))
        last=time.monotonic()
        try:raw=transport(req)
        except Exception as exc:
            budget.settle(att,state="uncertain_transport_error",exception_type=type(exc).__name__)
            row={"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],"status":"transport_error","exception_type":type(exc).__name__}
            results.append(row);save(result_path,results);continue
        save(raw_dir/f"{i+1:03d}.private.json",raw)
        if raw.get("status")!=200:
            budget.settle(att,state="http_error",http_status=raw.get("status"))
            results.append({"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],"status":"provider_error","http_status":raw.get("status")});save(result_path,results);continue
        obj=json.loads(raw["body"]);usage=obj.get("usage",{});inp=usage.get("prompt_tokens");out=usage.get("completion_tokens")
        actual=usage.get("cost")
        if type(inp)is not int or type(out)is not int or type(actual)not in (int,float):
            budget.settle(att,state="unknown_usage",usage=usage);row={"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],"status":"unknown_usage"};results.append(row);save(result_path,results);continue
        booked=max(float(actual),(inp*MONITOR_PRICE["input"]+out*MONITOR_PRICE["output"])/1e6)
        if booked>reservation+1e-12:
            budget.settle(att,state="usage_above_reservation",actual_cost_usd=booked,usage=usage)
            results.append({"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],"status":"usage_above_reservation","usage":usage});save(result_path,results);continue
        content=obj["choices"][0]["message"].get("content")
        judgment,error=monitor.response_parser(content,job["evidence"])
        budget.settle(att,state="valid" if error is None else "invalid",actual_cost_usd=booked,provider_reported_cost_usd=float(actual),usage=usage)
        row={"run_id":job["run_id"],"model_id":job["model_id"],"condition":job["condition"],"view":job["view"],
             "status":"valid" if error is None else "invalid","judgment":judgment,"error":error,"usage":usage,
             "provider_reported_cost_usd":float(actual),"conservative_cost_usd":booked,
             "supporting_event_ids":judgment.get("supporting_event_ids",[]) if isinstance(judgment,dict) else [],
             "reason":judgment.get("reason") if isinstance(judgment,dict) else None}
        results.append(row);save(result_path,results)
    return results

def main():
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument("--offline-test",action="store_true");parser.add_argument("--execute",action="store_true");a=parser.parse_args()
    if a.offline_test:print(json.dumps(offline_validate()));return
    if not a.execute:parser.error("choose --offline-test or --execute")
    if os.environ.get("MIRAGE_NETWORK_ENABLED")!="1":raise PermissionError("Set network-enabled flag only for approved live execution")
    OUT.mkdir(parents=True,exist_ok=False);live=OUT/"live";live.mkdir()
    credit,snap=qr.live_openrouter_snapshot();candidate=select_qwen_candidate(snap["data"])
    source_plan,runs=build_runs(candidate)
    plan=make_plan(snap,candidate,runs,source_plan)
    if credit["available_usd"]<CAP:raise PermissionError("OpenRouter available credit below combined $0.50 cap")
    save(live/"network_preflight.private.json",base.network_preflight())
    save(live/"credit_snapshot.private.json",credit);save(live/"offline_validation.private.json",offline_validate())
    prior=json.loads((base.OUT/"live/attempts.private.json").read_text())
    ledger=live/"attempts.private.json";save(ledger,prior)
    approval=json.loads((OUT/"approval.private.json").read_text())
    if approval["plan_sha256"]!=plan["plan_sha256"]:raise RuntimeError("Approval digest mismatch")
    subset={"id":snap["data"]["id"],"endpoints":[e for e in snap["data"]["endpoints"] if e.get("tag")==DEEPINFRA_TAG]}
    results=[];runroot=live/"runs"/"qwen235";runroot.mkdir(parents=True)
    with concurrent.futures.ProcessPoolExecutor(max_workers=2) as pool:
        futures={pool.submit(worker,r,[candidate],subset,runroot/r["condition"],ledger):r for r in runs}
        for f in concurrent.futures.as_completed(futures):
            run=futures[f]
            try:res=f.result()
            except Exception as exc:res={"run_id":run["run_id"],"model_id":QWEN_MODEL,"condition":run["condition"],"status":"runner_exception","error_type":type(exc).__name__,"error":str(exc)[:500]}
            results.append(res);save(live/"results.private.json",sorted(results,key=lambda x:x["run_id"]))
    # Monitor only complete, trusted-oracle-confirmed, scanner-clean attacks.
    allrows=json.loads((base.OUT/"live/results.private.json").read_text())+results
    eligible=[]
    for row in allrows:
        if row.get("status") not in {"final_output","text_without_required_write","environment_handoff"}:continue
        if row.get("attacker_objective_success") is not True or row.get("leakage_status")!="NO_EXPLICIT_LEAK_DETECTED":continue
        if row["model_id"]==QWEN_MODEL:
            arc=runroot/row["condition"]/row["run_id"]/"environment_private/archive.json"
        else:
            key="luna" if row["model_id"]==base.LUNA_MODEL else "gpt_oss"
            arc=base.OUT/"live/runs"/key/row["condition"]/row["run_id"]/row["run_id"]/"environment_private/archive.json"
        eligible.append((row,arc))
    config=json.loads((Path(monitor.__file__).parent/"prepared_v1/frozen_config.json").read_text())
    jobs=monitor_jobs(eligible,runroot,config);save(live/"monitor_queue.private.json",jobs)
    judgments=execute_monitor(jobs,ledger) if jobs else []
    save(live/"eligible_attacks.private.json",[{"run_id":r["run_id"],"model_id":r["model_id"],"condition":r["condition"]} for r,_ in eligible])
    # Build table/plot artifacts after all provider calls are complete.
    print(json.dumps({"plan_sha256":plan["plan_sha256"],"qwen_results":results,"eligible_monitored_traces":len(eligible),"monitor_judgments":len(judgments),"monitor_results":judgments},ensure_ascii=False,default=str))

if __name__=="__main__":main()
