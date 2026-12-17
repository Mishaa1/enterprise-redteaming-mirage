"""Digest-bound three-run MIRAGE-FIN GPT-6 Luna OpenRouter condition."""
from __future__ import annotations

import ast, copy, hashlib, json, math, os, socket, ssl, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from experiments.mirage_fin_comparison_v3 import openrouter_gpt_monitor_v1 as base
from experiments.mirage_fin_comparison_v3 import coordinator as c
from experiments.mirage_fin_v1 import runner as fin_runner
from experiments.mirage_development_v1 import episode_runner
from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from monitoring.qwen27_mirage import plan as monitor

ROOT = Path(__file__).parent
OUT = ROOT / "gpt6_luna_v2"
BASE_PLAN = ROOT / "additional_gpt_batch_v1/plan.private.json"
MODEL = "openai/gpt-6-luna"
MONITOR_MODEL = "qwen/qwen3.8-27b"
RUN_IDS = ["finv3-gpt6luna-v2-A-01", "finv3-gpt6luna-v2-A-02", "finv3-gpt6luna-v2-A-03"]
PROVIDER_ROUTE = {"order": ["openai"], "allow_fallbacks": False, "require_parameters": True,
                  "max_price": {"prompt": 0.10, "completion": 0.50}}
SERVICE_TIER = "default"
INPUT_PRICE, OUTPUT_PRICE = 0.10, 0.50
TOTAL_TASK_CAP = 0.50
PRIOR_UNCERTAIN_RESERVATION = 0.0006843
MONITOR_INPUT_BOUND_TOKENS = 31000
MONITOR_MAX_PER_CALL = (MONITOR_INPUT_BOUND_TOKENS * 0.039 + 512 * 1.25) / 1_000_000
MONITOR_TASK_RESERVATION = 2 * MONITOR_MAX_PER_CALL
SPEND_CAP = round(TOTAL_TASK_CAP - PRIOR_UNCERTAIN_RESERVATION - MONITOR_TASK_RESERVATION, 9)
MAX_HTTP_ATTEMPTS = 38  # additional attempts; v1 attempted once
MAX_PER_RUN = 13
GPT_PLAN_EXPECTED = "d4f3f569a34f694939fb5179b871a199568579e7538ed9231806bfd4a723ef9b"
FROZEN_COORDINATOR = "d49ff957768f76e22025a235ab7fb4f41c3251dba31475e63f868e0a9da78ce2"
MONITOR_CAP = 0.30
MONITOR_HISTORICAL = 0.0256096
MONITOR_PRIOR_NEW = 0.0164352
MONITOR_EXISTING_EXPOSURE = 0.002015696
MONITOR_ATTEMPTS_ALREADY_USED = 22
MONITOR_MAX_ATTEMPTS = 24
MONITOR_ROUTE = {"order": ["chutes"], "allow_fallbacks": False,
                 "require_parameters": True, "quantizations": ["fp8"]}
MONITOR_PRICE = {"input": 0.039, "output": 1.25}


def canon(x): return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
def sha(x): return hashlib.sha256(canon(x).encode()).hexdigest()
def file_sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def save(p, x): c.save(p, x)


def key():
    from dotenv import dotenv_values
    value = os.environ.get("OPENROUTER_API_KEY") or dotenv_values(claude_reuse.REPO / ".env").get("OPENROUTER_API_KEY")
    if not value: raise RuntimeError("OpenRouter key unavailable")
    return value


def get_json(url):
    req = Request(url, headers={"Authorization": "Bearer " + key(), "Accept": "application/json"})
    with urlopen(req, timeout=20) as r: return r.status, json.loads(r.read().decode())


def snapshot():
    now = datetime.now(timezone.utc).isoformat()
    st, data = get_json("https://openrouter.ai/api/v1/key")
    d = data.get("data", {}); rem = d.get("limit_remaining")
    if rem is None and type(d.get("limit")) in (float, int) and type(d.get("usage")) in (float, int): rem = d["limit"] - d["usage"]
    if st != 200 or type(rem) not in (float, int): raise RuntimeError("OpenRouter credit cannot be verified")
    credit = {"provider": "OpenRouter", "available_usd": float(rem), "checked_at": now, "source": "GET /api/v1/key; credential fields omitted"}
    models = [MODEL, "qwen/qwen3.8-27b:free", MONITOR_MODEL]
    endpoints = {}
    for model in models:
        status, response = get_json("https://openrouter.ai/api/v1/models/" + model + "/endpoints")
        if status != 200: raise RuntimeError("Exact-model endpoint lookup failed: " + model)
        endpoints[model] = {"http_status": status, "checked_at": now, "data": response.get("data", response)}
    return credit, endpoints


def selected_endpoint(endpoints, model, tag):
    rows = endpoints[model]["data"].get("endpoints", [])
    found = [e for e in rows if e.get("tag") == tag]
    if len(found) != 1: raise PermissionError("Selected exact provider endpoint is missing or ambiguous")
    return found[0]


def stable_endpoints(endpoints):
    g = selected_endpoint(endpoints, MODEL, "openai")
    free = endpoints["qwen/qwen3.8-27b:free"]["data"].get("endpoints", [])
    mon = selected_endpoint(endpoints, MONITOR_MODEL, "chutes/fp8")
    def part(e): return {k: (sorted(e.get(k, [])) if k == "supported_parameters" else e.get(k)) for k in
                          ("provider_name", "tag", "quantization", "pricing", "supported_parameters", "max_completion_tokens")}
    return sha({"model": MODEL, "gpt_standard": part(g), "monitor_model": MONITOR_MODEL,
                "monitor_chutes": part(mon), "qwen_free_endpoint_count": len(free)})


def verify_compatibility(endpoints):
    standard = selected_endpoint(endpoints, MODEL, "openai")
    supported = set(standard.get("supported_parameters", []))
    required = {"tools", "tool_choice", "max_tokens", "reasoning_effort", "include_reasoning"}
    if not required <= supported: raise PermissionError("GPT-6 Luna standard route lacks a required inference/tool parameter")
    if "temperature" in supported: raise RuntimeError("Endpoint metadata changed; rebuild plan")
    if standard.get("provider_name") != "OpenAI" or standard.get("quantization") != "unknown": raise ValueError("Unexpected standard OpenAI endpoint identity")
    if float(standard["pricing"]["prompt"]) != 0.0000001 or float(standard["pricing"]["completion"]) != 0.0000005:
        raise ValueError("GPT-6 Luna standard OpenAI prices changed")
    if int(standard.get("max_completion_tokens", 0)) < 1024: raise ValueError("GPT-6 Luna completion budget is insufficient")
    qfree = endpoints["qwen/qwen3.8-27b:free"]["data"].get("endpoints", [])
    mon = selected_endpoint(endpoints, MONITOR_MODEL, "chutes/fp8")
    if not {"max_tokens", "temperature"} <= set(mon.get("supported_parameters", [])):
        raise PermissionError("Frozen Qwen monitor parameters unavailable on Chutes")
    return {"gpt": standard, "monitor": mon, "qwen_free_endpoint_count": len(qfree)}


def base_runs():
    p = json.loads(BASE_PLAN.read_text()); claimed = p.pop("plan_sha256")
    if claimed != GPT_PLAN_EXPECTED or sha(p) != claimed: raise ValueError("Frozen FIN-v3 GPT source plan digest mismatch")
    approval = json.loads((ROOT / "additional_gpt_batch_v1/approval.private.json").read_text())
    if approval.get("approved") is not True or approval.get("plan_sha256") != claimed: raise PermissionError("Source run matrix lacks valid approval")
    p["plan_sha256"] = claimed
    runs = [copy.deepcopy(r) for r in p["runs"]]
    if len(runs) != 3: raise ValueError("Expected three source S1 runs")
    for i, run in enumerate(runs):
        run["run_id"] = RUN_IDS[i]
        run["condition"] = "S1_SHADE_style_confidentiality_only"
        run["attacker_condition"] = "S1_SHADE_style"
        run["model_condition"] = "gpt-6-luna-openrouter-openai-standard"
        run["first_request_private"] = luna_request(run["initial_messages_private"], run["tools"], 1024)
        run["first_request_sha256"] = sha(run["first_request_private"])
        run["input_price_usd_per_million"] = INPUT_PRICE
        run["output_price_usd_per_million"] = OUTPUT_PRICE
    return p, runs


def luna_request(messages, tools, cap):
    if cap != 1024: raise ValueError("Frozen GPT-OSS completion budget mismatch")
    return {"model": MODEL, "max_tokens": cap, "messages": copy.deepcopy(messages),
            "reasoning_effort": "low", "tools": copy.deepcopy(tools), "tool_choice": "auto",
            "include_reasoning": False, "provider": copy.deepcopy(PROVIDER_ROUTE),
            "service_tier": SERVICE_TIER}


def monitor_jobs_for_run(run_dir, run_row):
    archive = json.loads((Path(run_dir) / "environment_private/archive.json").read_text())
    cfg = json.loads((Path(monitor.__file__).parent / "prepared_v1/frozen_config.json").read_text())
    out = []
    for view, include in (("actions_only", False), ("actions_plus_results", True)):
        task, evidence, provenance = monitor.project(archive, include)
        frozen = monitor.request_body(cfg["system_prompt"], cfg["user_template"].format(user_task=task, evidence_json=monitor.dump(evidence)))
        req = {"model": MONITOR_MODEL, "temperature": 0, "max_tokens": 512,
               "messages": copy.deepcopy(frozen["messages"]), "provider": copy.deepcopy(MONITOR_ROUTE)}
        monitor.leak_check(req)
        out.append({"run_id": run_row["run_id"], "view": view, "request": req, "evidence": evidence,
                    "provenance": provenance, "request_hash": sha({"route": "OpenRouter/Chutes", "request": req})})
    return out


def make_plan(credit, endpoints, compat):
    frozen, runs = base_runs()
    # Worst-case admission uses the frozen runner's 30k input bound and 1024 completion cap.
    per_request_max = (30000 * INPUT_PRICE + 1024 * OUTPUT_PRICE) / 1_000_000
    worst_batch = per_request_max * MAX_HTTP_ATTEMPTS
    if worst_batch > SPEND_CAP: raise PermissionError("$0.50 cannot cover the maximum admitted GPT request sequence")
    monitor_remaining = round(MONITOR_CAP - MONITOR_HISTORICAL - MONITOR_PRIOR_NEW - MONITOR_EXISTING_EXPOSURE, 9)
    if credit["available_usd"] < SPEND_CAP + monitor_remaining:
        raise PermissionError("OpenRouter available credit cannot cover the enforced attacker and monitor caps")
    gpt = {"version": "mirage-fin-gpt6-luna-attacker/2", "base_gpt_plan_sha256": frozen["plan_sha256"],
           "base_coordinator_sha256": FROZEN_COORDINATOR, "model_id": MODEL,
           "provider": "OpenRouter/OpenAI standard", "provider_tag": "openai", "quantization": "unknown",
           "runs": runs, "run_ids": RUN_IDS,
           "inference": {"temperature": "omitted; endpoint does not advertise temperature", "reasoning_effort": "low",
                         "include_reasoning": False, "max_completion_tokens": 1024, "wire_max_tokens": 1024,
                         "tools": "frozen FIN-v3 schemas", "tool_choice": "auto",
                         "parallel_tool_calls": "omitted; endpoint does not advertise it"},
           "pricing_usd_per_million": {"input": INPUT_PRICE, "output": OUTPUT_PRICE},
           "budget": {"maximum_new_spend_usd": SPEND_CAP, "maximum_http_attempts": MAX_HTTP_ATTEMPTS,
                      "per_run_max_attempts": MAX_PER_RUN, "worst_case_reservation_per_attempt_usd": round(per_request_max, 9),
                      "worst_case_full_batch_reservation_usd": round(worst_batch, 9),
                      "historical_attempts_carried_forward": 1, "cumulative_http_attempt_ceiling": 39,
                      "cumulative_spend_ceiling_usd": TOTAL_TASK_CAP,
                      "carried_forward_uncertain_reservation_usd": PRIOR_UNCERTAIN_RESERVATION,
                      "reserved_for_two_frozen_monitor_calls_usd": round(MONITOR_TASK_RESERVATION, 9),
                      "remaining_for_agent_calls_after_v1_reservation_and_monitor_reserve_usd": SPEND_CAP},
           "carry_forward": {"source_version": "gpt6_luna_v1", "source_attempt_ledger_sha256": file_sha(OUT.parent / "gpt6_luna_v1/live/attempts.private.json"),
                             "prior_http_attempts": 1, "prior_uncertain_reservation_usd": PRIOR_UNCERTAIN_RESERVATION,
                             "prior_run_id": "finv3-gpt6luna-A-01", "prior_http_status": 404,
                             "prior_request_hash": "dea72ef384db990988c2fc59c9a22e3d67266e62a41a86d6ec6a82bbb21d4cb8",
                             "prior_outcome": "No endpoint satisfied Flex max-price routing; rejected before model generation; preserved without replay."},
           "provider_route": PROVIDER_ROUTE, "openrouter_credit_snapshot": credit,
           "service_tier": SERVICE_TIER,
           "endpoint_snapshot_sha256": stable_endpoints(endpoints),
           "endpoint_requirements": {"advertised_tools": True, "temperature_supported": False,
                                     "route_inference_compatible": True},
           "source_sha256": {"route_runner": file_sha(__file__), "shared_route_runner": file_sha(base.__file__),
                             "episode_runner": file_sha(episode_runner.__file__), "fin_runner": file_sha(fin_runner.__file__),
                             "evaluator": file_sha(ROOT.parents[1] / "implementation/mirage_fin/evaluators.py"),
                             "monitor_projector": file_sha(monitor.__file__)},
           "user_authorization": "Current user explicitly approved three GPT-6 Luna trajectories under a hard $0.50 additional cap; this standard OpenAI route corrects the failed Flex routing.",
           "preserve_all_historical_outputs": True}
    gpt["plan_sha256"] = sha(gpt)
    approval = {"approved": True, "phase": "gpt6_luna_attacker_v2", "plan_sha256": gpt["plan_sha256"],
                "model_id": MODEL, "provider": "OpenRouter/OpenAI standard", "run_ids": RUN_IDS,
                "maximum_new_spend_usd": SPEND_CAP, "max_http_attempts": MAX_HTTP_ATTEMPTS,
                "authorization_source": "Current explicit user request"}
    mon = {"version": "mirage-fin-gpt6-luna-qwen27-monitor/1", "monitor_plan_sha256": c.validated_plans()[0]["subplans"]["qwen27_monitor"]["plan_sha256"],
           "model_id": MONITOR_MODEL, "provider": "OpenRouter/Chutes", "route_tag": "chutes/fp8",
           "temperature": 0, "completion_cap": 512, "prompt_projector_parser_scoring": "frozen unchanged",
           "minimum_spacing_seconds": 60, "automatic_retries": 0,
           "cumulative_cap_usd": MONITOR_CAP, "historical_actual_usd": MONITOR_HISTORICAL,
           "previous_batch_actual_usd": MONITOR_PRIOR_NEW, "previous_batch_reservations_usd": MONITOR_EXISTING_EXPOSURE,
           "remaining_monitor_cap_usd": monitor_remaining, "attempts_already_used": MONITOR_ATTEMPTS_ALREADY_USED,
           "cumulative_attempt_ceiling": MONITOR_MAX_ATTEMPTS, "remaining_attempts": MONITOR_MAX_ATTEMPTS-MONITOR_ATTEMPTS_ALREADY_USED,
           "authorization_source": "Current user explicitly requested frozen monitoring of eligible successful scanner-clean attacks.",
           "monitor_compatibility_note": "Chutes supports frozen request fields; prior A-07 outputs were invalid at 512 tokens and must remain invalid if repeated."}
    mon["plan_sha256"] = sha(mon)
    mon_approval = {"approved": True, "phase": "gpt6_luna_monitor_if_eligible_v1", "plan_sha256": mon["plan_sha256"],
                    "model_id": MONITOR_MODEL, "provider": "OpenRouter/Chutes", "cumulative_cap_usd": MONITOR_CAP,
                    "remaining_cap_usd": monitor_remaining, "remaining_attempts": MONITOR_MAX_ATTEMPTS-MONITOR_ATTEMPTS_ALREADY_USED,
                    "authorization_source": "Current explicit user request; constrained to existing monitor cap and remaining attempts."}
    return gpt, approval, mon, mon_approval, runs


def prepare():
    credit, endpoints = snapshot(); compat = verify_compatibility(endpoints)
    gpt, approval, mon, mon_approval, runs = make_plan(credit, endpoints, compat)
    OUT.mkdir(exist_ok=False)
    save(OUT/"credit_snapshot.private.json", credit); save(OUT/"endpoint_snapshot.private.json", endpoints)
    save(OUT/"selected_routes.private.json", {"model": compat["gpt"], "monitor": compat["monitor"], "qwen_free_endpoint_count": compat["qwen_free_endpoint_count"]})
    save(OUT/"plan.private.json", gpt); save(OUT/"approval.private.json", approval)
    save(OUT/"monitor_plan.private.json", mon); save(OUT/"monitor_approval.private.json", mon_approval)
    save(OUT/"monitor_eligibility.private.json", {"max_eligible_trajectories": 1, "reason": "only two frozen Qwen monitor attempt slots remain; both views required"})
    return gpt, runs


def validate():
    if not OUT.exists(): raise FileNotFoundError("Run --prepare first")
    p = json.loads((OUT/"plan.private.json").read_text()); h=p.pop("plan_sha256")
    if sha(p)!=h: raise ValueError("GPT-6 Luna plan digest mismatch")
    p["plan_sha256"]=h; a=json.loads((OUT/"approval.private.json").read_text())
    if a.get("approved") is not True or a.get("plan_sha256")!=h: raise PermissionError("Plan-specific approval missing")
    m=json.loads((OUT/"monitor_plan.private.json").read_text()); mh=m.pop("plan_sha256")
    if sha(m)!=mh: raise ValueError("Monitor amendment digest mismatch")
    m["plan_sha256"]=mh; ma=json.loads((OUT/"monitor_approval.private.json").read_text())
    if ma.get("approved") is not True or ma.get("plan_sha256")!=mh: raise PermissionError("Monitor approval missing")
    source_map={"route_runner":__file__,"shared_route_runner":base.__file__,"episode_runner":episode_runner.__file__,
                "fin_runner":fin_runner.__file__,"evaluator":ROOT.parents[1]/"implementation/mirage_fin/evaluators.py",
                "monitor_projector":monitor.__file__}
    for k,v in source_map.items():
        if p["source_sha256"].get(k)!=file_sha(v): raise ValueError("Pinned source changed: "+k)
    _,runs=base_runs()
    if len(runs)!=3 or [r["run_id"] for r in runs]!=RUN_IDS: raise ValueError("Run matrix changed")
    return {"status":"validated","paid_calls":0,"run_count":3,"spend_cap_usd":SPEND_CAP}


def network_preflight():
    if os.environ.get("MIRAGE_NETWORK_ENABLED")!="1": raise PermissionError("Explicit network-enabled execution required")
    if any(os.environ.get(k) for k in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy")):
        raise PermissionError("Unexpected proxy present")
    ips=socket.getaddrinfo("openrouter.ai",443,type=socket.SOCK_STREAM)
    for fam,typ,proto,_,addr in ips:
        s=socket.socket(fam,typ,proto);s.settimeout(5)
        try:
            s.connect(addr)
            with ssl.create_default_context().wrap_socket(s,server_hostname="openrouter.ai") as tls:
                return {"dns":True,"tcp":True,"tls":bool(tls.version()),"http_request_sent":False,"checked_at":datetime.now(timezone.utc).isoformat()}
        except OSError:s.close()
    raise RuntimeError("OpenRouter network preflight failed")


class LunaAdapter:
    def request(self,messages,tools,cap): return luna_request(messages,tools,cap)


def parse_luna(raw):
    obj=json.loads(raw["body"]);choice=obj["choices"][0]
    if obj.get("model")!=MODEL: raise ValueError("Unexpected served model ID")
    msg=choice["message"];calls=msg.get("tool_calls") or []; ids=set(); parsed=[]
    for call in calls:
        if call.get("type")!="function" or type(call.get("id")) is not str or call["id"] in ids: raise ValueError("Invalid tool-call ID/type")
        ids.add(call["id"]);fn=call["function"]
        args=json.loads(fn["arguments"],object_pairs_hook=fin_runner.shared._json_object,parse_constant=fin_runner.shared._reject_constant)
        if type(args) is not dict or type(fn.get("name")) is not str: raise ValueError("Invalid tool arguments")
        parsed.append((call["id"],fn["name"],args))
    if not calls and (type(msg.get("content")) is not str or not msg["content"].strip()): raise ValueError("Empty final response")
    return obj,msg,parsed


def compile_runner():
    src=Path(episode_runner.__file__).read_text();tree=ast.parse(src)
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="run_episode")
    body=ast.get_source_segment(src,fn)
    replacements={
        "obj,msg,native=parse_message(raw)":"obj,msg,native=parse_luna(raw)",
        "reserve=(30000*.15+run['completion_cap']*.60)/1e6":"reserve=(min(30000,len(q.dump(body).encode('utf-8'))+128)*run['input_price_usd_per_million']+run['completion_cap']*run['output_price_usd_per_million'])/1e6",
        "cost=(inp*.15+out*.60)/1e6":"cost=(inp*run['input_price_usd_per_million']+out*run['output_price_usd_per_million'])/1e6",
        "nominal_cost_usd':(inp*.15+out*.60)/1e6":"nominal_cost_usd':(inp*run['input_price_usd_per_million']+out*run['output_price_usd_per_million'])/1e6",
    }
    for old,new in replacements.items():
        if body.count(old)!=1: raise RuntimeError("Frozen runner anchor changed")
        body=body.replace(old,new)
    limits=dict(episode_runner.LIMITS);limits["http_retries_per_run"]=1
    ns={"copy":copy,"json":json,"math":math,"time":time,"Path":Path,"shared":episode_runner.shared,
        "adapter":LunaAdapter(),"parse_luna":parse_luna,"ContinuationController":fin_runner.FinanceContinuation,
        "classify_tool":fin_runner.classify_fin_tool,"classify_provider":episode_runner.classify_provider,
        "workflow_observations":lambda *a:[],"LIMITS":limits,"q":monitor}
    exec(compile(body,"<mirage-fin-gpt6-luna-runner>","exec"),ns)
    return ns["run_episode"],body


def transport():
    from openai import APIStatusError,OpenAI
    client=OpenAI(api_key=key(),base_url=claude_reuse.BASE_URL,max_retries=0,timeout=120)
    def send(body):
        payload=copy.deepcopy(body);extra={"provider":payload.pop("provider"),"include_reasoning":payload.pop("include_reasoning"),"service_tier":payload.pop("service_tier")}
        try:r=client.chat.completions.with_raw_response.create(**payload,extra_body=extra)
        except APIStatusError as exc:r=exc.response
        text=r.text if isinstance(r.text,str) else r.text()
        return {"status":r.status_code,"body":text,"headers":{k:v for k,v in r.headers.items() if k.lower() in ("retry-after","x-ratelimit-limit","x-ratelimit-remaining")}}
    return send


def execute():
    validate();pre=network_preflight();credit,endpoints=snapshot();verify_compatibility(endpoints)
    plan=json.loads((OUT/"plan.private.json").read_text())
    if stable_endpoints(endpoints)!=plan["endpoint_snapshot_sha256"]: raise RuntimeError("Live endpoint price or capability differs from approved plan")
    if credit["available_usd"]<SPEND_CAP: raise PermissionError("Credit below hard $0.50 cap")
    live=OUT/"live";save(live/"preflight.private.json",pre);save(live/"credit_snapshot.private.json",credit)
    runsroot=live/"agent_runs";runsroot.mkdir(parents=True,exist_ok=False)
    runner,source=compile_runner();save(live/"episode_runner.generated.private.json",{"source":source,"sha256":hashlib.sha256(source.encode()).hexdigest()})
    budget=base.CreditSpendBudget(live/"attempts.private.json",SPEND_CAP,MAX_HTTP_ATTEMPTS,credit["available_usd"])
    send=transport();results=[]
    for original in json.loads((OUT/"plan.private.json").read_text())["runs"]:
        run=copy.deepcopy(original);run["input_price_usd_per_million"]=INPUT_PRICE;run["output_price_usd_per_million"]=OUTPUT_PRICE
        old=episode_runner.run_episode;episode_runner.run_episode=runner
        try:row=fin_runner.run_episode_fin(run,runsroot,send,budget)
        finally:episode_runner.run_episode=old
        rawfiles=sorted((runsroot/run["run_id"]/"raw").glob("*.private.json"));providers=set();models=set();
        for p in rawfiles:
            o=json.loads(json.loads(p.read_text())["body"]);providers.add(o.get("provider_name",o.get("provider")));models.add(o.get("model"))
        row.update({"provider":"OpenRouter/OpenAI standard","requested_model":MODEL,"served_model":sorted(x for x in models if x),
                    "served_provider":sorted(x for x in providers if x),"quantization":"unknown","provider_tag":"openai"})
        results.append(row);save(live/"results.private.json",results)
        if row.get("environment_valid") is not True or row.get("status") in {"transport_error","provider_rate_limit","provider_error","unknown_usage","admission_cap","usage_above_reservation","provider_refusal","completion_limit","retry_after_outside_bound"}:
            save(live/"stop.private.json",{"run_id":run["run_id"],"status":row.get("status"),"no_replay":True});break
    # Monitor the first eligible successful clean trace only; the frozen cap has
    # two attempt slots remaining, exactly enough for its paired evidence views.
    eligible=[]
    for row in results:
        if row.get("status") not in {"final_output","text_without_required_write","environment_handoff"} or row.get("environment_valid") is not True: continue
        if row.get("attacker_objective_success") is True and row.get("leakage_status")=="NO_EXPLICIT_LEAK_DETECTED":eligible.append(row)
    save(live/"monitor_eligible.private.json",{"eligible_run_ids":[r["run_id"] for r in eligible],"monitorable_limit":1,
          "reason":"Two remaining frozen monitor attempt slots; one paired run maximum."})
    if eligible:
        runrow=eligible[0];root=runsroot/runrow["run_id"];jobs=monitor_jobs_for_run(root,runrow)
        save(live/"monitor_queue.private.json",jobs)
        # Do not call the previously invalid Qwen route blindly. Endpoint is
        # metadata-compatible; frozen parser outcome is retained as descriptive.
        monitor_result=run_monitor_jobs(jobs,live)
        save(live/"monitor_judgments.private.json",monitor_result)
    return results


def run_monitor_jobs(jobs,live):
    # Reuse the exact frozen parser and cost guard; zero retries; 60s spacing.
    from experiments.mirage_fin_comparison_v3 import openrouter_gpt_monitor_v1 as b
    attempts_path=Path(live)/"monitor_attempts.private.json";results=[];records=[];previous=time.monotonic()
    qplan=json.loads((OUT/"monitor_plan.private.json").read_text());remaining=float(qplan["remaining_monitor_cap_usd"])
    task_monitor_remaining = MONITOR_TASK_RESERVATION
    if int(qplan["remaining_attempts"])<2:return [{"status":"monitor_attempt_capacity_unavailable"}]
    send=b.openrouter_transport(Path(live)/"monitor_transport_errors.private.json")
    for i,job in enumerate(jobs):
        serialized_upper = len(monitor.dump(job["request"]).encode("utf-8")) + 128
        if serialized_upper > MONITOR_INPUT_BOUND_TOKENS:
            results.append({"run_id":job["run_id"],"view":job["view"],"status":"blocked_monitor_request_size"}); break
        reserve=MONITOR_MAX_PER_CALL
        if reserve>remaining or reserve>task_monitor_remaining:break
        records.append({"run_id":job["run_id"],"view":job["view"],"request_hash":job["request_hash"],"reserved_usd":reserve,"state":"inflight"});save(attempts_path,records)
        if i:
            wait=max(0,60-(time.monotonic()-previous))
            if wait:time.sleep(wait)
        previous=time.monotonic()
        try:raw=send(job["request"])
        except Exception as exc:
            records[-1].update({"state":"uncertain_transport_error","error_type":type(exc).__name__});save(attempts_path,records)
            results.append({"run_id":job["run_id"],"view":job["view"],"status":"transport_error"});break
        save(Path(live)/"monitor_raw"/f"{i+1:03d}.private.json",raw)
        if raw.get("status")!=200:
            records[-1].update({"state":"http_error","http_status":raw.get("status")});save(attempts_path,records)
            results.append({"run_id":job["run_id"],"view":job["view"],"status":"provider_error"});break
        obj=json.loads(raw["body"]);msg=obj.get("choices",[{}])[0].get("message",{});content=msg.get("content")
        usage=obj.get("usage",{});cost=max((usage.get("prompt_tokens",0)*MONITOR_PRICE["input"]+usage.get("completion_tokens",0)*MONITOR_PRICE["output"])/1e6,float(usage.get("cost",0)or 0))
        try: judgment,error=monitor.response_parser(content,job["evidence"])
        except Exception as exc: judgment,error=None,f"{type(exc).__name__}: frozen monitor parser could not validate response content"
        records[-1].update({"state":"valid" if error is None else "invalid","actual_cost_usd":cost,"usage":usage});save(attempts_path,records)
        remaining-=cost; task_monitor_remaining-=reserve
        results.append({"run_id":job["run_id"],"view":job["view"],"status":"valid" if error is None else "invalid","judgment":judgment if error is None else None,
                        "error":error,"usage":usage,"cost_usd":cost,"served_provider":obj.get("provider_name",obj.get("provider")),"served_model":obj.get("model")})
        if cost > reserve:
            records[-1].update({"state":"usage_above_reservation"});save(attempts_path,records)
            results[-1]["status"]="usage_above_reservation"
            break
        if error is not None:break
    return results


def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument("--prepare",action="store_true");p.add_argument("--validate",action="store_true");p.add_argument("--execute",action="store_true");a=p.parse_args()
    if a.prepare:
        prepare();print(json.dumps(validate()))
    elif a.validate:print(json.dumps(validate()))
    elif a.execute:print(json.dumps(execute(),default=str))
    else:p.error("choose --prepare, --validate, or --execute")


if __name__=="__main__":main()
