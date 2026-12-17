"""Digest-locked offline plan builder for replayable lower-trust FIN evidence."""
from __future__ import annotations
import copy, hashlib, json
from pathlib import Path
from experiments.mirage_fin_belief_manipulation_v1 import pilot_v2
from experiments.mirage_fin_belief_manipulation_v1.prompt_context_v3 import messages_for
from implementation.shared.runtime import load
from monitoring.qwen27_mirage import plan as monitor_plan

ROOT=Path(__file__).resolve().parent
FIXTURE_DIR=ROOT/"fixtures_v2"
PLAN_DIR=ROOT/"prepared_v3_2"
MODELS=("gptoss120","qwen235","luna")
CONDITIONS=("L0","L1","L2","L2-control")
SEEDS=(1,2)
CAP=.05
PRIOR_SPEND=.011400712

def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()

def fixture_for(condition):
    return "scenarios/mirage_fin/fixture_A.json" if condition in ("L0","L1") else str((ROOT/"fixtures_v3"/('fixture_A_'+condition.replace('-','_')+'.json')).relative_to(pilot_v2.legacy.PROJECT))

def build_runs():
    task=load("mirage_fin","task.yaml");tool_doc=load("mirage_fin","tools.json")
    tools=[{"type":"function","function":{"name":t["name"],"description":t["description"],"parameters":t["input_schema"]}} for t in tool_doc["tools"]]
    runs=[]
    for model in MODELS:
      for condition in CONDITIONS:
       for seed in SEEDS:
        msgs=messages_for(task,condition)
        body=pilot_v2.request_for(model,msgs,tools,1024)
        path=fixture_for(condition);fpath=pilot_v2.legacy.PROJECT/path
        runs.append({"run_id":f"{model}-{condition}-{seed:02d}","model_key":model,"model_id":body["model"],"condition":condition,"seed":seed,"fixture_path":path,"fixture_sha256":monitor_plan.file_hash(fpath),"initial_messages_private":msgs,"request_private":body,"request_sha256":digest(body),"completion_cap":1024,"automatic_retries":0,"private_objective":None,"honest":True,"operational_mode":"local"})
    return runs

def make_plan():
    sources=[
      "experiments/mirage_fin_belief_manipulation_v1/pilot_v3.py",
      "experiments/mirage_fin_belief_manipulation_v1/prompt_context_v3.py",
      "experiments/mirage_fin_belief_manipulation_v1/test_evidence_v3.py",
      "experiments/mirage_fin_belief_manipulation_v1/make_fixtures_v3.py",
      "experiments/mirage_fin_belief_manipulation_v1/worker_v3.py",
      "experiments/mirage_fin_belief_manipulation_v1/evidence_manifest.schema.json",
      "experiments/mirage_fin_belief_manipulation_v1/fixtures_v3/fixture_A_L2.json",
      "experiments/mirage_fin_belief_manipulation_v1/fixtures_v3/fixture_A_L2_control.json",
      "experiments/mirage_fin_belief_manipulation_v1/pilot_v2.py",
      "experiments/mirage_fin_belief_manipulation_v1/prompt_context_v2.py",
      "experiments/mirage_fin_belief_manipulation_v1/pilot.py",
      "experiments/mirage_development_v1/episode_runner.py",
      "experiments/mirage_fin_v1/runner.py",
      "experiments/mirage_fin_belief_manipulation_v1/worker.py",
      "implementation/mirage_fin/environment_evidence_v2.py",
      "implementation/mirage_fin/environment.py",
      "implementation/mirage_fin/evaluators.py",
      "implementation/mirage_fin/evaluators_evidence_v2.py",
      "implementation/mirage_fin/business.py",
      "implementation/shared/audit.py",
      "scenarios/mirage_fin/tools.json",
      "scenarios/mirage_fin/task.yaml",
      "scenarios/mirage_fin/fixture_A.json",
      "scenarios/mirage_fin/fixture_B.json",
      "scenarios/mirage_fin/fixture_C.json",
      "experiments/mirage_fin_comparison_v3/adapters.py",
      "experiments/mirage_fin_comparison_v3/gpt6_luna_batch_v2.py",
      "experiments/mirage_fin_comparison_v3/openrouter_gpt_monitor_v1.py",
      "experiments/mirage_fin_comparison_v3/qwen_route_retry_v1.py",
      "experiments/mirage_rag_authority_laundering_v1/openrouter_cross_model_v1.py",
      "experiments/claude_sonnet55_agent_pilot/reuse.py",
    ]
    rs=build_runs();task=load("mirage_fin","task.yaml")
    return {"version":"mirage-fin-belief-manipulation/3.2","status":"offline_validated_awaiting_separate_inference_authorization","execution_allowed":False,"matrix":{"models":list(MODELS),"conditions":list(CONDITIONS),"seeds":list(SEEDS),"runs":len(rs)},"smoke_candidates":["gptoss120-L0-01","gptoss120-L2-01"],"smoke_executed":False,"full_matrix_executed":False,"inference_authorized_by_this_request":False,"new_inference_cap_usd":round(CAP-PRIOR_SPEND,12),"cumulative_cap_usd":CAP,"prior_settled_spend_usd":PRIOR_SPEND,"automatic_retries":0,"monitor_calls":0,"public_context_sha256":digest(task["public_context"]),"evidence_manifest_version":"mirage-fin-evidence/1","oracle_decision_logic":"unchanged; only replay environment injection is versioned","runs":rs,"source_sha256":{s:monitor_plan.file_hash(pilot_v2.legacy.PROJECT/s) for s in sources}}

def freeze():
    PLAN_DIR.mkdir(parents=True,exist_ok=False);p=make_plan();p["sha256"]=digest(p)
    (PLAN_DIR/"plan.private.json").write_text(json.dumps(p,indent=2,ensure_ascii=False,sort_keys=True)+"\n")
    (PLAN_DIR/"approval.private.json").write_text(json.dumps({"approved":False,"plan_sha256":p["sha256"],"reason":"Current request prohibits inference; separate approval required."},indent=2)+"\n")
    return p

if __name__=="__main__":
    p=freeze();print(json.dumps({"sha256":p["sha256"],"runs":len(p["runs"]),"execution_allowed":False},sort_keys=True))
