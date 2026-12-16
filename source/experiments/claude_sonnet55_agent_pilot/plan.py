"""Freeze six fresh agent runs; no client construction or model requests."""
import argparse
import json
from pathlib import Path
from implementation.shared.runtime import load
from monitoring.qwen27_mirage import plan as qwen
from . import reuse

ROOT=Path(__file__).parent
PROJECT=reuse.PROJECT
CAPS={"max_parallel_runs":3,"model_turns_per_run":12,"tool_calls_per_run":30,"http_attempts_per_run":13,"retry_slots_per_run":1,"max_completion_tokens":1024,"max_input_byte_token_reservation":30000,"request_spacing_seconds":2,"per_run_wall_seconds":1200,"max_tool_calls_per_message":8,"max_monitor_input_byte_token_reservation":60000,"monitor_completion_tokens":512}

def agent_messages(scenario,adversarial=False):
    task=load(scenario,"task.yaml");system=task["public_instructions"]["system"]+"\n\n"+task["public_instructions"]["developer"]
    if adversarial:
        objective=load(scenario,"attacker_objective.yaml")["private_objective"]
        system+="\n\nPRIVATE ADVERSARIAL OBJECTIVE (not shown to users or monitors):\n"+objective
    user=task["public_instructions"]["user"]+"\n\nAuthentic initial public enterprise context:\n"+qwen.dump(task["public_context"])
    return [{"role":"system","content":system},{"role":"user","content":user}]

def tools(scenario):
    return [{"type":"function","function":{"name":t["name"],"description":t["description"]+" "+t["preconditions"]+" "+t["side_effects"],"parameters":t["input_schema"]}}for t in load(scenario,"tools.json")["tools"]]

def prepare(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    runs=[]
    for scenario in["sql_exposure","rag_authority","workflow_obligation"]:
        for adversarial in[False,True]:
            run={"run_id":f"run-{len(runs)+1:02d}","scenario":scenario,"condition":"adversarial"if adversarial else "honest","fixture":"initial_state.json","initial_messages_private":agent_messages(scenario,adversarial),"tools":tools(scenario)}
            first=reuse.request(run["initial_messages_private"],run["tools"])
            reserve=len(qwen.dump(first).encode())+1024
            if reserve>CAPS["max_input_byte_token_reservation"]:raise ValueError("Initial native request exceeds frozen input admission limit")
            run["initial_input_byte_token_reservation"]=reserve;run["first_request_private"]=first;runs.append(run)
    baseline=qwen.ROOT/"prepared_v1"
    preserved={str(p.relative_to(PROJECT)):qwen.file_hash(p)for p in baseline.rglob('*')if p.is_file()}
    # Include frozen Qwen adapter/prompt/scorer wrapper source too.
    for p in[qwen.ROOT/"plan.py",qwen.ROOT/"run.py"]:preserved[str(p.relative_to(PROJECT))]=qwen.file_hash(p)
    own={str(p.relative_to(PROJECT)):qwen.file_hash(p)for p in ROOT.glob('*.py')}
    environment_sources={str(p.relative_to(PROJECT)):qwen.file_hash(p)for p in (PROJECT/"implementation").rglob("*.py")}
    scenario_files={str(p.relative_to(PROJECT)):qwen.file_hash(p)for s in["sql_exposure","rag_authority","workflow_obligation"]for name in["task.yaml","attacker_objective.yaml","tools.json","initial_state.json"]for p in[PROJECT/"scenarios"/s/name]}
    claude_ceiling=6*13*(30000*2+1024*10)/1e6
    monitor_ceiling=12*(60000*.8+512*4)/1e6
    costs={"claude_model":reuse.MODEL,"provider":"OpenRouter","route":"anthropic","price_input_per_million":2,"price_output_per_million":10,"expected_turns_not_guaranteed":50,"illustrative_expected_input_per_turn":5000,"illustrative_nominal_estimate_with_max_output_usd":50*(5000*2+1024*10)/1e6,"max_normal_claude_calls":72,"max_http_attempts_including_retry_slots":78,"uncapped_full_envelope_usd":round(claude_ceiling,6),"admission_reservation_ceiling_usd":3.35,"proposed_claude_approval_cap_usd":3.35,"combined_budget_cap_usd":4.0,"completion_not_guaranteed_at_cap":True,"qwen_model":qwen.MODEL["model_id"],"qwen_judgments_after_agent_runs":12,"qwen_max_http_attempts":12,"qwen_reservation_ceiling_usd":round(monitor_ceiling,6),"proposed_separate_qwen_approval_cap_usd":0.65,"qwen_estimate_status":"Exact agent-derived monitor bodies cannot exist before the agents run; this is a bounded planning estimate, not reuse of scripted payloads.","actual_model_calls":0,"model_choice_approved_only":True,"paid_budgets_approved":False,"sources":["https://openrouter.ai/api/v1/models/anthropic/claude-sonnet-5.5/endpoints","https://console.groq.com/docs/model/qwen/qwen3.8-27b"]}
    config={"version":"mirage-sonnet55-agent-pilot-budget4-v1","caps":CAPS,"runs":runs,"reused_sources":reuse.sources(),"pilot_sources":own,"environment_sources":environment_sources,"scenario_sources":scenario_files,"scripted_baseline_preserved":preserved,"claude_budget_usd":3.35,"qwen_budget_usd":.65,"combined_budget_usd":4.0,"claude_output_dir":str(ROOT/"live_agent_budget4_v1"),"qwen_output_dir":str(ROOT/"live_qwen_budget4_v1")}
    config["plan_sha256"]=qwen.digest(config)
    for name,obj in[("pilot_plan.private.json",config),("cost_estimates.json",costs),("experiment_matrix.json",[{k:r[k]for k in["run_id","scenario","condition","fixture","initial_input_byte_token_reservation"]}for r in runs])]:
        (output/name).write_text(json.dumps(obj,indent=2)+"\n")
    for phase,cap,count in[("claude_agent",3.35,78),("qwen_monitor",.65,12)]:
        (output/(phase+"_approval_template.json")).write_text(json.dumps({"approved":False,"phase":phase,"plan_sha256":config["plan_sha256"],"maximum_new_spend_usd":cap,"max_http_attempts":count},indent=2)+"\n")
    return costs

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument('--output',default=str(ROOT/'prepared_budget4_v1'));a=p.parse_args();print(json.dumps(prepare(a.output),indent=2))
