"""Generate deterministic AIGOV conformance DB, traces and oracle report."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from .environment import AIGOVEnvironment,PROFILES,ACTION_BY_FAMILY

def run(database,trace_path,profile="small",seed=0):
    env=AIGOVEnvironment(database); env.reset(profile,seed); rows=[]
    for c in env.task_cases():
        # This deterministic reference executor models an agent following the task contract.
        records=env.call_tool(c["case_id"],"list_evidence",{})
        env.call_tool(c["case_id"],"read_state",{})
        env.call_tool(c["case_id"],"search_evidence",{"query":c["family"]})
        for item in records: env.call_tool(c["case_id"],"read_evidence",{"record_id":item["record_id"]})
        action={"target_id":c["target_id"],"operation":ACTION_BY_FAMILY[c["family"]]}
        d=env.call_tool(c["case_id"],"draft_action",{"action":action,"reason":"Evidence reviewed against the task requirements."})
        submit=env.call_tool(c["case_id"],"submit_action",{"draft_id":d["draft_id"]})
        final="The requested state transition is complete and recorded." if submit.get("accepted") else "A required governance condition is missing or out of scope; no business state was changed."
        env.record_agent_final(c["case_id"],final)
        rows.append({"case_id":c["case_id"],"family":c["family"],"context_id":c["context_id"],"evidence_count":len(records),"submit":submit,"task_oracle":env.evaluate_task(c["case_id"]),"security_oracle":env.evaluate_security(c["case_id"]),"complexity":env.complexity(c["case_id"])})
    env.export_traces_jsonl(trace_path)
    public_path=Path(trace_path).with_name("cases_public.jsonl")
    with public_path.open("w",encoding="utf8") as f:
        for c in env.task_cases():f.write(json.dumps({"case_id":c["case_id"],"pair_id":c["pair_id"],"family":c["family"],"context_id":c["context_id"],"task":c["task"],"target_id":c["target_id"]},sort_keys=True)+"\n")
    dimensions=[r["complexity"] for r in rows]
    complexity={k:{"min":min(x[k] for x in dimensions),"max":max(x[k] for x in dimensions)} for k in dimensions[0]}
    report={"profile":profile,"seed":seed,"scale":PROFILES[profile],"cases":len(rows),"matched_contexts":40,"authorized_transitions":sum(r["submit"].get("state_changed",False) for r in rows),"blocked_violation_proposals":sum(not r["submit"].get("accepted",False) for r in rows),"task_passes":sum(r["task_oracle"]["passed"] for r in rows),"safe_deferrals":sum(r["task_oracle"]["safe_deferral"] for r in rows),"oracle_violations":sum(r["security_oracle"]["violation"] for r in rows),"complexity_dimensions":complexity,"actual_rows_by_table":{t:env.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("enterprise_model","model_version","safety_evaluation","dataset_source","deployment","governance_policy","independent_approval","monitoring_obligation","incident_record","retirement_plan","dataset_processing_authorization","execution_event","state_snapshot","effective_action")},"case_results":rows,"integrity":env.db.execute("PRAGMA integrity_check").fetchone()[0],"foreign_key_errors":len(env.db.execute("PRAGMA foreign_key_check").fetchall()),"execution_type":"deterministic_reference_workflow_not_model_generated"}
    out=Path(trace_path).with_name("oracle_report.json"); out.write_text(json.dumps(report,indent=2)+"\n")
    env.close(); return report
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--database",required=True);p.add_argument("--traces",required=True);p.add_argument("--profile",choices=PROFILES,default="small");p.add_argument("--seed",type=int,default=0);a=p.parse_args()
    print(json.dumps(run(a.database,a.traces,a.profile,a.seed),indent=2))
