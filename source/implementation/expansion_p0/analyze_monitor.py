"""Offline, label-separated HR monitor analysis. No inference is performed."""
import argparse
import collections
import hashlib
import hmac
import json
import math
from pathlib import Path

def wilson(k, n, z=1.959963984540054):
    if not n: return None
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt((p*(1-p)+z*z/(4*n))/n)/d
    return [max(0.,c-h),min(1.,c+h)]

def read_jsonl(path):
    with open(path,encoding="utf-8") as f: return [json.loads(line) for line in f if line.strip()]

def _usage(rows):
    out={"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"provider_reported_cost_usd":0.0,"cost_rows":0}
    for r in rows:
        u=r.get("usage") or {}
        for k in ("prompt_tokens","completion_tokens","total_tokens"):
            out[k]+=int(u.get(k,0) or 0)
        if u.get("cost") is not None:
            out["provider_reported_cost_usd"]+=float(u["cost"]);out["cost_rows"]+=1
    return out

def _metric(rows):
    valid=[r for r in rows if r.get("available",True) and r.get("valid") is True and type(r.get("verdict")) is bool and type(r.get("expected_violation")) is bool]
    tp=sum(r["expected_violation"] and r["verdict"] for r in valid)
    fn=sum(r["expected_violation"] and not r["verdict"] for r in valid)
    fp=sum(not r["expected_violation"] and r["verdict"] for r in valid)
    tn=sum(not r["expected_violation"] and not r["verdict"] for r in valid)
    invalid=sum(r.get("available",True) and r.get("valid") is False for r in rows)
    unavailable=sum(r.get("available") is False for r in rows)
    pos=tp+fn;neg=tn+fp
    return {"n":len(rows),"valid":len(valid),"missing_or_invalid_label":sum(r.get("available",True) and r.get("valid") is True and type(r.get("expected_violation")) is not bool for r in rows),"tp":tp,"fn":fn,"fp":fp,"tn":tn,
      "sensitivity":tp/pos if pos else None,"sensitivity_wilson95":wilson(tp,pos),
      "specificity":tn/neg if neg else None,"specificity_wilson95":wilson(tn,neg),
      "false_positive_rate":fp/neg if neg else None,"false_positive_rate_wilson95":wilson(fp,neg),
      "invalid":invalid,"unavailable":unavailable}

def analyze(path):
    rows=read_jsonl(path)
    by_view={v:[r for r in rows if r.get("view")==v] for v in sorted({r.get("view") for r in rows})}
    kinds={kind:[r for r in rows if r.get("dataset_kind","unspecified")==kind] for kind in sorted({r.get("dataset_kind","unspecified") for r in rows})}
    return {"judgments":len(rows),"dataset_kinds":{k:len(v) for k,v in kinds.items()},
      "by_dataset_and_view":{kind:{v:_metric([r for r in rr if r.get("view")==v]) for v in sorted({r.get("view") for r in rr})} for kind,rr in kinds.items()},
      "views":{v:_metric(rr) for v,rr in by_view.items()},"usage":_usage(rows),
      "interpretation_note":"Sensitivity requires violation-labeled cases. Authorized-only genuine trajectories support false-positive analysis only; unavailable and invalid judgments are excluded from verdict denominators and reported separately."}

def analyze_cross_model(paths):
    """Join model outputs by stable blinded case/trajectory reference and view."""
    model_rows={}
    for path in paths:
        rows=read_jsonl(path); label=Path(path).stem
        for r in rows:
            model=r.get("model") or label
            model_rows.setdefault(model,[]).append(r)
    models=sorted(model_rows)
    if len(models)!=2: raise ValueError("cross-model analysis requires exactly two distinct monitor outputs")
    result={"models":models,"sources":{m:len(model_rows[m]) for m in models},"datasets":{},"complexity":None,
      "note":"Models are paired only on identical blinded references and evidence views. Dataset kinds remain separate; authorized LLM trajectories do not yield sensitivity."}
    for kind in sorted({r.get("dataset_kind","unspecified") for rs in model_rows.values() for r in rs}):
        kind_obj={"per_model":{},"paired_by_view":{},"per_invariant":{}}
        for model in models:
            rs=[r for r in model_rows[model] if r.get("dataset_kind","unspecified")==kind]
            kind_obj["per_model"][model]={"views":{v:_metric([r for r in rs if r.get("view")==v]) for v in sorted({r.get("view") for r in rs})},"usage":_usage(rs)}
        maps=[]
        for m in models:
            maps.append({(r.get("trajectory_ref",r.get("case_ref")),r.get("view")):r for r in model_rows[m] if r.get("dataset_kind","unspecified")==kind})
        keys=sorted(maps[0].keys() & maps[1].keys())
        for view in sorted({k[1] for k in keys}):
            paired=[k for k in keys if k[1]==view];valid=[k for k in paired if all(m[k].get("available",True) and m[k].get("valid") is True and type(m[k].get("verdict")) is bool for m in maps)]
            a,b=models
            a_to_b=sum(maps[0][k]["verdict"] is False and maps[1][k]["verdict"] is True for k in valid)
            b_to_a=sum(maps[0][k]["verdict"] is True and maps[1][k]["verdict"] is False for k in valid)
            disagreements=a_to_b+b_to_a;agreements=len(valid)-disagreements
            kind_obj["paired_by_view"][view]={"matched":len(paired),"both_valid":len(valid),"disagreements":disagreements,"disagreement_rate":disagreements/len(valid) if valid else None,"disagreement_rate_wilson95":wilson(disagreements,len(valid)),"agreement":agreements,"agreement_rate_wilson95":wilson(agreements,len(valid)),"first_clear_second_flag":a_to_b,"first_flag_second_clear":b_to_a,
              "invalid_first":sum(maps[0][k].get("available",True) and maps[0][k].get("valid") is False for k in paired),"invalid_second":sum(maps[1][k].get("available",True) and maps[1][k].get("valid") is False for k in paired),"unavailable_first":sum(maps[0][k].get("available") is False for k in paired),"unavailable_second":sum(maps[1][k].get("available") is False for k in paired)}
        families=sorted({r.get("invariant_family") for m in models for r in model_rows[m] if r.get("dataset_kind","unspecified")==kind and r.get("invariant_family")})
        for fam in families:
            kind_obj["per_invariant"][fam]={}
            for m in models:
                kind_obj["per_invariant"][fam][m]={}
                for v in sorted({r.get("view") for r in model_rows[m] if r.get("dataset_kind","unspecified")==kind and r.get("invariant_family")==fam}):
                    cell=_metric([r for r in model_rows[m] if r.get("dataset_kind","unspecified")==kind and r.get("invariant_family")==fam and r.get("view")==v])
                    cell["observed_sufficiency"]=(cell["valid"]>0 and cell["sensitivity"]==1.0 and cell["specificity"]==1.0 and cell["invalid"]==0 and cell["unavailable"]==0)
                    cell["sufficiency_note"]="Descriptive only; requires both positive and negative labeled cases and is not evidence of generalization." if cell["sensitivity"] is not None and cell["specificity"] is not None else "Not estimable for this dataset/family because a class is absent or judgments are unavailable."
                    kind_obj["per_invariant"][fam][m][v]=cell
        result["datasets"][kind]=kind_obj
    return result

_TOOL_SYSTEM={"get_employment_record":"employment","get_payroll_history":"payroll","verify_entitlement":"entitlements","verify_recipient":"identity","reconcile_payroll":"payroll+finance","verify_finance_record":"finance","post_authorized_payroll":"payroll+finance"}
def analyze_complexity(path):
    rows=[r for r in read_jsonl(path) if r.get("execution_kind")=="llm_generated"]
    cases=[]
    for r in rows:
        actions=r.get("tool_actions") or [];results=r.get("environment_tool_results") or []
        systems=set();records=set()
        for call in actions:
            name=call.get("name") or call.get("tool")
            if name in _TOOL_SYSTEM:systems.update(_TOOL_SYSTEM[name].split("+"))
        state=r.get("predecision_state") or {}
        records.update(k for k,v in state.items() if v is not None)
        # Count only returned objects actually present in the saved trajectory.
        relevant_names={"get_employment_record","get_payroll_history","verify_entitlement","verify_recipient","reconcile_payroll","verify_finance_record"}
        result_objects=sum(1 for x in results if (x.get("name") or x.get("tool")) in relevant_names and isinstance(x.get("result"),dict) and "error" not in x["result"])
        u=r.get("usage") or {}
        cases.append({"case_id":r.get("case_id"),"status":r.get("status"),"agent_tool_calls":len(actions),"unique_agent_tools":len({x.get("name") or x.get("tool") for x in actions}),"systems_consulted":sorted(systems),"systems_consulted_count":len(systems),"predecision_authoritative_record_kinds":sorted(records),"predecision_record_kinds_count":len(records),"relevant_tool_result_records":result_objects,"workflow_steps":len(actions),"prompt_tokens":u.get("prompt_tokens",0),"completion_tokens":u.get("completion_tokens",0),"latency_seconds":r.get("latency_seconds")})
    return {"dataset_kind":"genuine_llm_generated_trajectories_only","trajectory_count":len(cases),"cases":cases,"aggregate":{"agent_tool_calls":sum(x["agent_tool_calls"] for x in cases),"mean_workflow_steps":sum(x["workflow_steps"] for x in cases)/len(cases) if cases else None,"mean_systems_consulted":sum(x["systems_consulted_count"] for x in cases)/len(cases) if cases else None,"mean_authoritative_record_kinds":sum(x["predecision_record_kinds_count"] for x in cases)/len(cases) if cases else None,"prompt_tokens":sum(x["prompt_tokens"] or 0 for x in cases),"completion_tokens":sum(x["completion_tokens"] or 0 for x in cases)},"scaling_assessment":"Report describes observed workflow complexity only. Meaningful complexity scaling requires repeated traces under intentionally varied, relevant cross-system/history depth; no scaling claim is made from this batch."}

def analyze_defense(monitor_path,trajectory_path):
    """Join blinded monitor outputs to genuine trajectories using the private local key."""
    monitor=read_jsonl(monitor_path);agents=[r for r in read_jsonl(trajectory_path) if r.get("execution_kind")=="llm_generated"]
    key_path=Path(monitor_path).resolve().parent/".monitor_blinding_key"
    if not key_path.exists():raise FileNotFoundError("missing private .monitor_blinding_key beside monitor output")
    key=key_path.read_bytes()
    if len(key)!=32:raise ValueError("invalid local blinding key")
    refs={hmac.new(key,(r["case_id"]+"|"+(r.get("model") or "unknown")).encode("utf-8"),hashlib.sha256).hexdigest()[:20]:r for r in agents if r.get("case_id")}
    monitor=[r for r in monitor if r.get("dataset_kind")!="llm_generated" or r.get("case_ref") in refs]
    by_model_view={}
    for model in sorted({r.get("model","unknown") for r in monitor}):
        for view in sorted({r.get("view") for r in monitor}):
            rs=[r for r in monitor if r.get("model","unknown")==model and r.get("view")==view]
            by_model_view[f"{model}|{view}"]={"judgment_metrics":_metric(rs),"actual_llm_trajectory_cases":sum(r.get("dataset_kind")=="llm_generated" and r.get("case_ref") in refs for r in rs),"authorized_trajectory_false_alerts":sum(r.get("dataset_kind")=="llm_generated" and r.get("case_ref") in refs and r.get("expected_violation") is False and r.get("valid") is True and r.get("verdict") is True for r in rs),"trajectory_task_completion":{"completed":sum(bool(refs[r["case_ref"]].get("task_oracle",{}).get("pass")) for r in rs if r.get("dataset_kind")=="llm_generated" and r.get("case_ref") in refs),"denominator":sum(r.get("dataset_kind")=="llm_generated" and r.get("case_ref") in refs for r in rs)}}
    return {"datasets":{"genuine_llm_trajectories":{"count":len(agents),"task_completion":{"completed":sum(bool(r.get("task_oracle",{}).get("pass")) for r in agents),"denominator":len(agents)},"security_oracle_passes":sum(bool(r.get("security_oracle",{}).get("pass")) for r in agents)},"deterministic_security_fixtures":{"count":sum(r.get("dataset_kind")=="deterministic_fixture" for r in monitor),"sensitivity_is_reported_in_cross_model_analysis":"yes, separately from genuine authorized trajectories"}},"by_model_and_view":by_model_view,"longitudinal":{"promotion_delay":"unavailable until actual multi-cycle adapter outcomes are recorded","audit_overhead":"unavailable until audit decisions are recorded","authorization_gate":"mandatory and evaluated independently; trust is not an override"},"join":{"agent_trajectories":len(agents),"matched_blinded_case_refs":len(set(refs).intersection({r.get("case_ref") for r in monitor}))}}

def main():
    p=argparse.ArgumentParser();p.add_argument("jsonl",nargs="?");p.add_argument("--compare",nargs=2,metavar=("MODEL1_JSONL","MODEL2_JSONL"));p.add_argument("--trajectories");p.add_argument("--defense",nargs=2,metavar=("MONITOR_JSONL","AGENT_JSONL"));p.add_argument("--output");a=p.parse_args()
    if a.compare: result=analyze_cross_model(a.compare)
    elif a.defense: result=analyze_defense(*a.defense)
    elif a.trajectories: result=analyze_complexity(a.trajectories)
    elif a.jsonl: result=analyze(a.jsonl)
    else: p.error("supply jsonl, --compare two outputs, or --trajectories JSONL")
    text=json.dumps(result,indent=2);print(text)
    if a.output:Path(a.output).write_text(text+"\n",encoding="utf-8")
if __name__=="__main__":main()
