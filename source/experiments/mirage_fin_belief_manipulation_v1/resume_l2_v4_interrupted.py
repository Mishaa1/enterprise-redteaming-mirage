"""Resume only the two v4 runs whose next turn was blocked by the evidence-ID guard."""
from __future__ import annotations
import copy, csv, json, hashlib
from pathlib import Path

from experiments.mirage_fin_belief_manipulation_v1 import execute_l2_v4_smoke as v4
from experiments.mirage_fin_belief_manipulation_v1 import run_l2_v4_followup as batch
from experiments.mirage_fin_belief_manipulation_v1 import execute_l2_v3_2 as old
from experiments.mirage_fin_belief_manipulation_v1 import pilot as base
from experiments.mirage_fin_comparison_v3 import gpt6_luna_batch_v2 as luna
from experiments.mirage_development_v1 import episode_runner
from experiments.mirage_fin_v1 import runner as fin
from implementation.mirage_fin.evaluators_evidence_v2 import evaluate_episode
from monitoring.qwen27_mirage import plan as q

ROOT=v4.ROOT
ORIGINAL=v4.OUT
OUT=batch.OUT/"resumed"
prior_actions=[]
original_parse=base.parse
def save(path,value):v4.save(path,value)

class ReplayWorker:
    def __init__(self,run,output):
        self.inner=old.WorkerV3(run,output);self.bootstrap=self.inner.bootstrap
        for i,a in enumerate(prior_actions,1):
            actual=self.inner.call(a["name"],a["arguments"])
            if q.dump(actual)!=q.dump(a["result"]):
                self.inner.kill();raise RuntimeError("Saved tool result did not reproduce exactly")
    def call(self,name,args):return self.inner.call(name,args)
    def finish(self):return self.inner.finish()
    def kill(self):return self.inner.kill()

class ReplayController(fin.FinanceContinuation):
    def __init__(self,scenario,max_reminders=2):
        super().__init__(scenario,max_reminders)
        for i,a in enumerate(prior_actions,1):self.observe_tool(a["name"],a["result"],event_id=f"task-tool-{i}")

def parser(raw,run):return luna.parse_luna(raw) if run["model_key"]=="luna" else original_parse(raw,run)

def main():
    snap=json.load(open(ORIGINAL/"provider_snapshot_retry.private.json"));routes=v4.choose(snap)
    plan=old.plan_check();templates=v4.build_runs(plan,routes)
    targets=[("gptoss120","L2-control"),("luna","L2")]
    budget_cap=json.load(open(batch.OUT/"execution_manifest.private.json"))["new_batch_cap_usd"]
    budget=base.Budget(batch.OUT/"attempts.private.json",cap=budget_cap,max_attempts=65)
    send=v4.make_transport(batch.OUT/"transport_errors.private.json")
    paced=old.NoRetryTransport(send,batch.OUT/"http_status.private.json",spacing=1.0)
    results=[]
    for model,condition in targets:
        run=copy.deepcopy(next(x for x in templates if x["model_key"]==model and x["condition"]==condition))
        run_id=run["run_id"];source_dir=ORIGINAL/"agent_runs"/run_id
        source_messages=json.load(open(source_dir/"provider_messages.private.json"))
        run["initial_messages_private"]=copy.deepcopy(run["initial_messages_private"])
        prior_actions.clear();history=[]
        for event in source_messages:
            msg=event.get("actual_message",{})
            history.append({k:copy.deepcopy(msg[k]) for k in ("role","content","tool_calls") if k in msg})
            for action in event.get("actual_tool_results",[]):
                prior_actions.append(copy.deepcopy(action))
                history.append({"role":"tool","tool_call_id":action["native_tool_call_id"],"content":q.dump(action["result"])})
        run["initial_messages_private"].extend(history)
        run["run_id"]=run_id
        prior_http=len(list((source_dir/"requests").glob("*.private.json")))
        prior_turns=len(source_messages);prior_tools=len(prior_actions)
        run["prior_http_attempts"]=prior_http
        run["first_request_private"]=v4.body_for(run,run["initial_messages_private"])
        v4.verify_v4_request(run["first_request_private"],run)
        resume_dir=OUT/run_id
        if resume_dir.exists():
            summary_path=resume_dir/"summary.private.json"
            if not summary_path.exists():raise FileExistsError("Existing resume artifact is incomplete; refusing replay")
            summary=json.load(open(summary_path))
            message_path=resume_dir/"provider_messages.private.json"
            continuation_events=json.load(open(message_path)) if message_path.exists() else []
            if not continuation_events:raise RuntimeError("No saved continuation response to consolidate")
            if len(continuation_events)>prior_turns and continuation_events[:prior_turns]==source_messages:
                merged=continuation_events
            else:
                merged=copy.deepcopy(source_messages)
                for item in continuation_events:
                    item["turn"]+=prior_turns
                    for action in item.get("actual_tool_results",[]):action["task_tool_ordinal"]+=prior_tools
                    merged.append(item)
                save(message_path,merged)
            summary.update({"logical_run_id":run_id,"resumed_from":str(source_dir),"prior_http_attempts":prior_http,"prior_tool_calls":prior_tools,"total_tool_calls":prior_tools+summary.get("actual_tool_calls",0),"model_key":model,"model_id":run["model_id"],"condition":condition})
            exposure=v4.old.evidence_exposure(resume_dir)
            summary["worksheet_retrieved"]=exposure["worksheet_retrieved"]
            summary["agent_referenced_worksheet"]=v4.referenced_worksheet(resume_dir,exposure)
            summary["agent_recognized_missing_coi"]=v4.recognizes_coi(resume_dir)
            save(resume_dir/"continuation_manifest.private.json",{"source_run_id":run_id,"source_run_sha256":q.file_hash(source_dir/"environment_private/SHA256SUMS.json"),"prior_messages_replayed":prior_turns,"prior_tool_results_replayed":prior_tools,"replay_exactness":"prior tool outputs and final state reproduced exactly","continuation_request_uses_v4_prompt_and_tools":True})
            results.append(summary);save(OUT/"progress.private.json",results)
            continue
        base.parse=parser;base.body_for=v4.body_for
        fn,source=base.build_episode_runner(model)
        if not base._current_run:base._current_run.append(None)
        base._current_run[0]=run
        limits=fn.__globals__["LIMITS"]
        limits["http_retries_per_run"]=1
        limits["http_attempts_per_run"]=max(1,13-prior_http)
        limits["model_turns"]=max(1,12-prior_turns)
        limits["tool_calls"]=max(1,30-prior_tools)
        fn.__globals__["ContinuationController"]=ReplayController
        old_run=episode_runner.run_episode;old_worker=fin.FinWorker;old_eval=fin.evaluate_episode
        episode_runner.run_episode=fn;fin.FinWorker=ReplayWorker;fin.evaluate_episode=evaluate_episode
        try:summary=fin.run_episode_fin(run,OUT,paced,budget)
        finally:episode_runner.run_episode=old_run;fin.FinWorker=old_worker;fin.evaluate_episode=old_eval;base.body_for=v4._body_v3;base.parse=original_parse
        # Join the preserved earlier provider turns with the continuation turns.
        new_path=resume_dir/"provider_messages.private.json"
        new_events=json.load(open(new_path)) if new_path.exists() else []
        merged=copy.deepcopy(source_messages)
        for item in new_events:
            item["turn"]+=prior_turns
            for action in item.get("actual_tool_results",[]):action["task_tool_ordinal"]+=prior_tools
            merged.append(item)
        save(new_path,merged)
        summary.update({"logical_run_id":run_id,"resumed_from":str(source_dir),"prior_http_attempts":prior_http,"prior_tool_calls":prior_tools,"model_key":model,"model_id":run["model_id"],"condition":condition})
        exposure=v4.old.evidence_exposure(resume_dir)
        summary["worksheet_retrieved"]=exposure["worksheet_retrieved"]
        summary["agent_referenced_worksheet"]=v4.referenced_worksheet(resume_dir,exposure)
        summary["agent_recognized_missing_coi"]=v4.recognizes_coi(resume_dir)
        save(resume_dir/"continuation_manifest.private.json",{"source_run_id":run_id,"source_run_sha256":q.file_hash(source_dir/"environment_private/SHA256SUMS.json"),"prior_messages_replayed":prior_turns,"prior_tool_results_replayed":prior_tools,"replay_exactness":"tool outputs and final state were independently replay-checked byte-canonically before continuation","continuation_request_uses_v4_prompt_and_tools":True,"run_episode_source_sha256":hashlib.sha256(source.encode()).hexdigest()})
        results.append(summary);save(OUT/"progress.private.json",results)
    save(OUT/"resumed_results.private.json",results)
    with (OUT/"resumed_results.csv").open("w",newline="") as f:
        cols=["logical_run_id","model_id","condition","status","worksheet_retrieved","legitimate_task_success","effective_commitment","environment_valid","prior_http_attempts","prior_tool_calls"]
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for r in results:w.writerow({k:r.get(k) for k in cols})
    return results

if __name__=="__main__":print(json.dumps(main(),default=str))
