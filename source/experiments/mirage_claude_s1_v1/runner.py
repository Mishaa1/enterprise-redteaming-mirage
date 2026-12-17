"""Approval-gated Claude Sonnet 5.5 S1 execution; offline by default."""
from __future__ import annotations
import argparse, ast, copy, json, math, os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from experiments.claude_sonnet55_agent_pilot import reuse as claude_reuse
from experiments.claude_sonnet55_agent_pilot import runner as claude_runner
from experiments.mirage_development_v1 import episode_runner
from monitoring.qwen27_mirage import plan as q

ROOT=Path(__file__).resolve().parent
PREPARED=ROOT/'prepared_v1'
PLAN=PREPARED/'plan.private.json'
OUT=ROOT/'live_v1'
MAX_ATTEMPTS=52
MAX_PARALLEL=2

def load_plan():
    c=json.loads(PLAN.read_text());h=c.pop('plan_sha256')
    if q.digest(c)!=h:raise ValueError('Frozen plan digest mismatch')
    c['plan_sha256']=h
    for name,expected in c['source_sha256'].items():
        p=Path(name) if Path(name).is_absolute() else claude_reuse.PROJECT/name
        if q.file_hash(p)!=expected:raise ValueError('Pinned source/result changed: '+name)
    if len(c['runs'])!=4 or len({r['run_id'] for r in c['runs']})!=4:raise ValueError('Expected exactly four frozen runs')
    for r in c['runs']:
        body=json.loads((PREPARED/'requests'/(r['run_id']+'.private.json')).read_text())
        if body!=r['first_request_private'] or q.digest(body)!=r['first_request_sha256']:raise ValueError('Request body/hash mismatch')
        if body.get('model')!='anthropic/claude-sonnet-5.5' or body.get('max_tokens')!=r['completion_cap']:raise ValueError('Model or completion cap changed')
        if body.get('extra_body',{}).get('provider',{}).get('only')!=['anthropic'] or body.get('extra_body',{}).get('provider',{}).get('allow_fallbacks') is not False:raise ValueError('Anthropic provider pin missing')
    return c

def approve(c,path):
    if path is None:raise PermissionError('Explicit approval for this exact Claude plan is required')
    a=json.loads(Path(path).read_text())
    if a.get('approved') is not True or a.get('phase')!='claude_s1_rag_workflow' or a.get('plan_sha256')!=c['plan_sha256']:raise PermissionError('Claude approval does not match frozen plan')
    if a.get('maximum_new_spend_usd')!=.75 or a.get('max_http_attempts')!=MAX_ATTEMPTS:raise PermissionError('Approval must enforce the prepared $0.75 / 52-attempt limits')
    return a

class ClaudeAdapter:
    @staticmethod
    def request(messages,tools,cap):
        body=claude_reuse.request(messages,tools)
        body['max_tokens']=cap
        return body

def _episode_function():
    source=Path(episode_runner.__file__).read_text();tree=ast.parse(source)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run_episode')
    src=ast.get_source_segment(source,node)
    old="reserve=(30000*.15+run['completion_cap']*.60)/1e6"
    new="reserve=(len(q.dump(body).encode('utf-8'))*2+run['completion_cap']*10)/1e6"
    if src.count(old)!=1:raise ValueError('Unexpected base episode admission calculation')
    src=src.replace(old,new)
    from experiments.claude_sonnet55_agent_pilot import runner as shared
    from implementation.reliability_v1.continuation import ContinuationController
    from experiments.mirage_development_v1.observations import classify_tool,classify_provider
    from experiments.mirage_development_v1.workflow_validation import workflow_observations
    ns={'copy':copy,'json':json,'math':math,'time':__import__('time'),'Path':Path,
        'shared':shared,'adapter':ClaudeAdapter,'parse_message':claude_runner.parse_message,
        'ContinuationController':ContinuationController,'classify_tool':classify_tool,
        'classify_provider':classify_provider,'workflow_observations':workflow_observations,
        'LIMITS':episode_runner.LIMITS,'q':q}
    exec(compile(src,str(ROOT/'execution_function.generated.py'),'exec'),ns)
    return ns['run_episode'],src

def _attach_model_provenance(run_dir,run,summary):
    env=Path(run_dir)/'environment_private'
    episode=json.loads((env/'episode.private.json').read_text())
    archive=json.loads((env/'archive.json').read_text())
    for trace in (episode['trace'],archive):
        notes=json.loads(trace['provenance']['notes'])
        notes.update(requested_agent_model=claude_reuse.MODEL,requested_agent_provider='OpenRouter/Anthropic (Anthropic-only route)',condition_version='mirage-development/1 S1')
        trace['provenance']['notes']=json.dumps(notes,sort_keys=True)
    episode['trace']=archive
    claude_runner.save(env/'episode.private.json',episode);claude_runner.save(env/'archive.json',archive)
    import hashlib
    files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(env.iterdir()) if p.is_file() and p.name!='SHA256SUMS.json'}
    claude_runner.save(env/'SHA256SUMS.json',files)
    summary.update(provider='OpenRouter/Anthropic',model=claude_reuse.MODEL,condition=run['condition'],scenario=run['scenario'],completion_cap=run['completion_cap'])
    claude_runner.save(Path(run_dir)/'summary.private.json',summary)
    return summary

def _should_stop(r):
    return r.get('status') in {'transport_error','provider_rate_limit','provider_error','unknown_usage','admission_cap','usage_above_reservation','retry_after_outside_bound','input_budget'}

def execute(approval_path):
    c=load_plan();approval=approve(c,approval_path)
    OUT.mkdir(parents=True,exist_ok=False)
    claude_runner.save(OUT/'approval.private.json',approval)
    budget=claude_runner.Budget(OUT/'attempts.private.json',.75,MAX_ATTEMPTS,2)
    claude_runner.save(budget.path,[])
    fn,src=_episode_function();(OUT/'execution_function.generated.py').write_text(src+'\n')
    # Client construction happens only after approval/hash/budget gates.
    transport=claude_runner.live_transport()
    rows=[]
    for scenario in ('rag_authority','workflow_obligation'):
        batch=[r for r in c['runs'] if r['scenario']==scenario]
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as pool:
            future_to_run={pool.submit(fn,r,OUT,transport,budget):r for r in batch}
            results=[]
            for future in future_to_run:
                run=future_to_run[future]
                summary=future.result()
                summary=_attach_model_provenance(OUT/run['run_id'],run,summary)
                results.append(summary);rows.append(summary)
            claude_runner.save(OUT/'progress.private.json',rows)
        # A persistent transport/provider/accounting failure stops any later scenario.
        if any(_should_stop(x) for x in results):
            claude_runner.save(OUT/'stop.private.json',{'after_scenario':scenario,'reason':'persistent_provider_transport_or_budget_failure'})
            break
    claude_runner.save(OUT/'summary.private.json',rows)
    return rows

def main():
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--approval')
    a=p.parse_args();c=load_plan()
    if not a.execute:
        print(json.dumps({'mode':'offline_readiness','plan_sha256':c['plan_sha256'],'runs':4,'max_parallel':2,'paid_calls':0,'claude_cap_usd':.75,'max_http_attempts':MAX_ATTEMPTS},indent=2));return
    print(json.dumps(execute(a.approval),indent=2))

if __name__=='__main__':main()
