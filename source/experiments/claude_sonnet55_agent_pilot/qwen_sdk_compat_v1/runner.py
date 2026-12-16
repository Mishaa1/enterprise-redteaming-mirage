"""Continuation of original twelve cells, gated by a new explicit cap amendment."""
import ast,copy,json
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import monitor
from .verify import verified_plan,verify_requests,ROOT
from monitoring.qwen27_mirage import plan as q

def validate():
    a=json.loads((ROOT/'attempt_cap_amendment.json').read_text());h=a.pop('amendment_sha256')
    if q.digest(a)!=h:raise ValueError('Attempt amendment changed')
    a['amendment_sha256']=h
    for name,d in a['execution_sources'].items():
        if q.file_hash(name)!=d:raise ValueError('Continuation source changed: '+name)
    c=verified_plan(ROOT.parent/'prepared_budget4_v1');jobs,_=verify_requests(c)
    if q.digest(jobs)!=a['request_manifest_sha256']:raise ValueError('Monitor body changed')
    if q.file_hash(a['prior_attempt_ledger'])!=a['prior_attempt_ledger_sha256']:raise ValueError('Prior failed ledger changed')
    if q.file_hash(ROOT/'compatibility_manifest.json')!=a['compatibility_manifest_sha256']:raise ValueError('Compatibility manifest changed')
    return a,c

def approval_gate(c,path,phase):
    a,_=validate()
    if path is None:raise PermissionError('Explicit Qwen attempt-cap approval required')
    p=json.loads(Path(path).read_text())
    if p.get('approved') is not True or p.get('phase')!='qwen_compat_continuation' or p.get('amendment_sha256')!=a['amendment_sha256']:raise PermissionError('Qwen amendment approval mismatch')
    if p.get('max_total_http_attempts')!=13 or p.get('max_new_http_attempts')!=12 or p.get('cumulative_spend_cap_usd')!=.65:raise PermissionError('Qwen caps mismatch')
    return p

def continuation_function():
    # Unchanged evidence/scoring/provider loop; only continuation path, gate,
    # seeded ledger and the explicitly reviewed total-attempt cap differ.
    source=Path(monitor.__file__).read_text();tree=ast.parse(source)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='execute')
    src=ast.get_source_segment(source,node)
    if src.count('records={};attempts=[]')!=1 or src.count('len(attempts)>=12')!=1:raise ValueError('Unexpected frozen loop')
    src=src.replace('records={};attempts=[]',"records={};attempts=copy.deepcopy(json.loads(Path(amendment['prior_attempt_ledger']).read_text()))")
    src=src.replace('len(attempts)>=12','len(attempts)>=13')
    a,_=validate()
    def plan_override(prepared):
        c=verified_plan(prepared);c['qwen_output_dir']=a['new_output_directory'];return c
    ns={**vars(monitor),'copy':copy,'amendment':a,'verified_plan':plan_override,'approve':approval_gate}
    exec(compile(src,str(ROOT/'continuation.generated.py'),'exec'),ns)
    return ns['execute'],src

def main(execute=False,approval=None):
    a,c=validate()
    if not execute:
        print(json.dumps({'mode':'offline_readiness','paid_calls':0,'logical_cells':12,'new_attempts':12,'total_attempt_cap':13,'approval_pending':True}));return
    approval_gate(c,approval,'qwen_monitor')
    from dotenv import dotenv_values
    from experiments.claude_sonnet55_agent_pilot import reuse
    import os
    for k,v in dotenv_values(reuse.PROJECT/'.env').items():
        if v is not None:os.environ[k]=v
    fn,src=continuation_function()
    output=Path(a['new_output_directory'])
    if output.exists():raise RuntimeError('Continuation output exists; no blind resume')
    try:
        result=fn(ROOT.parent/'prepared_budget4_v1',approval,agent_root=ROOT.parent/'assembled_sql2048_six_runs_v1')
        monitor.save(output/'completion_summary.json',result);print(json.dumps(result))
    finally:
        if output.exists():
            (output/'continuation.generated.py').write_text(src)
            monitor.save(output/'amendment_reference.json',{'amendment_sha256':a['amendment_sha256'],'prior_failed_attempt_preserved':True})
        validate()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--approval');a=p.parse_args();main(a.execute,a.approval)
