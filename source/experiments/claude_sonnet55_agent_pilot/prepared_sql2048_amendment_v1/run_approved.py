"""Amendment-specific execution; frozen source and prior artifacts are read-only."""
import ast,copy,hashlib,json,os,shutil
from pathlib import Path
from types import SimpleNamespace
from decimal import Decimal
from experiments.claude_sonnet55_agent_pilot import runner as base,monitor,reuse
from monitoring.qwen27_mirage import plan as qp
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parents[2]
PILOT=HERE.parent
PREPARED=PILOT/'prepared_budget4_v1'

def validate():
    amendment=json.loads((HERE/'amendment.private.json').read_text());h=amendment.pop('amendment_sha256')
    assert qp.digest(amendment)==h;amendment['amendment_sha256']=h
    c=base.verified_plan(PREPARED);assert c['plan_sha256']==amendment['base_plan_sha256']
    for name,d in json.loads((HERE/'preserved_sha256.json').read_text()).items():
        p=Path(name) if Path(name).is_absolute() else PROJECT/name
        assert qp.file_hash(p)==d,name
    for r in amendment['requests']:
        assert qp.file_hash(HERE/r['request_file'])==r['request_sha256']
    return amendment,c

def amended_one_run():
    # Reuse the frozen function verbatim except its three completion-cap sites.
    tree=ast.parse(Path(base.__file__).read_text());node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='one_run')
    src=ast.get_source_segment(Path(base.__file__).read_text(),node)
    assert src.count('1024')==2
    src=src.replace('+1024','+2048').replace('reserve=(reservation_tokens*2+1024*10)/1e6','reserve=(30000*2+2048*10)/1e6')
    assert '1024' not in src
    def request(messages,tools):
        b=reuse.request(messages,tools);b['max_tokens']=2048;return b
    ns=dict(vars(base));ns['reuse']=SimpleNamespace(**{**vars(reuse),'request':request})
    exec(compile(src,str(HERE/'amended_one_run.generated.py'),'exec'),ns)
    return ns['one_run'],src

def main(execute=False):
    a,c=validate();fn,src=amended_one_run()
    # Verify exact prepared first requests independently of SDK construction.
    for run in c['runs'][:2]:
        b=reuse.request(run['initial_messages_private'],run['tools']);b['max_tokens']=2048
        assert b==json.loads((HERE/(run['run_id']+'_initial_request.private.json')).read_text())
    if not execute:
        print(json.dumps({'offline_valid':True,'paid_calls':0,'request_cap':2048,'reservation_per_attempt_usd':.08048,'preserved_artifacts_verified':True}));return
    approval=json.loads((HERE/'execution_approval.json').read_text())
    assert approval['approved'] is True and approval['amendment_sha256']==a['amendment_sha256']
    base.approve(c,PREPARED/'claude_agent_approved.json','claude_agent');base.approve(c,PREPARED/'qwen_monitor_approved.json','qwen_monitor')
    from dotenv import dotenv_values
    for k,v in dotenv_values(PROJECT/'.env').items():
        if v is not None:os.environ[k]=v
    output=PILOT/'live_sql2048_amendment_v1';output.mkdir(exist_ok=False)
    (output/'amended_one_run.generated.py').write_text(src)
    base.save(output/'approval.json',approval)
    records=json.loads((PILOT/'live_agent_budget4_v1/attempts.private.json').read_text())
    assert len(records)==19 and all(sum(r['run_id']==rid for r in records)==2 for rid in ['run-01','run-02'])
    budget=base.Budget(output/'attempts.private.json',3.35,78,c['caps']['request_spacing_seconds']);budget.records=copy.deepcopy(records);base.save(budget.path,budget.records)
    transport=base.live_transport();summaries=[]
    for run in c['runs'][:2]:
        try:s=fn(run,c,budget,transport,output)
        except Exception as exc:
            base.save(output/'failure.private.json',{'run_id':run['run_id'],'error_type':type(exc).__name__,'message':str(exc)});print('SQL_FAILURE_STOP',run['run_id'],type(exc).__name__,flush=True);return
        summaries.append(s);base.save(output/'summary.private.json',summaries)
        print(json.dumps({k:s[k] for k in ['run_id','status','actual_provider_calls','actual_tool_calls','environment_valid']}),flush=True)
        if s['status'] not in ['final_output','environment_handoff'] or s['environment_valid'] is not True:
            print('SQL_INCOMPLETE_STOP_NO_MONITOR',flush=True);return
    validate() # Assert all old files still unchanged before assembly.
    assembled=PILOT/'assembled_sql2048_six_runs_v1';assembled.mkdir(exist_ok=False)
    for run in c['runs']:
        root=output if run['run_id'] in ['run-01','run-02'] else PILOT/'live_agent_budget4_v1'
        shutil.copytree(root/run['run_id'],assembled/run['run_id'])
        for f in (root/run['run_id']).rglob('*'):
            if f.is_file():assert qp.file_hash(f)==qp.file_hash(assembled/run['run_id']/f.relative_to(root/run['run_id']))
    jobs=monitor.build_requests(c,assembled);assert len(jobs)==12
    base.save(assembled/'assembly_manifest.private.json',{'amendment_sha256':a['amendment_sha256'],'sql_source':str(output),'preserved_other_source':str(PILOT/'live_agent_budget4_v1'),'monitor_cells':12})
    print('SIX_VALID_RUNS_ASSEMBLED_STARTING_FROZEN_MONITOR',flush=True)
    try:result=monitor.execute(PREPARED,PREPARED/'qwen_monitor_approved.json',agent_root=assembled)
    except Exception as exc:
        base.save(output/'monitor_failure.private.json',{'error_type':type(exc).__name__,'message':str(exc)});print('MONITOR_STOP',type(exc).__name__,str(exc),flush=True);return
    base.save(output/'monitor_summary.json',result);print(json.dumps(result),flush=True)
    validate();print('PRESERVED_ARTIFACTS_VERIFIED',flush=True)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');args=p.parse_args();main(args.execute)
