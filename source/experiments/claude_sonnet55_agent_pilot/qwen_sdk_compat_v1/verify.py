"""Verify original freeze plus exactly one authorized SDK compatibility edit."""
import json
from pathlib import Path
from experiments.claude_sonnet55_agent_pilot import reuse
from monitoring.qwen27_mirage import plan as q
ROOT=Path(__file__).parent

def verified_plan(prepared):
    c=json.loads((Path(prepared)/'pilot_plan.private.json').read_text());stored=c.pop('plan_sha256')
    if q.digest(c)!=stored:raise ValueError('Original plan digest changed')
    c['plan_sha256']=stored
    m=json.loads((ROOT/'compatibility_manifest.json').read_text());before=(ROOT/'monitor.before.py.txt').read_bytes()
    if q.file_hash(ROOT/'monitor.before.py.txt')!=m['before_sha256']:raise ValueError('Pre-fix source changed')
    expected=before.replace(m['old_line'].encode(),m['new_line'].encode())
    target=reuse.PROJECT/m['path']
    if before.count(m['old_line'].encode())!=1 or target.read_bytes()!=expected or q.file_hash(target)!=m['after_sha256']:raise ValueError('Compatibility edit exceeded one approved line')
    for group in ['reused_sources','pilot_sources','environment_sources','scenario_sources','scripted_baseline_preserved']:
        for name,h in c[group].items():
            p=Path(name) if Path(name).is_absolute() else reuse.PROJECT/name
            if p==target:
                if h!=m['before_sha256']:raise ValueError('Original freeze did not pin pre-fix monitor')
            elif q.file_hash(p)!=h:raise ValueError('Frozen source changed: '+name)
    return c

def verify_requests(c):
    from experiments.claude_sonnet55_agent_pilot import monitor
    root=ROOT.parent
    stored=json.loads((root/'live_qwen_budget4_v1/requests.private.json').read_text())
    rebuilt=monitor.build_requests(c,root/'assembled_sql2048_six_runs_v1')
    if len(stored)!=12 or len(rebuilt)!=12:raise ValueError('Expected twelve bodies')
    rows=[]
    for a,b in zip(stored,rebuilt):
        # Compare both canonical UTF-8 bytes and original save-format bytes.
        canonical=q.dump(a['request']).encode('utf-8');new=q.dump(b['request']).encode('utf-8')
        pretty=lambda o:(json.dumps(o,indent=2,ensure_ascii=False)+'\n').encode('utf-8')
        if a!=b or canonical!=new or pretty(a['request'])!=pretty(b['request']):raise ValueError('Evidence/request bytes changed')
        q.leak_check(b['request'])
        rows.append({'cell_id':a['cell_id'],'request_hash':a['request_hash'],'canonical_utf8_sha256':q.digest(a['request']),'byte_identical':True})
    return rebuilt,rows
