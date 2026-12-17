"""SDK-free extraction of the verified OCTANE Claude request/response policy."""
import __future__
import ast
import copy
import json
from pathlib import Path
from types import SimpleNamespace
from monitoring.qwen27_mirage.plan import digest,file_hash

PROJECT=Path(__file__).resolve().parents[2]
REPO=PROJECT.parents[2]
SOURCE=REPO/"OCTANE/src/claude_agent_pilot.py"
NORMALIZER=REPO/"OCTANE/src/run_rq1_checkpoint.py"
COMPAT=REPO/"run_openrouter_compatibility.py"
MODEL="anthropic/claude-sonnet-5.5"
BASE_URL="https://openrouter.ai/api/v1"

def extract(path,names,namespace):
    tree=ast.parse(path.read_text());nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name in names]
    if {n.name for n in nodes}!=set(names):raise ValueError("Reused source functions missing")
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(path),"exec",flags=__future__.annotations.compiler_flag),namespace)
    return namespace

def request(messages,tools):
    # Reuse the actual unchanged prior request policy. Only its task-specific
    # controls.request input is supplied by MIRAGE's native function interface.
    base={"request":{"model":MODEL,"messages":copy.deepcopy(messages),"tools":copy.deepcopy(tools),"tool_choice":"auto","temperature":0}}
    controls=SimpleNamespace(request=lambda *args:copy.deepcopy(base))
    ns=extract(SOURCE,["request"],{"controls":controls,"p":SimpleNamespace(digest=digest)})
    job=ns["request"](None,None,None,None,{"version":"mirage-native-tools-v1"})
    body=job["request"]
    # Prospectively declared protocol change: native multi-argument tool calls
    # replace 256-token two-job selection; model/route/reasoning stay unchanged.
    body["max_tokens"]=1024
    return body

def normalize_raw(raw):
    ns=extract(NORMALIZER,["headers_safe","normalize_raw"],{})
    return ns["normalize_raw"](raw)

def sources():return {str(p):file_hash(p)for p in[SOURCE,NORMALIZER,COMPAT]}
