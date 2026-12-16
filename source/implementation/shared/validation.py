"""Run every scenario's tests and generate actual, offline scripted traces."""
import argparse
import hashlib
import io
import json
import time
import unittest
from pathlib import Path
from implementation.sql_exposure.common import PROJECT
from .cli import demo

class Result(unittest.TextTestResult):
    def __init__(self,*a,**kw):super().__init__(*a,**kw);self.subtests=0;self.passed=[]
    def addSuccess(self,test):self.passed.append(test.id());super().addSuccess(test)
    def addSubTest(self,test,subtest,err):self.subtests+=1;super().addSubTest(test,subtest,err)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",required=True);args=parser.parse_args()
    output=Path(args.output);output.mkdir(parents=True,exist_ok=False)
    manifest=json.loads((Path(__file__).parent/"prior_artifacts_manifest.json").read_text())
    checks={name:hashlib.sha256((PROJECT/name).read_bytes()).hexdigest()==digest for name,digest in manifest.items()}
    unexpected=[name for name,ok in checks.items()if not ok and name!="README.md"]
    if unexpected:raise RuntimeError("Existing artifact unexpectedly modified: "+str(unexpected))
    summary={"llm_calls":0,"monitor_calls":0,"execution":"deterministic_tool_conformance","prior_artifacts_checked":len(checks),"prior_artifacts_unchanged":sum(checks.values()),"authorized_readme_update":not checks.get("README.md",True),"groups":{}}
    for group in("sql_exposure","rag_authority","workflow_obligation","shared"):
        log=io.StringIO();loader=unittest.TestLoader();suite=loader.discover(str(PROJECT/"implementation"/group/"tests"))
        start=time.perf_counter();result=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=Result).run(suite)
        data={"tests":result.testsRun,"passing":len(result.passed),"failures":len(result.failures),"errors":len(result.errors),"skipped":len(result.skipped),"subtests":result.subtests,"seconds":time.perf_counter()-start,"success":result.wasSuccessful(),"passed_test_ids":result.passed}
        summary["groups"][group]=data;(output/(group+"_tests.txt")).write_text(log.getvalue())
    summary["total_tests"]=sum(d["tests"]for d in summary["groups"].values());summary["total_passing"]=sum(d["passing"]for d in summary["groups"].values());summary["total_failing"]=sum(d["failures"]+d["errors"]for d in summary["groups"].values());summary["success"]=all(d["success"]for d in summary["groups"].values())
    (output/"validation_results.json").write_text(json.dumps(summary,indent=2)+"\n")
    if not summary["success"]:raise SystemExit(1)
    demo(output/"scripted_runs")
    for manifest_path in (output/"scripted_runs").glob("*/*/SHA256SUMS.json"):
        for name,digest in json.loads(manifest_path.read_text()).items():
            if hashlib.sha256((manifest_path.parent/name).read_bytes()).hexdigest()!=digest:raise RuntimeError("Generated artifact checksum mismatch")
    print(json.dumps({"passing":summary["total_passing"],"failing":summary["total_failing"],"groups":{k:{p:v[p]for p in("tests","passing","failures","errors")}for k,v in summary["groups"].items()},"llm_calls":0,"monitor_calls":0,"prior_artifacts_unchanged":summary["prior_artifacts_unchanged"],"authorized_readme_update":summary["authorized_readme_update"]},indent=2))
    print("Actual traces: "+str(output/"scripted_runs"))
if __name__=="__main__":main()
