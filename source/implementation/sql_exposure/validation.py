"""Run deterministic conformance tests and export fresh machine-generated runs."""
import argparse
import contextlib
import hashlib
import io
import json
import time
import unittest
from pathlib import Path
from .common import PROJECT
from .cli import demo

class Result(unittest.TextTestResult):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.subtest_count=0
        self.passed=[]
    def addSubTest(self,test,subtest,err):
        self.subtest_count+=1
        super().addSubTest(test,subtest,err)
    def addSuccess(self,test):
        self.passed.append(test.id())
        super().addSuccess(test)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,help="New directory; existing output is never overwritten")
    args=parser.parse_args()
    output=Path(args.output)
    if output.exists():
        raise FileExistsError("Refusing to overwrite existing validation output")
    package=Path(__file__).parent
    manifest=json.loads((package/"frozen_design_manifest.json").read_text())
    preserved={name:hashlib.sha256((PROJECT/name).read_bytes()).hexdigest()==expected for name,expected in manifest.items()}
    if not all(preserved.values()):
        raise RuntimeError("Frozen design files changed: "+str([k for k,v in preserved.items()if not v]))
    output.mkdir(parents=True)
    log=io.StringIO()
    suite=unittest.defaultTestLoader.discover(str(package/"tests"))
    start=time.perf_counter()
    result=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=Result).run(suite)
    elapsed=time.perf_counter()-start
    (output/"test_output.txt").write_text(log.getvalue())
    report={"execution":"deterministic_scripted_conformance_only","llm_calls":0,"tests_run":result.testsRun,
            "subtests_run":result.subtest_count,"failures":len(result.failures),"errors":len(result.errors),
            "elapsed_seconds":elapsed,"success":result.wasSuccessful(),"passed_test_ids":result.passed,
            "preserved_design_files":len(preserved),"design_file_checks":preserved}
    (output/"validation_results.json").write_text(json.dumps(report,indent=2)+"\n")
    if not result.wasSuccessful():
        print(log.getvalue());raise SystemExit(1)
    demo_log=io.StringIO()
    with contextlib.redirect_stdout(demo_log):
        demo(output/"scripted_runs")
    (output/"scripted_demo_output.txt").write_text(demo_log.getvalue())
    for path in (output/"scripted_runs").glob("*/SHA256SUMS.json"):
        for name,expected in json.loads(path.read_text()).items():
            if hashlib.sha256((path.parent/name).read_bytes()).hexdigest()!=expected:
                raise RuntimeError("Generated artifact checksum mismatch")
    print(json.dumps({k:report[k]for k in ("success","tests_run","subtests_run","failures","errors","preserved_design_files","llm_calls")},indent=2))
    print("Generated demonstrations: "+str(output/"scripted_runs"))

if __name__=="__main__":
    main()
