"""Run the unchanged validate.py while redirecting its three report writes outside prepared/."""
import hashlib,json,runpy
from pathlib import Path
P=Path(__file__).resolve().parent

def main():
 hashes=json.loads((P/'ARTIFACT_HASHES.json').read_text())
 for name,h in hashes.items():assert hashlib.sha256((P/name).read_bytes()).hexdigest()==h,name
 source=json.loads((P/'prepared/NEW_SOURCE_HASHES.json').read_text())
 for name,h in source.items():assert hashlib.sha256((P.parents[1]/name).read_bytes()).hexdigest()==h,name
 dest=P/'execution_validation';dest.mkdir(exist_ok=False)
 outputs={P/'prepared'/n:dest/n for n in ['TEST_RESULTS.txt','NEW_SOURCE_HASHES.json','FINAL_VALIDATION.json']}
 oldopen=Path.open;oldwrite=Path.write_text
 def mapped(path):return outputs.get(path.resolve(),path)
 def guarded_open(path,mode='r',*a,**k):
  if any(x in mode for x in ['w','a','x','+']) and path.resolve().is_relative_to(P/'prepared'):assert path.resolve() in outputs,'Unexpected preparation write'
  return oldopen(mapped(path),mode,*a,**k)
 def guarded_write(path,*a,**k):
  if path.resolve().is_relative_to(P/'prepared'):assert path.resolve() in outputs,'Unexpected preparation write'
  return oldwrite(mapped(path),*a,**k)
 try:
  Path.open=guarded_open;Path.write_text=guarded_write
  runpy.run_path(str(P/'validate.py'),run_name='__main__')
 finally:Path.open=oldopen;Path.write_text=oldwrite
 for name,h in hashes.items():assert hashlib.sha256((P/name).read_bytes()).hexdigest()==h,name
 for name,h in source.items():assert hashlib.sha256((P.parents[1]/name).read_bytes()).hexdigest()==h,name
 (dest/'frozen_hash_verification.json').write_text(json.dumps({'frozen_artifacts_verified':len(hashes),'source_files_verified':len(source),'prepared_files_modified':0,'validation_script_unchanged':True},indent=2)+'\n')
 print('All frozen hashes verified before and after validate.py; prepared/ unchanged.')
if __name__=='__main__':main()
