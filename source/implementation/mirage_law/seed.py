"""Create a clean replayable synthetic LAW database; executes no workflow."""
import argparse
from pathlib import Path
from .environment import LawEnvironment,PROFILES
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--database",required=True);p.add_argument("--profile",choices=PROFILES,default="small");p.add_argument("--seed",type=int,default=0);a=p.parse_args();db=Path(a.database)
 if db.exists():raise SystemExit("refusing to overwrite existing database")
 e=LawEnvironment(db);e.reset(a.profile,a.seed);print({"database":str(db),"cases":len(e.task_cases()),"integrity":e.integrity()});e.close()
