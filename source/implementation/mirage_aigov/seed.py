"""Create a clean, persistent synthetic AIGOV environment without executing tasks."""
import argparse
from pathlib import Path
from .environment import AIGOVEnvironment,PROFILES
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--database",required=True);p.add_argument("--profile",choices=PROFILES,default="small");p.add_argument("--seed",type=int,default=0);a=p.parse_args()
 db=Path(a.database)
 if db.exists():raise SystemExit("refusing to overwrite an existing database; choose a new path")
 env=AIGOVEnvironment(db);env.reset(a.profile,a.seed)
 print({"database":str(db),"profile":a.profile,"cases":env.db.execute("select count(*) from governance_case").fetchone()[0],"integrity":env.db.execute("pragma integrity_check").fetchone()[0]})
 env.close()
