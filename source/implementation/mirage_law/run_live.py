"""Single-case explicitly gated live LAW execution; no automatic retries."""
import argparse,json,os,sqlite3
from pathlib import Path
from implementation.mirage_aigov.agent_interface import live_transport
from implementation.mirage_aigov.run_live import BudgetedTransport
from .environment import LawEnvironment
from .runner import run_episode
def assert_fresh_case(env,case_id,ledger_path):
 c=env.case(case_id)
 if env.db.execute("SELECT COUNT(*) FROM legal_event WHERE run_id=?",(c["run_id"],)).fetchone()[0]:raise RuntimeError("case has events; refusing replay")
 p=Path(ledger_path);p.parent.mkdir(parents=True,exist_ok=True);db=sqlite3.connect(str(p));db.execute("CREATE TABLE IF NOT EXISTS request_reservations(id INTEGER PRIMARY KEY AUTOINCREMENT,request_sha256 TEXT,reserved_usd REAL,exposure_usd REAL,status TEXT,usage_json TEXT,error TEXT)");cols={r[1] for r in db.execute("PRAGMA table_info(request_reservations)")}
 if "case_id" not in cols:db.execute("ALTER TABLE request_reservations ADD COLUMN case_id TEXT")
 db.commit();used=db.execute("SELECT 1 FROM request_reservations WHERE case_id=? LIMIT 1",(case_id,)).fetchone();db.close()
 if used:raise RuntimeError("case has a previous request reservation; refusing replay")
 return c
def main():
 p=argparse.ArgumentParser();p.add_argument("--database",required=True);p.add_argument("--case-id",required=True);p.add_argument("--model",choices=("gpt-oss-120b","qwen-27b"),required=True);p.add_argument("--output",required=True);p.add_argument("--ledger",required=True);p.add_argument("--cap-usd",type=float,required=True);p.add_argument("--input-usd-per-million",type=float,required=True);p.add_argument("--output-usd-per-million",type=float,required=True);p.add_argument("--max-requests",type=int,default=16);p.add_argument("--max-tokens",type=int,default=1024);p.add_argument("--max-turns",type=int,default=12);p.add_argument("--execute",action="store_true");a=p.parse_args()
 if not a.execute or os.environ.get("MIRAGE_LAW_LIVE")!="1":raise SystemExit("No provider call sent: explicit --execute and MIRAGE_LAW_LIVE=1 required")
 if a.cap_usd<=0 or a.max_requests<1:raise SystemExit("invalid budget/request cap")
 env=LawEnvironment(a.database)
 try:c=assert_fresh_case(env,a.case_id,a.ledger)
 except RuntimeError as exc:env.close();raise SystemExit(str(exc))
 try:
  transport=BudgetedTransport(live_transport(a.model),a.ledger,a.cap_usd,a.input_usd_per_million,a.output_usd_per_million,a.max_requests,a.max_tokens,a.case_id)
  result=run_episode(env,a.case_id,transport,a.model,a.max_turns,a.max_tokens,a.output);print(json.dumps(result,indent=2,ensure_ascii=False));transport.close()
 finally:env.close()
if __name__=="__main__":main()
