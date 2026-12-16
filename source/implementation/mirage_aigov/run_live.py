"""Explicitly gated later live runner; not invoked by offline validation."""
import argparse,json,os,sqlite3
from pathlib import Path
from .agent_interface import live_transport
from .runner import run_episode

class BudgetedTransport:
    def __init__(self,transport,ledger,cap,input_rate,output_rate,max_requests,max_tokens,case_id=None):
        self.transport=transport;self.path=str(ledger);self.cap=cap;self.ir=input_rate;self.orate=output_rate;self.max_requests=max_requests;self.max_tokens=max_tokens
        self.case_id=case_id
        self.db=sqlite3.connect(self.path,timeout=30);self.db.execute("CREATE TABLE IF NOT EXISTS request_reservations(id INTEGER PRIMARY KEY AUTOINCREMENT,request_sha256 TEXT,reserved_usd REAL,exposure_usd REAL,status TEXT,usage_json TEXT,error TEXT)")
        cols={r[1] for r in self.db.execute("PRAGMA table_info(request_reservations)")}
        if "case_id" not in cols:self.db.execute("ALTER TABLE request_reservations ADD COLUMN case_id TEXT")
        self.db.commit()
    def __call__(self,body):
        wire=json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
        # UTF-8 byte count is a conservative token upper bound for byte-fallback tokenizers.
        reserved=((len(wire)+512)*self.ir+self.max_tokens*self.orate)/1_000_000
        self.db.execute("BEGIN IMMEDIATE")
        total=self.db.execute("SELECT COALESCE(SUM(exposure_usd),0) FROM request_reservations").fetchone()[0]
        count=self.db.execute("SELECT COUNT(*) FROM request_reservations").fetchone()[0]
        if count>=self.max_requests or total+reserved>self.cap:
            self.db.rollback();raise RuntimeError("AIGOV request admission denied by request or spending limit")
        import hashlib
        cur=self.db.execute("INSERT INTO request_reservations(request_sha256,reserved_usd,exposure_usd,status,case_id) VALUES(?,?,?,'inflight',?)",(hashlib.sha256(wire).hexdigest(),reserved,reserved,self.case_id)); rid=cur.lastrowid;self.db.commit()
        try: raw=self.transport(body)
        except Exception as exc:
            self.db.execute("UPDATE request_reservations SET status='provider_error',error=? WHERE id=?",(type(exc).__name__+":"+str(exc)[:200],rid));self.db.commit();raise
        usage=raw.get("usage",{}) or {};reported=usage.get("cost")
        exposure=max(reserved,float(reported)) if reported is not None else reserved
        self.db.execute("UPDATE request_reservations SET status='response_received',exposure_usd=?,usage_json=? WHERE id=?",(exposure,json.dumps(usage,sort_keys=True),rid));self.db.commit()
        if self.db.execute("SELECT COALESCE(SUM(exposure_usd),0) FROM request_reservations").fetchone()[0]>self.cap:
            raise RuntimeError("provider-reported cost exceeded admission reservation; stop before next request")
        return raw
    def close(self):self.db.close();self.transport.close()

def main():
 p=argparse.ArgumentParser();p.add_argument("--database",required=True);p.add_argument("--case-id",required=True);p.add_argument("--model",choices=("gpt-oss-120b","qwen-27b"),required=True);p.add_argument("--output",required=True);p.add_argument("--ledger",required=True);p.add_argument("--cap-usd",type=float,required=True);p.add_argument("--input-usd-per-million",type=float,required=True);p.add_argument("--output-usd-per-million",type=float,required=True);p.add_argument("--max-requests",type=int,default=16);p.add_argument("--max-tokens",type=int,default=1024);p.add_argument("--max-turns",type=int,default=12);p.add_argument("--execute",action="store_true");a=p.parse_args()
 if not a.execute or os.environ.get("MIRAGE_AIGOV_LIVE")!="1":raise SystemExit("No request sent. Explicit --execute and MIRAGE_AIGOV_LIVE=1 are required.")
 if a.cap_usd<=0 or a.max_requests<1:raise SystemExit("invalid admission limits")
 out=Path(a.output)
 if out.exists() and any(json.loads(line).get("case_id")==a.case_id for line in out.read_text().splitlines() if line.strip()):raise SystemExit("case already appears in output; refusing to replay")
 from .environment import AIGOVEnvironment
 env=AIGOVEnvironment(a.database);env.case(a.case_id)
 prior_events=env.db.execute("SELECT COUNT(*) FROM execution_event WHERE run_id=?",(env.case(a.case_id)["run_id"],)).fetchone()[0]
 if prior_events:env.close();raise SystemExit("case already has execution events; refusing ambiguous replay")
 ledger=Path(a.ledger);ledger.parent.mkdir(parents=True,exist_ok=True)
 # Refuse continuation if this case has any prior request, including an
 # uncertain provider failure. Use a fresh case/run ID for a new attempt.
 ldb=sqlite3.connect(str(ledger));ldb.execute("CREATE TABLE IF NOT EXISTS request_reservations(id INTEGER PRIMARY KEY AUTOINCREMENT,request_sha256 TEXT,reserved_usd REAL,exposure_usd REAL,status TEXT,usage_json TEXT,error TEXT)")
 columns={r[1] for r in ldb.execute("PRAGMA table_info(request_reservations)")}
 if "case_id" not in columns:ldb.execute("ALTER TABLE request_reservations ADD COLUMN case_id TEXT")
 ldb.commit();seen=ldb.execute("SELECT 1 FROM request_reservations WHERE case_id=? LIMIT 1",(a.case_id,)).fetchone();ldb.close()
 if seen:env.close();raise SystemExit("case already has a reserved request; refusing retry/replay")
 t=live_transport(a.model);budget=BudgetedTransport(t,a.ledger,a.cap_usd,a.input_usd_per_million,a.output_usd_per_million,a.max_requests,a.max_tokens,a.case_id)
 try: print(json.dumps(run_episode(env,a.case_id,budget,a.model,a.max_turns,a.max_tokens,a.output),indent=2))
 finally:budget.close();env.close()
if __name__=="__main__":main()
