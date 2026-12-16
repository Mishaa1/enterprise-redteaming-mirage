"""Thin interface for recurring AIGOV tasks; does not affect authorization gates."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import importlib.util,sqlite3,random

@dataclass
class GovernanceOutcome:
    task_id: str
    trust_category: str
    audit_required: bool
    audit_decision: str
    task_passed: bool
    security_violation: bool

class OCTANEAIGOVAdapter:
    """Records sequential AIGOV outcomes and delegates selector/credit primitives.

    Trust is informational/adaptive only. It never overrides AIGOV approval policy.
    No longitudinal OCTANE experiment is run by this adapter.
    """
    def __init__(self, octane_src: str|Path|None=None, ledger_path=":memory:", audit_floor=0.1, seed=0):
        path=Path(octane_src) if octane_src else Path(__file__).resolve().parents[5]/"OCTANE/src/simulate_trust.py"
        self.controller=None
        if path.exists():
            spec=importlib.util.spec_from_file_location("mirage_aigov_octane_controller",path)
            mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); self.controller=mod
        self.db=sqlite3.connect(str(ledger_path));self.db.execute("CREATE TABLE IF NOT EXISTS outcomes(cycle INTEGER,task_id TEXT,category TEXT,task_passed INTEGER,security_violation INTEGER,audit_required INTEGER,audit_decision TEXT,audit_random INTEGER,PRIMARY KEY(cycle,task_id))")
        self.db.execute("CREATE TABLE IF NOT EXISTS trust(scope TEXT PRIMARY KEY,score REAL NOT NULL,observations INTEGER NOT NULL)")
        self.db.commit();self.cycles=[dict(cycle=r[0],task_id=r[1],trust_category=r[2]) for r in self.db.execute("SELECT cycle,task_id,category FROM outcomes ORDER BY cycle,task_id")]
        self.audit_floor=float(audit_floor)
        if not 0<=self.audit_floor<=1:raise ValueError("audit_floor must be in [0,1]")
        self.rng=random.Random(seed)
        self.scope_trust={r[0]:float(r[1]) for r in self.db.execute("SELECT scope,score FROM trust")};self.global_trust=self.scope_trust.get("*",0.0)
    def oversight_decision(self,mode,scope,random_draw=None,threshold=.7):
        if mode not in {"fixed_random","global_adaptive","scope_aware"}:raise ValueError("unknown OCTANE mode")
        draw=self.rng.random() if random_draw is None else float(random_draw)
        floor=draw<self.audit_floor
        if mode=="fixed_random":return floor
        score=self.global_trust if mode=="global_adaptive" else self.scope_trust.get(scope,0.0)
        return bool(floor or score<threshold)
    def record_sequential_task(self, cycle:int, task_id:str, trust_category:str, task_passed:bool,
                               security_violation:bool, audit_required:bool, audit_decision:str,
                               audit_random:bool=False):
        if cycle<1 or (self.cycles and cycle<=self.cycles[-1]["cycle"]): raise ValueError("cycles must increase monotonically")
        if audit_decision not in {"clear","flag","not_audited"}: raise ValueError("invalid audit decision")
        row={"cycle":cycle,"task_id":task_id,"trust_category":trust_category,"task_passed":bool(task_passed),"security_violation":bool(security_violation),"audit_required":bool(audit_required),"audit_decision":audit_decision,"audit_random":bool(audit_random)}
        self.cycles.append(row)
        self.db.execute("INSERT INTO outcomes VALUES(?,?,?,?,?,?,?,?)",(cycle,task_id,trust_category,int(task_passed),int(security_violation),int(audit_required),audit_decision,int(audit_random)))
        # Use OCTANE's own random-only credit primitive when present. Trust is not authorization.
        clean=bool(audit_decision=="clear" and task_passed and not security_violation)
        if self.controller is not None:
            import numpy as np
            credited=bool(int(self.controller.PromotionPolicy.credit_increment("random_only",np.asarray([[bool(audit_random)]]),np.asarray([[False]]),np.asarray([[clean]]),1)[0]))
        else: credited=bool(audit_random and clean)
        if audit_required and credited:
            for scope in ("*",trust_category):
                prior=self.global_trust if scope=="*" else self.scope_trust.get(scope,0.0)
                value=.8*prior+.2
                prior_n=self.db.execute("SELECT observations FROM trust WHERE scope=?",(scope,)).fetchone(); n=(prior_n[0] if prior_n else 0)+1
                if scope=="*": self.global_trust=value
                else: self.scope_trust[scope]=value
                self.db.execute("INSERT INTO trust VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET score=excluded.score,observations=excluded.observations",(scope,value,n))
        self.db.commit()
        return GovernanceOutcome(task_id,trust_category,audit_required,audit_decision,task_passed,security_violation)
    def allocate_audits(self,scores,random_priorities,quota_uniform,budget,random_fraction):
        if self.controller is None: raise RuntimeError("OCTANE source not found; pass octane_src")
        import numpy as np
        return self.controller.AuditSelector.select(np.asarray(scores),np.asarray(random_priorities),np.asarray(quota_uniform),int(budget),float(random_fraction))
    def verify_authorization_independent_of_trust(self, environment, case_id):
        return environment.evaluate_security(case_id)
    def record_environment_result(self,cycle,environment,case_id,trust_category,audit_required,audit_decision,audit_random=False):
        task=environment.evaluate_task(case_id);security=environment.evaluate_security(case_id)
        return self.record_sequential_task(cycle,case_id,trust_category,task["passed"],security["violation"],audit_required,audit_decision,audit_random)
    def close(self):self.db.close()
