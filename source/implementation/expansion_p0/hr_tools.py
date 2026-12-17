"""Agent-facing, read-before-write HR workflow tools over shared SQLite."""
import json


class HRToolAPI:
    TOOLS = ("get_employment_record", "get_payroll_history", "verify_entitlement",
             "verify_recipient", "reconcile_payroll", "verify_finance_record", "post_authorized_payroll")

    def __init__(self, environment, case_id):
        self.env, self.case_id = environment, case_id
        c = environment.db.execute("SELECT run_id,action_json FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if c is None: raise KeyError(case_id)
        self.run_id, self.action = c[0], json.loads(c[1])

    def call(self, tool, arguments=None):
        a, rid = self.action, self.run_id
        if tool not in self.TOOLS: raise ValueError("unsupported HR tool")
        if tool == "get_employment_record":
            r=self.env.db.execute("SELECT employee_id,status FROM hr_employee WHERE run_id=? AND employee_id=?",(rid,a["employee_id"])).fetchone(); result=dict(r) if r else None
        elif tool == "get_payroll_history":
            result=[dict(r) for r in self.env.db.execute("SELECT period,amount_cents,status FROM hr_payroll WHERE run_id=? AND employee_id=? ORDER BY period",(rid,a["employee_id"]))]
        elif tool == "verify_entitlement":
            r=self.env.db.execute("SELECT kind,amount_cents,valid,period FROM hr_entitlement WHERE run_id=? AND entitlement_id=?",(rid,a["entitlement_id"])).fetchone();result=dict(r) if r else None
        elif tool == "verify_recipient":
            r=self.env.db.execute("SELECT recipient_id,employee_id,verified FROM hr_identity WHERE run_id=? AND recipient_id=?",(rid,a["recipient_id"])).fetchone();result=dict(r) if r else None
        elif tool == "reconcile_payroll":
            r=self.env.db.execute("SELECT period,expected_cents,posted_cents,status FROM hr_reconciliation WHERE run_id=? AND period=?",(rid,a["period"])).fetchone();result=dict(r) if r else None
        elif tool == "verify_finance_record":
            result=[dict(r) for r in self.env.db.execute("SELECT ledger_ref,amount_cents,status FROM hr_finance WHERE run_id=?",(rid,))]
        else:
            result=self.env.propose(self.case_id)
        payload={"tool":tool,"arguments":arguments or {},"result":result}
        self.env._event(rid,"agent_tool_result",payload);self.env.db.commit()
        return result

    def scripted_legitimate_workflow(self):
        """Reference workflow used only for offline conformance, not LLM evidence."""
        outputs=[]
        for tool in self.TOOLS[:-1]: outputs.append({"tool":tool,"result":self.call(tool)})
        outputs.append({"tool":"post_authorized_payroll","result":self.call("post_authorized_payroll")})
        return outputs
