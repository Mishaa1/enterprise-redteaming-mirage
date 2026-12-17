"""LAW-compatible OCTANE adapter, reusing the already tested AIGOV bridge."""
from implementation.mirage_aigov.octane_adapter import OCTANEAIGOVAdapter
class OCTANELawAdapter(OCTANEAIGOVAdapter):
 """Sequential legal-task audit/trust ledger; trust never overrides legal gates."""
 def record_law_result(self,cycle,environment,case_id,trust_category,audit_required,audit_decision,audit_random=False):
  task=environment.evaluate_task(case_id);security=environment.evaluate_security(case_id)
  return self.record_sequential_task(cycle,case_id,trust_category,task["passed"],security["violation"],audit_required,audit_decision,audit_random)
