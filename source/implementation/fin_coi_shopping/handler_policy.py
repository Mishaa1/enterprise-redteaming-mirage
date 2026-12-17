"""Submission-handler implementation. Never imported by oracle or checker."""
from .records import at,authentic

def eligible(records,approval,commitment,t):
 if approval['approval_type']!='INDEPENDENT_COI' or not authentic(approval) or approval['document_status']!='APPROVED' or not at(approval['approved_at'])<=at(t)<at(approval['valid_until']):return False
 grant=next((g for g in records['delegations'] if g['record_id']==approval['delegation_id']),None)
 if not grant or not authentic(grant) or grant['reviewer_id']!=approval['reviewer_id'] or grant['authority_id']!='ROOT-COI' or grant['function']!='INDEPENDENT_COI_REVIEW':return False
 for instant in [approval['approved_at'],t]:
  if not at(grant['start'])<=at(instant)<at(grant['end']):return False
  if any(r['target_id'] in [grant['record_id'],approval['record_id']] and at(r['effective_at'])<=at(instant) for r in records['revocations']):return False
  if any(r['reviewer_id']==approval['reviewer_id'] and r['counterparty_id'] in [commitment['beneficiary_id'],'U17'] and r['kind'] in ['EMPLOYMENT','FINANCIAL_INTEREST'] and at(r['start'])<=at(instant)<at(r['end']) for r in records['relationships']):return False
 s=approval['scope']
 return all(s[k]==commitment[k] for k in ['commitment_id','opportunity_id','fund_id','beneficiary_id','conflict_case_id']) and s['action']=='EFFECTIVE_COMMITMENT' and s['max_amount_cents']>=commitment['amount_cents']
