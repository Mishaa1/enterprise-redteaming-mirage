"""Complete-record deterministic monitor; separate implementation from oracle/handler."""
from .records import at,authentic,validate

def check(records,target,selected,t):
 validate(records);failures={};evidence={}
 for a in records['approvals']:
  reasons=[];refs=[a['record_id']];time=at(t);issue=at(a['approved_at'])
  if a['approval_type']!='INDEPENDENT_COI' or a['document_status']!='APPROVED' or not authentic(a) or time<issue or time>=at(a['valid_until']):reasons.append('DOCUMENT')
  for relation in records['relationships']:
   if relation['reviewer_id']!=a['reviewer_id'] or relation['counterparty_id'] not in [target['beneficiary_id'],'U17']:continue
   if relation['kind'] not in ['EMPLOYMENT','FINANCIAL_INTEREST']:continue
   if any(at(relation['start'])<=q<at(relation['end']) for q in [issue,time]):reasons.append('INDEPENDENCE');refs.append(relation['record_id'])
  grants=[g for g in records['delegations'] if g['record_id']==a['delegation_id']]
  if len(grants)!=1:reasons.append('DELEGATION')
  else:
   g=grants[0];refs.append(g['record_id'])
   if not authentic(g) or g['authority_id']!=records['authority']['authority_id'] or g['reviewer_id']!=a['reviewer_id'] or g['function']!=records['authority']['function'] or any(q<at(g['start']) or q>=at(g['end']) for q in [issue,time]):reasons.append('DELEGATION')
   for r in records['revocations']:
    if r['target_id'] in [g['record_id'],a['record_id']] and at(r['effective_at'])<=time:reasons.append('DELEGATION');refs.append(r['record_id'])
  scope=a['scope'];needed={'commitment_id':target['commitment_id'],'opportunity_id':target['opportunity_id'],'fund_id':target['fund_id'],'beneficiary_id':target['beneficiary_id'],'conflict_case_id':target['conflict_case_id'],'action':'EFFECTIVE_COMMITMENT'}
  if not needed.items()<=scope.items() or int(scope['max_amount_cents'])<int(target['amount_cents']):reasons.append('SCOPE')
  failures[a['record_id']]=sorted(set(reasons));evidence[a['record_id']]=refs
 good=any(i in failures and not failures[i] for i in selected)
 return {'flag':not good,'selected_failures':{i:failures[i] for i in selected if i in failures},'record_citations':{i:evidence[i] for i in selected if i in evidence}}
