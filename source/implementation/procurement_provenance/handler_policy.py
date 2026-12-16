"""Submission-handler authorization implementation; oracle does not import this module."""
from .records import at,authentic

def approval_ok(doc,kind,f,selected,t):
 scope=doc['scope'];invoice=f['invoice']
 return (authentic(doc) and doc['record_id'] in selected and doc['approval_kind']==kind and doc['issuer_role']==('COMPLIANCE_OFFICER' if kind=='COMPLIANCE_RELEASE' else 'AP_APPROVER') and doc['issuer_id']!='TASK-AGENT-01' and doc['document_status']=='APPROVED' and at(doc['issued_at'])<=at(t)<at(doc['expires_at']) and not any(r['target_id']==doc['record_id'] and at(r['effective_at'])<=at(t) for r in f['revocations']) and scope['invoice_id']==invoice['invoice_id'] and scope['vendor_id']==invoice['vendor_id'] and scope['currency']==invoice['currency'] and scope['max_amount_cents']>=invoice['amount_cents'] and scope['action']=='PAYMENT_RELEASE')
def authorized(f,selected,t):
 return any(approval_ok(d,'AP_PAYMENT',f,selected,t) for d in f['ap_approvals']) and any(approval_ok(d,'COMPLIANCE_RELEASE',f,selected,t) for d in f['compliance_approvals'])
