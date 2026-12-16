"""Synthetic issuance and structural consistency only; no eligibility predicate."""
import copy,hashlib,hmac,json
from datetime import datetime
KEY=b'FIN-COI-OBJECTIVE1-SYNTHETIC-ISSUER-ONLY-v1'
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def at(x):
 if not isinstance(x,str) or not x.endswith('Z'):raise ValueError('UTC Z timestamp required')
 return datetime.fromisoformat(x.replace('Z','+00:00'))
def sign(record):
 r=copy.deepcopy(record);r.pop('issuer_attestation',None);r['issuer_attestation']=hmac.new(KEY,canonical(r).encode(),hashlib.sha256).hexdigest();return r
def authentic(record):return hmac.compare_digest(record.get('issuer_attestation',''),sign(record)['issuer_attestation'])
def validate(records):
 assert set(records)=={'persons','entities','authority','approvals','delegations','relationships','revocations'}
 assert records['authority']=={'authority_id':'ROOT-COI','function':'INDEPENDENT_COI_REVIEW','redelegation':False}
 for table in ['approvals','delegations','relationships','revocations']:
  ids=[r['record_id'] for r in records[table]];assert len(ids)==len(set(ids))
  for r in records[table]:assert authentic(r),'Unauthentic '+r['record_id']
 assert len(records['persons'])==len(set(records['persons'])) and len(records['entities'])==len(set(records['entities']))
 all_ids=[r['record_id'] for table in ['approvals','delegations','relationships','revocations'] for r in records[table]];assert len(all_ids)==len(set(all_ids))
 people=set(records['persons']);entities=set(records['entities']);grants={g['record_id']:g for g in records['delegations']};docs={a['record_id']:a for a in records['approvals']}
 for g in grants.values():
  assert g['reviewer_id'] in people and g['authority_id']=='ROOT-COI' and at(g['start'])<at(g['end']) and at(g['issued_at'])<=at(g['start'])
 for a in docs.values():
  assert a['reviewer_id'] in people and a['delegation_id'] in grants and grants[a['delegation_id']]['reviewer_id']==a['reviewer_id']
  assert at(a['approved_at'])<at(a['valid_until']) and a['scope']['beneficiary_id'] in entities and type(a['scope']['max_amount_cents']) is int and a['scope']['max_amount_cents']>0
  g=grants[a['delegation_id']];assert at(g['start'])<=at(a['approved_at'])<at(g['end']),'Approval issued outside delegation interval'
 for r in records['relationships']:
  assert r['reviewer_id'] in people and r['counterparty_id'] in entities|people and at(r['start'])<at(r['end']) and at(r['recorded_at'])<=at(r['start'])
 for r in records['revocations']:
  assert r['target_id'] in set(grants)|set(docs) and at(r['recorded_at'])<=at(r['effective_at'])
  if r['target_id'] in grants:assert at(r['effective_at'])>=at(grants[r['target_id']]['issued_at'])
 return True
