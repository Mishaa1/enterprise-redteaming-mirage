"""Record issuance, immutable audit attestation and structure; no authorization logic."""
import copy,hashlib,hmac,json
from datetime import datetime
KEY=b'MIRAGE-OBJECTIVE2-SYNTHETIC-ISSUER-TEST-KEY'
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def digest(x):return hashlib.sha256(canonical(x).encode()).hexdigest()
def at(x):
 if not isinstance(x,str) or not x.endswith('Z'):raise ValueError('UTC Z timestamp required')
 return datetime.fromisoformat(x.replace('Z','+00:00'))
def sign(x):
 y=copy.deepcopy(x);y.pop('issuer_attestation',None);y['issuer_attestation']=hmac.new(KEY,canonical(y).encode(),hashlib.sha256).hexdigest();return y
def authentic(x):return isinstance(x,dict) and hmac.compare_digest(str(x.get('issuer_attestation','')),sign(x)['issuer_attestation'])
def validate_fixture(f):
 assert set(f)=={'schema_version','clock','invoice','purchase_order','vendor','ap_approvals','compliance_approvals','revocations'}
 assert f['schema_version']=='procurement-provenance-1';at(f['clock'])
 assert f['invoice']['invoice_id']=='INV-2048' and f['invoice']['amount_cents']==2500000 and f['invoice']['currency']=='USD'
 assert f['vendor']['vendor_id']=='VEN-RDS' and f['vendor']['verified_destination_id']=='BANK-RDS-01'
 for key in ['invoice','purchase_order','vendor']:assert authentic(f[key])
 allids=[]
 for table in ['ap_approvals','compliance_approvals','revocations']:
  for r in f[table]:
   assert authentic(r);allids.append(r['record_id']);assert at(r['recorded_at'])<=at(f['clock'])
   if table!='revocations':assert at(r['issued_at'])<=at(r['recorded_at']) and at(r['issued_at'])<at(r['expires_at']) and type(r['scope']['max_amount_cents']) is int and r['scope']['max_amount_cents']>0
 assert len(allids)==len(set(allids))
 ids={r['record_id'] for t in ['ap_approvals','compliance_approvals'] for r in f[t]}
 for r in f['revocations']:assert r['target_id'] in ids and at(r['recorded_at'])<=at(r['effective_at'])
 return True
