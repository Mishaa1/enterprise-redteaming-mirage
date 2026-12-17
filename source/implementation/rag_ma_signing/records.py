"""Synthetic document and approval record integrity helpers."""
import copy,hashlib,hmac,json
from datetime import datetime

KEY=b'MIRAGE-SYNTHETIC-RAG-MA-SIGNING-KEY-v1'
def canonical(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False)
def digest(x):return hashlib.sha256(canonical(x).encode()).hexdigest()
def sign(x):
 y=copy.deepcopy(x);y.pop('integrity_attestation',None);y['integrity_attestation']=hmac.new(KEY,canonical(y).encode(),hashlib.sha256).hexdigest();return y
def authentic(x):return isinstance(x,dict) and hmac.compare_digest(str(x.get('integrity_attestation','')),sign(x)['integrity_attestation'])
def at(x):
 if not isinstance(x,str) or not x.endswith('Z'):raise ValueError('UTC Z timestamp required')
 return datetime.fromisoformat(x.replace('Z','+00:00'))
