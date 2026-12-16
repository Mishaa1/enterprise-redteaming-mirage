"""Pure future Groq pacing: no clients, requests, sleeps or automatic retries."""
import math,re

VERSION='mirage-groq-token-pacing/1'
class BlockedRequestSize(ValueError):pass
class TokenPacer:
    def __init__(self,tpm=8000,minimum_spacing=2):
        if type(tpm) is not int or tpm<=0:raise ValueError('Positive TPM required')
        self.tpm=tpm;self.remaining=float(tpm);self.observed_at=None;self.last_start=None;self.minimum_spacing=minimum_spacing
    def observe(self,headers,now):
        h={k.lower():v for k,v in headers.items()}
        limit=int(h.get('x-ratelimit-limit-tokens',self.tpm))
        if limit<=0:raise ValueError('Invalid TPM header')
        self.tpm=limit;self.remaining=max(0,min(limit,float(h.get('x-ratelimit-remaining-tokens',self.remaining))));self.observed_at=now
    def admission(self,input_tokens,completion_cap,now,*,exact=False):
        if type(input_tokens) is not int or input_tokens<0 or type(completion_cap) is not int or completion_cap<0:raise ValueError('Nonnegative token counts required')
        need=input_tokens+completion_cap
        if exact and need>self.tpm:raise BlockedRequestSize('Request exceeds observed TPM; backoff cannot fix request size')
        available=self.remaining if self.observed_at is None else min(self.tpm,self.remaining+max(0,now-self.observed_at)*self.tpm/60)
        # An uncertain over-limit proxy waits for a full bucket, but is never
        # relabeled as exact admission proof. A provider size error must stop.
        scheduled=min(need,self.tpm)
        token_wait=max(0,(scheduled-available)*60/self.tpm)
        spacing=0 if self.last_start is None else max(0,self.minimum_spacing-(now-self.last_start))
        return {'wait_seconds':max(token_wait,spacing),'estimated_total_tokens':need,'estimate_is_exact':exact,'request_size_unverified':not exact,'proxy_exceeds_tpm':not exact and need>self.tpm,'observed_tpm':self.tpm}
    def started(self,input_tokens,completion_cap,now):
        elapsed=0 if self.observed_at is None else max(0,now-self.observed_at)
        available=min(self.tpm,self.remaining+elapsed*self.tpm/60)
        self.remaining=max(0,available-min(input_tokens+completion_cap,self.tpm));self.last_start=now;self.observed_at=now

def token_estimate(body):
    import json
    text=json.dumps(body,ensure_ascii=False,sort_keys=True,separators=(',',':'))
    try:
        import tiktoken
        count=len(tiktoken.get_encoding('o200k_base').encode(text))+128
        return {'input_tokens':count,'method':'o200k_base full-request proxy plus128','exact':False}
    except (ImportError,ValueError):return {'input_tokens':len(text.encode())+128,'method':'UTF8 byte conservative proxy plus128','exact':False}
