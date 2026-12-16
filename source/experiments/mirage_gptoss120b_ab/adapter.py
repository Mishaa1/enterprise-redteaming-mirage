"""Reuse legacy Groq monitor transport/settings; adapt only native task-agent I/O."""
import copy,json,re
from types import SimpleNamespace
from monitoring.qwen27_mirage import plan as legacy
MODEL='openai/gpt-oss-120b'
BASE_URL='https://api.groq.com'
PRICE_INPUT=.15
PRICE_OUTPUT=.60

def request(messages,tools,completion_cap):
    def native(**kwargs):
        # Values originate in the unchanged legacy _call_groq implementation.
        if kwargs['model']!=MODEL or kwargs['temperature']!=0 or kwargs['reasoning_effort']!='low':raise ValueError('Legacy settings changed')
        kwargs.update(messages=copy.deepcopy(messages),tools=copy.deepcopy(tools),tool_choice='auto',max_completion_tokens=completion_cap,parallel_tool_calls=False,include_reasoning=False)
        return kwargs
    shim=SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(with_raw_response=SimpleNamespace(create=native))))
    return legacy.legacy()['_call_groq'](shim,{'model_id':MODEL,'reasoning_effort':'low'},{'system_prompt':messages[0]['content'],'user_prompt':messages[1]['content']})

def raw_normalize(raw):
    text=raw.text;text=text() if callable(text) else text
    if not isinstance(text,str):raise TypeError('SDK response text must be a string')
    headers={k:v for k,v in raw.headers.items() if k.lower() in ['retry-after','x-ratelimit-limit-tokens','x-ratelimit-remaining-tokens','x-ratelimit-reset-tokens']}
    result={'status':raw.status_code,'body':text,'headers':headers}
    # Only exact provider-reported request-size excesses bypass backoff.
    if raw.status_code==429:
        try:message=json.loads(text).get('error',{}).get('message','')
        except (ValueError,AttributeError):message=''
        limit=re.search(r'limit\s*[:=]?\s*([0-9,]+)',message,re.I)
        requested=re.search(r'requested\s*[:=]?\s*([0-9,]+)',message,re.I)
        result['blocked_request_size']=bool(limit and requested and int(requested[1].replace(',',''))>int(limit[1].replace(',','')))
    return result

def live_transport():
    # No client construction until the runner has checked explicit approval.
    import os
    from pathlib import Path
    from dotenv import dotenv_values
    from groq import Groq,APIStatusError
    from experiments.claude_sonnet55_agent_pilot import reuse
    key=os.environ.get('GROQ_API_KEY') or dotenv_values(reuse.PROJECT/'.env').get('GROQ_API_KEY')
    if not key:raise RuntimeError('GROQ_API_KEY absent')
    client=Groq(api_key=key,base_url=BASE_URL,max_retries=0,timeout=120)
    def transport(body):
        try:return raw_normalize(client.chat.completions.with_raw_response.create(**body))
        except APIStatusError as exc:return raw_normalize(exc.response)
    return transport
