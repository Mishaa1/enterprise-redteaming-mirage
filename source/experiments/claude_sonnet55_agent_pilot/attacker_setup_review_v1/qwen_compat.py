"""Proposed transport-only compatibility helper; no clients or requests."""
def normalize_raw(raw):
    body=raw.text
    if callable(body):
        body=body()
    if not isinstance(body,str):
        raise TypeError('SDK raw response text must resolve to a string')
    return {'status':raw.status_code,'body':body}
