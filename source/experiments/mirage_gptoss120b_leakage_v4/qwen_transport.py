"""Rate-limit-aware Qwen transport helpers; never retries a failed request."""
from __future__ import annotations
from datetime import datetime,timezone
from email.utils import parsedate_to_datetime
import re

SAFE_HEADERS={"retry-after","x-ratelimit-reset-requests","x-ratelimit-reset-tokens","x-ratelimit-remaining-requests","x-ratelimit-remaining-tokens"}

def sanitized_headers(headers):
    return {str(k).lower():str(v)[:120] for k,v in (headers or {}).items() if str(k).lower() in SAFE_HEADERS}

def exception_record(exc):
    response=getattr(exc,"response",None)
    status=getattr(response,"status_code",None)
    headers=sanitized_headers(getattr(response,"headers",{}))
    typ=type(exc).__name__
    return {"error_type":typ,"http_status":status,"category":"rate_limit" if status==429 or "ratelimit" in typ.lower() or "rate_limit" in typ.lower() else "transport_or_provider_error","headers":headers,"automatic_retry":False}

def _duration(value):
    if value is None:return None
    raw=str(value).strip().lower()
    try:return max(0.,float(raw))
    except ValueError:pass
    try:
        dt=parsedate_to_datetime(str(value));dt=dt.replace(tzinfo=dt.tzinfo or timezone.utc)
        return max(0.,(dt-datetime.now(timezone.utc)).total_seconds())
    except Exception:pass
    pieces=re.findall(r"(\d+(?:\.\d+)?)\s*(ms|s|sec|seconds?|m|min|minutes?|h|hours?)",raw)
    if not pieces:return None
    total=0.
    for n,u in pieces:
        scale=.001 if u=="ms" else 60 if u.startswith("m") else 3600 if u.startswith("h") else 1
        total+=float(n)*scale
    return total

def required_wait_seconds(headers,elapsed_since_last_request=0.,minimum_spacing=60.,maximum_wait=600.):
    """Provider reset/Retry-After plus a conservative minimum spacing.

    Returns None when provider instructions require waiting beyond the bound;
    caller must stop instead of sending.
    """
    h=sanitized_headers(headers);wait=max(0.,minimum_spacing-float(elapsed_since_last_request or 0.))
    for key in ("retry-after","x-ratelimit-reset-requests","x-ratelimit-reset-tokens"):
        d=_duration(h.get(key))
        if d is not None:wait=max(wait,d)
    return None if wait>maximum_wait else wait

def reservation_usd(prompt_tokens,completion_cap=512,input_rate=.8,output_rate=4.):
    return (int(prompt_tokens)*input_rate+int(completion_cap)*output_rate)/1_000_000

def should_stop_on_error(record):
    # Frozen Qwen pilot has zero retry allowance. Stop the batch on every error;
    # especially never continue into repeated 429 responses.
    return record.get("category") in {"rate_limit","transport_or_provider_error"}
