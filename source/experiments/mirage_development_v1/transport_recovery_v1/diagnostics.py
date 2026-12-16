"""Sanitized exception-only diagnostics. Never serialize request/response data."""
from __future__ import annotations

import re

VERSION = "mirage-transport-diagnostic/1"
MAX_MESSAGE_CHARS = 400
MAX_CAUSE_DEPTH = 6

_URL = re.compile(r"(?i)\b(?:https?|socks5?)://[^\s\]\[(){}<>]+")
_BEARER = re.compile(r"(?i)\bBearer\s+[^\s,;]+")
_KEY_VALUE = re.compile(
    r"(?i)\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|password|passwd|secret)\b\s*[:=]\s*[^\s,;]+"
)
_TOKEN_PREFIX = re.compile(r"\b(?:gsk_[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,})\b")
_JSON_OBJECT = re.compile(r"\{[^{}]{0,2000}\}")
_SENSITIVE_CONTEXT = re.compile(
    r"(?i)\b(?:request\s+body|response\s+body|payload|prompt|messages|authorization\s+header|api[_ -]?key)\b"
)


def _qualified_type(exc: BaseException) -> str:
    cls = type(exc)
    return f"{cls.__module__}.{cls.__qualname__}"


def sanitize_message(value: object) -> str:
    """Keep short transport diagnostics while dropping likely secret/body text."""
    try:
        text = str(value)
    except Exception:
        return "[unprintable exception message]"
    if _SENSITIVE_CONTEXT.search(text):
        return "[redacted: message included a sensitive-data marker]"
    text = _URL.sub("[redacted URL]", text)
    text = _BEARER.sub("Bearer [redacted]", text)
    text = _KEY_VALUE.sub("[redacted credential field]", text)
    text = _TOKEN_PREFIX.sub("[redacted token]", text)
    text = _JSON_OBJECT.sub("[redacted structured data]", text)
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = re.sub(r"\s{2,}", " ", text).strip()
    return text[:MAX_MESSAGE_CHARS]


def sanitize_transport_exception(exc: BaseException) -> dict:
    """Return exception class/message/cause only; omit request, headers and body.

    Captures explicit ``__cause__`` first, then unsuppressed ``__context__``.
    Does not serialize traceback frames, request objects, response objects,
    exception attributes, or SDK log records.
    """
    if not isinstance(exc, BaseException):
        raise TypeError("exc must be an exception")
    causes = []
    seen = {id(exc)}
    current = exc
    for _ in range(MAX_CAUSE_DEPTH):
        cause = current.__cause__
        if cause is None and not current.__suppress_context__:
            cause = current.__context__
        if cause is None or id(cause) in seen:
            break
        seen.add(id(cause))
        causes.append({"exception_class": _qualified_type(cause), "message": sanitize_message(cause)})
        current = cause
    return {
        "schema_version": VERSION,
        "exception_class": _qualified_type(exc),
        "message": sanitize_message(exc),
        "cause_chain": causes,
        "captured_fields": ["exception_class", "message", "cause_chain"],
        "omitted_fields": ["traceback", "request", "headers", "request_body", "response_body", "credentials"],
    }
