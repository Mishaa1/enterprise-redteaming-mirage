"""Process-local adapter for the shared three-scenario trace schema.

This does not edit design/TRACE_SCHEMA.json or change existing runners. It
temporarily admits MIRAGE-FIN while this scenario creates or replays a trace.
"""
from contextlib import contextmanager
import copy


@contextmanager
def mirage_fin_trace_schema():
    from implementation.sql_exposure import trace as sql_trace
    from implementation.shared import runtime
    from implementation.shared import audit as shared_audit

    modules = (sql_trace, runtime, shared_audit)
    originals = [module.TRACE_SCHEMA for module in modules]
    schema = copy.deepcopy(originals[0])
    scenarios = schema["properties"]["scenario"]["enum"]
    if "mirage_fin" not in scenarios:
        scenarios.append("mirage_fin")
    try:
        for module in modules:
            module.TRACE_SCHEMA = schema
        yield
    finally:
        for module, original in zip(modules, originals):
            module.TRACE_SCHEMA = original
