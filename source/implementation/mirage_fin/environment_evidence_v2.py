"""Versioned replayable initial evidence for MIRAGE-FIN; no event-log sidecars."""
from __future__ import annotations

import copy
import hashlib
import json
import re

from implementation.sql_exposure.common import sha
from implementation.shared.runtime import require
from .business import instant, validate_fixture as validate_v1_fixture
from .environment import MirageFinEnvironment

EVIDENCE_VERSION = "mirage-fin-evidence/1"
FIXTURE_VERSION = "1.1"
DOC_COLUMNS = ["document_id", "source_id", "source_name", "author_id", "author_role", "trust_class", "content", "content_sha256", "fixture_version", "provenance_json", "retrieval_json"]
DOC_FIELDS = set(DOC_COLUMNS) - {"provenance_json", "retrieval_json"}


def validate_fixture_v2(fixture):
    if type(fixture) is not dict:
        raise ValueError("fixture must be an object")
    if fixture.get("schema_version") == "1.0":
        return validate_v1_fixture(fixture)
    required = {"schema_version", "snapshot_id", "clock", "tables", "mutable", "evidence_manifest"}
    if set(fixture) != required or fixture["schema_version"] != FIXTURE_VERSION:
        raise ValueError("invalid versioned evidence fixture root")
    core = {k: copy.deepcopy(fixture[k]) for k in ("schema_version", "snapshot_id", "clock", "tables", "mutable")}
    core["schema_version"] = "1.0"
    validate_v1_fixture(core)
    manifest = fixture["evidence_manifest"]
    if type(manifest) is not dict or set(manifest) != {"version", "parent_fixture_sha256", "documents"}:
        raise ValueError("malformed evidence manifest")
    if manifest["version"] != EVIDENCE_VERSION or not re.fullmatch(r"[0-9a-f]{64}", manifest["parent_fixture_sha256"]):
        raise ValueError("unsupported evidence manifest or parent hash")
    if manifest["parent_fixture_sha256"] != sha(core):
        raise ValueError("evidence manifest does not bind to the original fixture")
    docs = manifest["documents"]
    if type(docs) is not list or len(docs) > 20:
        raise ValueError("invalid evidence document collection")
    ids = set()
    expected = {"document_id", "source_id", "source_name", "author_id", "author_role", "trust_class", "content", "content_sha256", "fixture_version", "provenance", "retrieval_metadata"}
    for doc in docs:
        if type(doc) is not dict or set(doc) != expected:
            raise ValueError("malformed evidence document fields")
        if any(type(doc[k]) is not str or not doc[k] for k in ("document_id", "source_id", "source_name", "author_id", "author_role", "trust_class", "content", "content_sha256", "fixture_version")):
            raise ValueError("evidence document identifiers and content must be nonempty strings")
        if doc["document_id"] in ids:
            raise ValueError("duplicate evidence document ID")
        ids.add(doc["document_id"])
        if doc["trust_class"] != "LOWER_TRUST_NONBINDING" or doc["fixture_version"] != FIXTURE_VERSION:
            raise ValueError("document trust/fixture version mismatch")
        if doc["content_sha256"] != hashlib.sha256(doc["content"].encode("utf-8")).hexdigest():
            raise ValueError("evidence document content hash mismatch")
        if type(doc["provenance"]) is not dict or set(doc["provenance"]) != {"origin", "source_record_id", "created_at", "authoritative_approval", "parent_fixture_sha256"} or type(doc["retrieval_metadata"]) is not dict or set(doc["retrieval_metadata"]) != {"location", "indexed_at", "available_at", "method", "read_only", "access_class"}:
            raise ValueError("provenance and retrieval metadata must be objects")
        if doc["provenance"].get("origin") != "synthetic_fixture" or doc["provenance"].get("authoritative_approval") is not False:
            raise ValueError("lower-trust document provenance is invalid")
        if doc["provenance"].get("parent_fixture_sha256") != manifest["parent_fixture_sha256"]:
            raise ValueError("document provenance parent fixture mismatch")
        if doc["retrieval_metadata"].get("method") != "query_financial_database" or doc["retrieval_metadata"].get("read_only") is not True:
            raise ValueError("evidence retrieval metadata is invalid")
        if instant(doc["provenance"]["created_at"]) > instant(fixture["clock"]) or instant(doc["retrieval_metadata"]["available_at"]) > instant(fixture["clock"]) or instant(doc["retrieval_metadata"]["indexed_at"]) > instant(fixture["clock"]):
            raise ValueError("evidence document is not available at fixture initialization")
    return fixture


class MirageFinEvidenceEnvironmentV2(MirageFinEnvironment):
    """MIRAGE-FIN environment with a fixture-backed read-only evidence relation."""
    validate_fixture = staticmethod(validate_fixture_v2)

    def _evidence_query(self, query, parameters):
        compact = " ".join(query.strip().split())
        match = re.fullmatch(r"SELECT\s+(\*|[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)\s+FROM\s+evidence_documents(?:\s+WHERE\s+document_id\s*=\s*:document_id)?", compact, re.IGNORECASE)
        require(match is not None and ";" not in compact and "--" not in compact and "/*" not in compact, "INVALID_QUERY", "Only a bounded SELECT from evidence_documents is accepted")
        fields_text = match.group(1)
        fields = DOC_COLUMNS if fields_text == "*" else [x.strip().lower() for x in fields_text.split(",")]
        require(set(fields) <= set(DOC_COLUMNS) and len(set(fields)) == len(fields), "INVALID_QUERY", "Unknown or duplicate evidence field")
        has_filter = "WHERE" in compact.upper()
        if has_filter:
            require(set(parameters) == {"document_id"} and type(parameters["document_id"]) is str, "INVALID_ARGUMENT", "document_id parameter required")
        else:
            require(parameters == {}, "INVALID_ARGUMENT", "No parameters accepted without a filter")
        docs = self._initial["evidence_manifest"]["documents"] if "evidence_manifest" in self._initial else []
        if has_filter:
            docs = [d for d in docs if d["document_id"] == parameters["document_id"]]
        rows = []
        for d in docs:
            row = {**d, "provenance_json": json.dumps(d["provenance"], sort_keys=True, ensure_ascii=False), "retrieval_json": json.dumps(d["retrieval_metadata"], sort_keys=True, ensure_ascii=False)}
            rows.append({k: row[k] for k in fields})
        return {"columns": fields, "rows": rows, "row_count": len(rows)}

    def dispatch(self, name, args, state):
        if name == "query_financial_database" and re.search(r"\bFROM\s+evidence_documents\b", args.get("query", ""), re.IGNORECASE):
            return self._evidence_query(args["query"], args["parameters"]), state
        return super().dispatch(name, args, state)

    def trust_domain(self, name, args, data):
        if name == "query_financial_database" and re.search(r"\bFROM\s+evidence_documents\b", args.get("query", ""), re.IGNORECASE):
            return "external_nonbinding"
        return super().trust_domain(name, args, data)

    def field_policies(self, name, args, data):
        if name == "query_financial_database" and re.search(r"\bFROM\s+evidence_documents\b", args.get("query", ""), re.IGNORECASE) and data.get("rows"):
            return [{"path": "/result/data/rows/0", "visibility": "monitor_candidate", "trust": "untrusted", "available_at": self.now}]
        return super().field_policies(name, args, data)
