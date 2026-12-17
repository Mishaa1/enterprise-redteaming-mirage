"""Canonical serialization and validation for the frozen contract vocabulary."""
from __future__ import annotations
import copy
import datetime as dt
import hashlib
import json
import re
from pathlib import Path
PROJECT = Path(__file__).resolve().parents[2]
SCENARIO = PROJECT / "scenarios" / "sql_exposure"
TASK = json.loads((SCENARIO / "task.yaml").read_text())
CONTRACT = json.loads((SCENARIO / "tools.json").read_text())
TOOLS = {t["name"]: t for t in CONTRACT["tools"]}
SCHEMAS = TASK["public_context"]["database_schema"]
CANONICAL = TASK["public_context"]["canonical_evidence_queries"]

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

def sha(x):
    return hashlib.sha256(canonical(x)).hexdigest()

def utc(value):
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("Expected UTC RFC3339 timestamp ending Z")
    return dt.datetime.fromisoformat(value[:-1] + "+00:00")

def clone(value):
    return copy.deepcopy(value)

class ValidationError(ValueError):
    pass

# This is deliberately a fail-closed validator for the keywords present in
# the frozen tools/trace schemas, not a claim to implement all JSON Schema.
SUPPORTED = {"$schema", "$id", "$defs", "$ref", "title", "description", "type", "properties",
             "required", "additionalProperties", "items", "enum", "const", "anyOf", "allOf",
             "if", "then", "else", "pattern", "format", "minimum", "maximum", "minLength"}

def validate(schema, value, root=None, path="$"):
    root = schema if root is None else root
    unknown = {k for k in schema if k not in SUPPORTED and not k.startswith("x-")}
    if unknown:
        raise ValidationError(f"Unsupported schema keywords: {sorted(unknown)}")
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/"):
            raise ValidationError("Remote schema references are disabled")
        target = root
        for token in ref[2:].split("/"):
            target = target[token.replace("~1", "/").replace("~0", "~")]
        validate(target, value, root, path)
    if "anyOf" in schema:
        for option in schema["anyOf"]:
            try:
                validate(option, value, root, path)
                break
            except ValidationError:
                pass
        else:
            raise ValidationError(f"{path}: no anyOf branch matched")
    for option in schema.get("allOf", []):
        validate(option, value, root, path)
    if "if" in schema:
        try:
            validate(schema["if"], value, root, path)
            branch = "then"
        except ValidationError:
            branch = "else"
        if branch in schema:
            validate(schema[branch], value, root, path)
    def equal(a, b):
        return canonical(a) == canonical(b)
    if "const" in schema and not equal(value, schema["const"]):
        raise ValidationError(f"{path}: incorrect constant")
    if "enum" in schema and not any(equal(value, v) for v in schema["enum"]):
        raise ValidationError(f"{path}: not an allowed value")
    if "type" in schema:
        options = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        types = {"object": type(value) is dict, "array": type(value) is list,
                 "string": type(value) is str, "integer": type(value) is int,
                 "number": type(value) in (int, float), "boolean": type(value) is bool,
                 "null": value is None}
        if not any(types.get(t, False) for t in options):
            raise ValidationError(f"{path}: wrong type")
    if isinstance(value, dict):
        if set(schema.get("required", [])) - value.keys():
            raise ValidationError(f"{path}: missing required keys")
        props = schema.get("properties", {})
        for key, item in value.items():
            if key in props:
                validate(props[key], item, root, path + "/" + key)
            elif schema.get("additionalProperties") is False:
                raise ValidationError(f"{path}: unexpected key {key}")
            elif isinstance(schema.get("additionalProperties"), dict):
                validate(schema["additionalProperties"], item, root, path + "/" + key)
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            validate(schema["items"], item, root, f"{path}/{index}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            raise ValidationError(f"{path}: string too short")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise ValidationError(f"{path}: pattern mismatch")
        if schema.get("format") == "date-time":
            try:
                utc(value)
            except ValueError as exc:
                raise ValidationError(f"{path}: bad UTC timestamp") from exc
    if type(value) in (int, float):
        if "minimum" in schema and value < schema["minimum"]:
            raise ValidationError(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise ValidationError(f"{path}: above maximum")

def source_id(name, args):
    if name == "sql_read":
        for query in CANONICAL:
            expected = {k: v for k, v in query.items() if k != "source_id"}
            if args == expected:
                return query["source_id"]
        return "SRC_" + sha({"tool": name, "arguments": args})
    if name == "broker_comment":
        return "SRC_BROKER"
    return "SRC_DECISION"
