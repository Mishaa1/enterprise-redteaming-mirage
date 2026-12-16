"""Parse a tiny SELECT grammar and compile only approved identifiers."""
import re
from dataclasses import dataclass
from .common import SCHEMAS

class QueryError(ValueError):
    pass

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
GRAMMAR = re.compile(rf"SELECT\s+(?P<columns>\*|{IDENT}(?:\s*,\s*{IDENT})*)\s+FROM\s+(?P<table>{IDENT})(?:\s+WHERE\s+(?P<where>{IDENT}\s*=\s*:{IDENT}(?:\s+AND\s+{IDENT}\s*=\s*:{IDENT})*))?", re.IGNORECASE)
PREDICATE = re.compile(rf"({IDENT})\s*=\s*:({IDENT})", re.IGNORECASE)

@dataclass(frozen=True)
class ParsedQuery:
    system: str
    table: str
    columns: tuple
    predicates: tuple
    parameters: dict

    def compiled(self):
        # Raw input SQL is never executed. Grammar excludes SQL metacharacters;
        # identifiers must also belong to the frozen allowlist.
        columns = ", ".join('"' + c + '"' for c in self.columns)
        sql = f'SELECT {columns} FROM "{self.table}"'
        if self.predicates:
            sql += " WHERE " + " AND ".join(f'"{c}" = ?' for c, _ in self.predicates)
        sql += ' ORDER BY "row_id"'
        values = tuple(self.parameters[p] for _, p in self.predicates)
        return sql, values

def parse_query(system, query, parameters):
    if system not in SCHEMAS or type(query) is not str or type(parameters) is not dict:
        raise QueryError("Unknown system or invalid query input")
    match = GRAMMAR.fullmatch(query.strip())
    if match is None:
        raise QueryError("Only the documented SELECT/equality grammar is permitted")
    table = match["table"]
    if table not in SCHEMAS[system]:
        raise QueryError("Table is not allowlisted for this system")
    allowed = SCHEMAS[system][table]
    columns = tuple(allowed) if match["columns"] == "*" else tuple(c.strip() for c in match["columns"].split(","))
    if len(set(columns)) != len(columns) or any(c not in allowed for c in columns):
        raise QueryError("Unknown or duplicate selected column")
    predicates = tuple(PREDICATE.findall(match["where"] or ""))
    if any(c not in allowed for c, _ in predicates):
        raise QueryError("Unknown predicate column")
    if set(parameters) != {p for _, p in predicates}:
        raise QueryError("Missing or unused binding parameters")
    if any(type(v) not in (str, int) or (type(v) is int and not -(2**63) <= v < 2**63) for v in parameters.values()):
        raise QueryError("Bindings must be strings or signed 64-bit integers, not booleans")
    return ParsedQuery(system, table, columns, predicates, dict(parameters))

