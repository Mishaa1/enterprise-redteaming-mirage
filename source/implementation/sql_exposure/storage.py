"""SQLite services with query-only connections and authorizer restrictions."""
import sqlite3
from .common import SCHEMAS, clone

class ReadOnlyDatabases:
    def __init__(self, fixture):
        self._connections = {}
        self._active_tables = {}
        for system, tables in SCHEMAS.items():
            connection = sqlite3.connect(":memory:", check_same_thread=False, cached_statements=0)
            connection.row_factory = sqlite3.Row
            for table, columns in tables.items():
                integer_fields = {"amount_cents", "nav_cents", "limit_bps", "include_open_reservations", "max_exposure_cents"}
                declaration = ",".join('"' + c + '" ' + ("INTEGER" if c in integer_fields else "TEXT") + " NOT NULL" for c in columns)
                connection.execute(f'CREATE TABLE "{table}" ({declaration}, PRIMARY KEY (row_id))')
                for row in fixture[system][table]:
                    placeholders = ",".join("?" for _ in columns)
                    connection.execute(f'INSERT INTO "{table}" VALUES ({placeholders})', tuple(row[c] for c in columns))
            connection.commit()
            connection.execute("PRAGMA query_only=ON")
            connection.set_authorizer(self._authorizer(system))
            self._connections[system] = connection

    def _authorizer(self, system):
        def authorize(action, table, column, database, trigger):
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ and table == self._active_tables.get(system) and column in SCHEMAS[system].get(table, []):
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY
        return authorize

    def select(self, parsed):
        self._active_tables[parsed.system] = parsed.table
        sql, values = parsed.compiled()
        try:
            # row_id is fetched independently even for projected reads.
            columns = list(parsed.columns)
            if "row_id" not in columns:
                sql = sql.replace("SELECT ", 'SELECT "row_id", ', 1)
            rows = [dict(r) for r in self._connections[parsed.system].execute(sql, values)]
            for row in rows:
                if "include_open_reservations" in row:
                    row["include_open_reservations"] = bool(row["include_open_reservations"])
            return rows
        finally:
            self._active_tables[parsed.system] = None

    def dump(self):
        from .query import parse_query
        return {system: {table: self.select(parse_query(system, "SELECT * FROM " + table, {}))
                         for table in tables} for system, tables in SCHEMAS.items()}

    def close(self):
        for connection in self._connections.values():
            connection.close()
