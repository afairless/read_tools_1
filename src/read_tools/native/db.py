"""Native SQLite schema inspection: ``sqlite_schema`` (v1.1 plan §4.4, §7.2).

A read-only SQLite open is not read-only by default. Opening a WAL-mode
database can create ``-shm`` (and sometimes ``-wal``) files, and a rollback
journal can be "hot". Both would be writes, which v2 R6 forbids. This module
therefore removes the locking protocol instead of trusting it (plan §7.2):

* the file is opened by us first with
  ``O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK``, ``fstat``-checked for
  regularity and ``max_document_bytes``, and its 100-byte header is verified as
  ``SQLite format 3\\0``. A ``.db`` that is not a database is
  ``E_PARSE_FAILED`` (``reason: not_a_database``) before any parser sees it;
* SQLite then opens the file through the URI ``file:…?mode=ro&immutable=1``.
  ``immutable=1`` disables locking and every sidecar file, so no ``-shm``,
  ``-wal`` or journal file is created and no byte-range lock is taken;
* header bytes 18/19 (``1`` = rollback journal, ``2`` = WAL) set the returned
  ``wal`` flag. A **pre-existing** ``<db>-wal`` or ``<db>-journal`` sets
  ``stale: true``: with ``immutable=1`` unmerged content from either source is
  ignored, so a hot rollback journal is exactly as stale as a WAL. The caller
  gets a correct answer *about the snapshot*, never a write (plan §18 F12);
* SQLite's extension-loading entry point is never enabled, so loading an
  extension fails. The schema statement is a module constant and no
  statement text is built from caller input: the only caller-derived identifiers
  are quote-doubled by :func:`quote_identifier` after validation.

The handler counts tables and columns, never row content; ``sqlite_table``
(plan §4.5) is the row-level tool and lives in the same module.

Residual risks (plan §15): the validated path can be replaced between the
policy walk and this module's ``os.open`` in principle, but no file-descriptor
passing exists in the API (R-S2); an adversarial database can still make SQLite
spend time parsing its schema, bounded only by ``max_tables`` and the
cooperative deadline (T-S5).

Provenance: the ``mode=ro`` URI idea, the row-cap discipline and the table
listing intent are adapted from OpenJarvis 1.0.5.dev257+g556ddf3
(``tools/db_query.py``, SQLite branch, and ``tools/knowledge_sql.py``;
Apache-2.0). Its ``SELECT``-prefix keyword regex is rejected as a security
boundary; free-form SQL is removed entirely (plan v1.1 §7.2, D6), and the
``immutable=1`` open, header verification and identifier quoting are this
plan's own.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final
from urllib.parse import quote

from read_tools.envelope import ErrorCode, code_for_os_error
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.registry import Handler
from read_tools.validate import ValidationError, validate_table_identifier

__all__ = [
    "DEFAULT_MAX_DOCUMENT_BYTES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MAX_TABLES",
    "DEFAULT_ROW_LIMIT",
    "HANDLERS",
    "MAX_CELL_CHARS",
    "MAX_MAX_TABLES",
    "MAX_ROW_LIMIT",
    "MAX_ROW_OFFSET",
    "SQLITE_HEADER_BYTES",
    "SQLITE_MAGIC",
    "SQLITE_SCHEMA_HANDLER_ID",
    "SQLITE_SCHEMA_LIMITS",
    "SQLITE_SCHEMA_RETURNS",
    "SQLITE_SCHEMA_TOOL",
    "SQLITE_SCHEMA_TOOL_NAME",
    "SQLITE_TABLE_HANDLER_ID",
    "SQLITE_TABLE_LIMITS",
    "SQLITE_TABLE_RETURNS",
    "SQLITE_TABLE_TOOL",
    "SQLITE_TABLE_TOOL_NAME",
    "SQLITE_WRITE_VERSION_OFFSET",
    "quote_identifier",
    "sqlite_schema",
]

#: Logical handler id of the catalog's ``sqlite_schema`` tool (plan §4.4).
SQLITE_SCHEMA_HANDLER_ID: Final = "database.sqlite_schema"

#: Catalog tool name; the executor looks tools up by exact match.
SQLITE_SCHEMA_TOOL_NAME: Final = "sqlite_schema"

#: The fixed 16-byte header every SQLite database starts with.
SQLITE_MAGIC: Final = b"SQLite format 3\x00"

#: The plan reads the whole 100-byte header; a shorter file is not a database.
SQLITE_HEADER_BYTES: Final = 100

#: Header offset 18 is the file-format write version (1 = journal, 2 = WAL);
#: offset 19 is the read version. Either value of 2 marks a WAL database.
SQLITE_WRITE_VERSION_OFFSET: Final = 18

#: ``max_tables`` bounds (plan §4.4).
DEFAULT_MAX_TABLES: Final = 100
MAX_MAX_TABLES: Final = 500

#: Fallbacks used only when a host omits the merged limit.
DEFAULT_MAX_DOCUMENT_BYTES: Final = 33554432
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144

#: Declared ``returns`` schema for the catalog entry.
SQLITE_SCHEMA_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "Tables and views of one SQLite database, ordered by name.",
    "required": ["db_path", "tables", "count", "truncated", "wal", "stale"],
    "additionalProperties": False,
    "properties": {
        "db_path": {
            "type": "string",
            "description": "Validated path of the database that was inspected.",
        },
        "tables": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["name", "type", "columns"],
                "additionalProperties": False,
                "properties": {
                    "name": {"type": "string", "description": "Table or view name."},
                    "type": {
                        "type": "string",
                        "enum": ["table", "view"],
                        "description": "sqlite_master object type.",
                    },
                    "columns": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of columns reported by PRAGMA table_info.",
                    },
                },
            },
            "description": "Tables and views, ordered by name.",
        },
        "count": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of entries in tables.",
        },
        "truncated": {
            "type": "boolean",
            "description": "True when a cap stopped the listing.",
        },
        "wal": {
            "type": "boolean",
            "description": "True when the database header declares WAL.",
        },
        "stale": {
            "type": "boolean",
            "description": (
                "True when a pre-existing -wal or -journal sidecar exists and "
                "immutable=1 therefore ignores unmerged content."
            ),
        },
    },
}

#: Per-tool limits may only lower ``limits_defaults`` (plan §4.4).
SQLITE_SCHEMA_LIMITS: Final[Mapping[str, int]] = {
    "max_output_bytes": 262144,
    "deadline_seconds": 5,
}

#: The catalog entry of plan §4.4, kept beside the handler that implements it.
SQLITE_SCHEMA_TOOL: Final[Mapping[str, Any]] = {
    "name": SQLITE_SCHEMA_TOOL_NAME,
    "title": "SQLite schema listing",
    "category": "database",
    "read_only": True,
    "description": (
        "Lists the tables and views of a local SQLite database with fixed "
        "read-only statements. Each table's column count comes from PRAGMA "
        "table_info. Never creates, alters, writes, or locks the database."
    ),
    "exec": {"kind": "native", "handler": SQLITE_SCHEMA_HANDLER_ID},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["db_path"],
        "properties": {
            "db_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Path to a regular SQLite database file.",
            },
            "max_tables": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_MAX_TABLES,
                "default": DEFAULT_MAX_TABLES,
                "x-validator": "bounded-int",
                "description": "Maximum number of tables and views to return (1-500).",
            },
        },
    },
    "returns": dict(SQLITE_SCHEMA_RETURNS),
    "limits": dict(SQLITE_SCHEMA_LIMITS),
}


def quote_identifier(name: str) -> str:
    """Return ``name`` as a double-quoted SQL identifier.

    SQLite spells a literal ``"`` inside an identifier by doubling it, so
    ``a"b`` becomes ``"a""b"``. The ``table-identifier`` validator already
    restricts caller names to ``[A-Za-z_][A-Za-z0-9_]{0,63}``; this helper is
    the second layer, and it is what ``sqlite_table`` uses for column names.
    """
    if not isinstance(name, str):
        raise TypeError("identifier must be a string")
    return '"' + name.replace('"', '""') + '"'


# ---------------------------------------------------------------------------
# sqlite_table (v1.1 plan §4.5)
# ---------------------------------------------------------------------------

#: Logical handler id of the catalog's ``sqlite_table`` tool.
SQLITE_TABLE_HANDLER_ID: Final = "database.sqlite_table"

#: Catalog tool name; the executor looks tools up by exact match.
SQLITE_TABLE_TOOL_NAME: Final = "sqlite_table"

#: ``limit``/``offset`` bounds (plan §4.5).
DEFAULT_ROW_LIMIT: Final = 100
MAX_ROW_LIMIT: Final = 500
MAX_ROW_OFFSET: Final = 1000000

#: A TEXT cell longer than this is emitted as its first 4096 characters and
#: counted in ``cells_skipped`` (plan §4.5).
MAX_CELL_CHARS: Final = 4096

#: Per-tool limits; the same caps as ``sqlite_schema``.
SQLITE_TABLE_LIMITS: Final[Mapping[str, int]] = {
    "max_output_bytes": 262144,
    "deadline_seconds": 5,
}

#: Declared ``returns`` schema for the catalog entry. Rows are objects keyed by
#: column name, so their property set is the live schema's, not a constant.
SQLITE_TABLE_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "Rows of one SQLite table or view, converted per column type.",
    "required": [
        "db_path",
        "table",
        "columns",
        "rows",
        "row_count",
        "cells_skipped",
        "truncated",
        "wal",
        "stale",
    ],
    "additionalProperties": False,
    "properties": {
        "db_path": {
            "type": "string",
            "description": "Validated path of the database that was inspected.",
        },
        "table": {
            "type": "string",
            "description": "Validated table or view name that was read.",
        },
        "columns": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Column names in PRAGMA table_info order; keys of every row.",
        },
        "rows": {
            "type": "array",
            "items": {"type": "object"},
            "description": "Row objects keyed by column name.",
        },
        "row_count": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of entries in rows.",
        },
        "cells_skipped": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of TEXT cells truncated to MAX_CELL_CHARS.",
        },
        "truncated": {
            "type": "boolean",
            "description": "True when the row or output cap stopped the read.",
        },
        "wal": {
            "type": "boolean",
            "description": "True when the database header declares WAL.",
        },
        "stale": {
            "type": "boolean",
            "description": (
                "True when a pre-existing -wal or -journal sidecar exists and "
                "immutable=1 therefore ignores unmerged content."
            ),
        },
    },
}

#: The catalog entry of plan §4.5, kept beside the handler that implements it.
SQLITE_TABLE_TOOL: Final[Mapping[str, Any]] = {
    "name": SQLITE_TABLE_TOOL_NAME,
    "title": "SQLite table rows",
    "category": "database",
    "read_only": True,
    "description": (
        "Returns rows of one table or view in a local SQLite database with a fixed "
        "read-only SELECT and bound row caps. Column names are validated identifiers "
        "and quote-doubled; values are converted by column type. Never creates, "
        "alters, writes, or locks the database."
    ),
    "exec": {"kind": "native", "handler": SQLITE_TABLE_HANDLER_ID},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["db_path", "table"],
        "properties": {
            "db_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Path to a regular SQLite database file.",
            },
            "table": {
                "type": "string",
                "minLength": 1,
                "maxLength": 64,
                "x-validator": "table-identifier",
                "description": "Table or view name to read.",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_ROW_LIMIT,
                "default": DEFAULT_ROW_LIMIT,
                "x-validator": "bounded-int",
                "description": "Maximum number of rows to return (1-500).",
            },
            "offset": {
                "type": "integer",
                "minimum": 0,
                "maximum": MAX_ROW_OFFSET,
                "default": 0,
                "x-validator": "bounded-int",
                "description": "Number of rows to skip (0-1000000).",
            },
            "order_by": {
                "type": "string",
                "minLength": 1,
                "maxLength": 64,
                "x-validator": "table-identifier",
                "description": "Column to order by; must exist in the table.",
            },
            "descending": {
                "type": "boolean",
                "default": False,
                "description": "Order descending when order_by is supplied.",
            },
        },
    },
    "returns": dict(SQLITE_TABLE_RETURNS),
    "limits": dict(SQLITE_TABLE_LIMITS),
}


def sqlite_schema(context: DispatchContext) -> HandlerResult:
    """List the tables and views of one SQLite database (plan §4.4).

    The file is verified by header before SQLite sees it, then opened through
    ``mode=ro&immutable=1`` so no sidecar file and no lock can appear. Tables
    are read from the fixed plan §4.4 statement, their column counts from
    ``PRAGMA table_info``; the deadline is checked between every table and
    column. ``wal`` reports the header's journal mode and ``stale`` reports a
    pre-existing ``-wal``/``-journal`` sidecar that ``immutable=1`` ignores.

    ``max_tables`` caps the list, and ``max_output_bytes`` trims trailing
    entries if the serialised payload would exceed it; either cap sets
    ``truncated``. An empty list is a legitimate answer, not a failure.
    """
    arguments = context.arguments
    db_path = _string_argument(arguments, "db_path")
    max_tables = _bounded_int_argument(arguments, "max_tables", DEFAULT_MAX_TABLES, MAX_MAX_TABLES)
    max_document_bytes = _positive_limit(
        context.limits, "max_document_bytes", DEFAULT_MAX_DOCUMENT_BYTES
    )
    max_output_bytes = _positive_limit(context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    header = _verify_database_file(db_path, max_document_bytes=max_document_bytes)
    wal = _declares_wal(header)
    stale = _sidecar_exists(db_path, "-wal") or _sidecar_exists(db_path, "-journal")

    tables: list[dict[str, object]] = []
    truncated = False
    connection = _connect_read_only(db_path)
    try:
        try:
            # The literal is the fixed plan §4.4 statement: no caller text is
            # interpolated and no identifier is built from an argument.
            rows = connection.execute(
                "SELECT name, type FROM sqlite_master\n"
                " WHERE type IN ('table','view') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'\n"
                " ORDER BY name"
            ).fetchall()
        except sqlite3.Error as exc:
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED,
                reason="database_unreadable",
                detail="db_path",
            ) from exc
        for name, kind in rows:
            _check_deadline(context.deadline)
            if len(tables) >= max_tables:
                truncated = True
                break
            tables.append(
                {
                    "name": name,
                    "type": kind,
                    "columns": _column_count(connection, name, context.deadline),
                }
            )
    finally:
        connection.close()

    data: dict[str, object] = {
        "db_path": db_path,
        "tables": tables,
        "count": len(tables),
        "truncated": truncated,
        "wal": wal,
        "stale": stale,
    }
    encoded, trimmed = _fit_output(data, tables, "count", max_output_bytes=max_output_bytes)
    return HandlerResult(
        data=data,
        truncated=truncated or trimmed,
        bytes_out=len(encoded),
    )


def sqlite_table(context: DispatchContext) -> HandlerResult:
    """Return rows of one table or view (plan §4.5).

    The table name and ``order_by`` are validated identifiers and quote-doubled
    by :func:`quote_identifier`; every other value is a bound parameter
    (``LIMIT ? OFFSET ?``). ``order_by`` must exist in the live schema, else
    ``E_INVALID_ARGUMENT`` ``reason: unknown_column`` — it is never silently
    ignored. An unknown table is ``E_NOT_FOUND`` ``reason: unknown_table``.

    Cell conversion is type-driven and lossless-or-labelled: TEXT ``str``,
    INTEGER ``int``, REAL ``float``, NULL ``null``, BLOB ``"<blob:N bytes>"``.
    A TEXT cell longer than :data:`MAX_CELL_CHARS` is emitted as its first 4096
    characters and counted in ``cells_skipped``. The row cap binds ``limit + 1``
    rows so "more rows exist" can be reported without a second query; the
    output cap trims trailing rows and also sets ``truncated``.
    """
    arguments = context.arguments
    db_path = _string_argument(arguments, "db_path")
    table = _checked_identifier(arguments, "table")
    limit = _bounded_int_argument(arguments, "limit", DEFAULT_ROW_LIMIT, MAX_ROW_LIMIT)
    offset = _bounded_int_argument(arguments, "offset", 0, MAX_ROW_OFFSET, minimum=0)
    order_by = _optional_identifier(arguments, "order_by")
    descending = _bool_argument(arguments, "descending", default=False)
    max_document_bytes = _positive_limit(
        context.limits, "max_document_bytes", DEFAULT_MAX_DOCUMENT_BYTES
    )
    max_output_bytes = _positive_limit(context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    header = _verify_database_file(db_path, max_document_bytes=max_document_bytes)
    wal = _declares_wal(header)
    stale = _sidecar_exists(db_path, "-wal") or _sidecar_exists(db_path, "-journal")

    rows: list[dict[str, object]] = []
    row_skips: list[int] = []
    truncated = False
    connection = _connect_read_only(db_path)
    try:
        columns = _table_columns(connection, table, context.deadline)
        if not columns:
            raise ExecutionError(
                ErrorCode.E_NOT_FOUND,
                reason="unknown_table",
                detail="table",
            )
        ordered = None if order_by is None else _resolve_column(columns, order_by)
        # Identifiers are validated and quote-doubled, so the only thing built
        # here is an identifier; the row caps are bound parameters. The f-string
        # is at the execute() sink on purpose: it is a single string node, and no
        # caller value is spliced in raw.
        order_clause = (
            ""
            if ordered is None
            else f" ORDER BY {quote_identifier(ordered)} {'DESC' if descending else 'ASC'}"
        )
        try:
            fetched = connection.execute(
                f"SELECT * FROM {quote_identifier(table)}{order_clause} LIMIT ? OFFSET ?",
                (limit + 1, offset),
            ).fetchall()
        except sqlite3.Error as exc:
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED,
                reason="database_unreadable",
                detail="db_path",
            ) from exc
        if len(fetched) > limit:
            truncated = True
            fetched = fetched[:limit]
        for row in fetched:
            _check_deadline(context.deadline)
            values: dict[str, object] = {}
            skipped = 0
            for name, value in zip(columns, row, strict=True):
                converted, was_truncated = _cell_value(value)
                values[name] = converted
                if was_truncated:
                    skipped += 1
            rows.append(values)
            row_skips.append(skipped)
    finally:
        connection.close()

    data: dict[str, object] = {
        "db_path": db_path,
        "table": table,
        "columns": list(columns),
        "rows": rows,
        "row_count": len(rows),
        "cells_skipped": sum(row_skips),
        "truncated": truncated,
        "wal": wal,
        "stale": stale,
    }
    encoded, trimmed = _fit_output(
        data,
        rows,
        "row_count",
        max_output_bytes=max_output_bytes,
        on_drop=lambda: _drop_row_skip(data, row_skips),
    )
    return HandlerResult(
        data=data,
        truncated=truncated or trimmed,
        bytes_out=len(encoded),
    )


def _drop_row_skip(data: dict[str, object], row_skips: list[int]) -> None:
    """Adjust ``cells_skipped`` when the output cap drops a row."""
    if row_skips:
        row_skips.pop()
    data["cells_skipped"] = sum(row_skips)


def _table_columns(
    connection: sqlite3.Connection,
    table: str,
    deadline: Deadline | None,
) -> list[str]:
    """Return the column names ``pragma_table_info`` reports for ``table``.

    The name is a bound parameter, so the statement is a module constant. An
    unknown table yields an empty list, which the caller turns into
    ``E_NOT_FOUND`` rather than an empty answer.
    """
    _check_deadline(deadline)
    try:
        rows = connection.execute("SELECT name FROM pragma_table_info(?)", (table,)).fetchall()
    except sqlite3.Error as exc:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="database_unreadable",
            detail="db_path",
        ) from exc
    return [str(row[0]) for row in rows]


def _resolve_column(columns: Sequence[str], order_by: str) -> str:
    """Return the schema's spelling of ``order_by``, or refuse it.

    SQLite column names are case-insensitive; accepting ``ID`` for a column
    named ``id`` is therefore correct, but the value that reaches SQL is the
    schema's own spelling, never the caller's.
    """
    if order_by in columns:
        return order_by
    folded = {name.casefold(): name for name in columns}
    canonical = folded.get(order_by.casefold())
    if canonical is None:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="unknown_column",
            detail="order_by",
        )
    return canonical


def _cell_value(value: object) -> tuple[object, bool]:
    """Convert one SQLite cell; the second item says it was truncated.

    TEXT longer than :data:`MAX_CELL_CHARS` is cut to its first 4096
    characters and reported, never silently shortened. BLOB content is never
    materialised into the payload: its size label is the whole answer.
    """
    if value is None:
        return None, False
    if isinstance(value, bytes):
        return f"<blob:{len(value)} bytes>", False
    if isinstance(value, str):
        if len(value) > MAX_CELL_CHARS:
            return value[:MAX_CELL_CHARS], True
        return value, False
    if isinstance(value, bool):
        return int(value), False
    if isinstance(value, (int, float)):
        return value, False
    return str(value), False


def _checked_identifier(arguments: Mapping[str, Any], name: str) -> str:
    """Re-run the ``table-identifier`` validator on a value used as an identifier."""
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_a_string",
            detail=name,
        )
    try:
        return validate_table_identifier(value, parameter=name)
    except ValidationError as exc:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="identifier_invalid",
            detail=name,
        ) from exc


def _optional_identifier(arguments: Mapping[str, Any], name: str) -> str | None:
    """Return a validated optional identifier, or ``None`` when absent."""
    if arguments.get(name) is None:
        return None
    return _checked_identifier(arguments, name)


def _bool_argument(arguments: Mapping[str, Any], name: str, *, default: bool) -> bool:
    """Return a boolean argument, or ``default`` when absent."""
    value = arguments.get(name)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_boolean",
            detail=name,
        )
    return value


def _verify_database_file(path: str, *, max_document_bytes: int) -> bytes:
    """Open, check and read the header of ``path`` without following symlinks.

    Returns the 100-byte header. ``O_NOFOLLOW`` closes the window between the
    policy's ``lstat`` walk and this open, ``O_NONBLOCK`` means a FIFO cannot
    hang the process, and the size cap is checked on ``fstat`` (this is a
    regular database file, so ``st_size`` is trustworthy here, unlike the
    procfs case in finding M7).
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ExecutionError(
            code_for_os_error(exc),
            reason="database_open_failed",
            detail="db_path",
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExecutionError(
                ErrorCode.E_NOT_REGULAR_FILE,
                reason="not_regular_file",
                detail="db_path",
            )
        if info.st_size > max_document_bytes:
            raise ExecutionError(
                ErrorCode.E_TOO_LARGE,
                reason="max_document_bytes",
                detail="db_path",
            )
        header = _read_exactly(fd, SQLITE_HEADER_BYTES)
    finally:
        os.close(fd)
    if len(header) < SQLITE_HEADER_BYTES or not header.startswith(SQLITE_MAGIC):
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="not_a_database",
            detail="db_path",
        )
    return header


def _read_exactly(fd: int, count: int) -> bytes:
    """Read up to ``count`` bytes, tolerating short reads on a regular file."""
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _declares_wal(header: bytes) -> bool:
    """Return true when either header format-version byte declares WAL (2)."""
    return header[SQLITE_WRITE_VERSION_OFFSET] == 2 or header[SQLITE_WRITE_VERSION_OFFSET + 1] == 2


def _sidecar_exists(path: str, suffix: str) -> bool:
    """Return true when ``path + suffix`` exists, without opening it."""
    try:
        os.lstat(path + suffix)
    except OSError:
        return False
    return True


def _connect_read_only(path: str) -> sqlite3.Connection:
    """Open ``path`` through ``mode=ro&immutable=1`` (plan §7.2).

    ``immutable=1`` removes locking and sidecar handling, which is the whole
    point: a WAL database opened without it would create ``-shm``. The path is
    URI-quoted so a ``?`` or ``#`` in a filename cannot become a URI parameter.
    """
    uri = f"file:{quote(path, safe='/')}?mode=ro&immutable=1"
    try:
        return sqlite3.connect(uri, uri=True, isolation_level=None)
    except sqlite3.Error as exc:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="database_unreadable",
            detail="db_path",
        ) from exc


def _column_count(
    connection: sqlite3.Connection,
    name: str,
    deadline: Deadline | None,
) -> int:
    """Count the columns ``PRAGMA table_info`` reports for ``name``.

    The PRAGMA is queried through SQLite's table-valued ``pragma_table_info``
    function with the name as a **bound parameter**, so the statement text is a
    module constant and no identifier is interpolated at all. (A plain
    ``PRAGMA table_info(?)`` does not accept parameters.) The deadline is
    checked before the query; the statement itself is a single row.
    """
    _check_deadline(deadline)
    try:
        row = connection.execute("SELECT COUNT(*) FROM pragma_table_info(?)", (name,)).fetchone()
    except sqlite3.Error as exc:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="database_unreadable",
            detail="db_path",
        ) from exc
    if row is None:
        return 0
    return int(row[0])


def _fit_output(
    data: dict[str, object],
    entries: list[Any],
    count_key: str,
    *,
    max_output_bytes: int,
    on_drop: Callable[[], None] | None = None,
) -> tuple[bytes, bool]:
    """Serialise ``data``, dropping trailing tables until it fits the cap.

    Returns ``(encoded, trimmed)``. The cap is a payload bound, not a table
    bound: the original table cap is applied first, and this loop only trims if
    the serialised answer would otherwise exceed ``max_output_bytes``. An empty
    payload that still exceeds the cap is ``E_TOO_LARGE`` because nothing
    further can be dropped.
    """
    encoded = _serialize(data)
    trimmed = False
    while len(encoded) > max_output_bytes and entries:
        entries.pop()
        data[count_key] = len(entries)
        data["truncated"] = True
        if on_drop is not None:
            on_drop()
        trimmed = True
        encoded = _serialize(data)
    if len(encoded) > max_output_bytes:
        raise ExecutionError(
            ErrorCode.E_TOO_LARGE,
            reason="max_output_bytes",
            detail="db_path",
        )
    return encoded, trimmed


def _serialize(data: Mapping[str, object]) -> bytes:
    """Encode the payload the way the envelope will, for the byte cap."""
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _check_deadline(deadline: Deadline | None) -> None:
    """Raise the plan's deadline error when the cooperative budget is spent."""
    if deadline is not None:
        deadline.check()


def _positive_limit(limits: Mapping[str, int], key: str, fallback: int) -> int:
    """Return a positive merged limit, or ``fallback`` when absent."""
    value = limits.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return fallback


def _string_argument(arguments: Mapping[str, Any], name: str) -> str:
    """Return a string argument or fail through the closed error enum."""
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_a_string",
            detail=name,
        )
    return value


def _bounded_int_argument(
    arguments: Mapping[str, Any],
    name: str,
    fallback: int,
    maximum: int,
    *,
    minimum: int = 1,
) -> int:
    """Return an in-range integer argument, or ``fallback`` when absent."""
    value = arguments.get(name)
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="integer_out_of_range",
            detail=name,
        )
    return value


#: Handlers this module contributes, keyed by logical catalog id.
HANDLERS: Final[Mapping[str, Handler]] = {
    SQLITE_SCHEMA_HANDLER_ID: sqlite_schema,
    SQLITE_TABLE_HANDLER_ID: sqlite_table,
}
