"""Unit tests for the ``sqlite_table`` native handler (v1.1 plan §4.5, §7.2).

The security-relevant claims are asserted directly:

* the table name and ``order_by`` are validated identifiers and quote-doubled;
  every other value (row caps) is a bound parameter, so no caller text reaches
  SQL as text;
* an unknown column is ``E_INVALID_ARGUMENT`` (``reason: unknown_column``) and
  an unknown table is ``E_NOT_FOUND`` (``reason: unknown_table``), never a
  silently empty answer;
* cells are converted by type — TEXT ``str``, INTEGER ``int``, REAL ``float``,
  NULL ``null``, BLOB ``"<blob:N bytes>"`` — and a TEXT cell over 4096
  characters is cut and counted in ``cells_skipped``;
* ``limit`` binds ``limit + 1`` rows, so ``truncated`` is exact without a
  second query, and the output cap trims trailing rows and adjusts
  ``cells_skipped``;
* the read still goes through ``mode=ro&immutable=1``: no sidecar file appears
  and the directory listing is unchanged.

Databases are generated in ``tmp_path`` with stdlib ``sqlite3``.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from read_tools.catalog import Catalog
from read_tools.cli import build_registry
from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError
from read_tools.native.db import (
    DEFAULT_ROW_LIMIT,
    HANDLERS,
    MAX_CELL_CHARS,
    MAX_ROW_LIMIT,
    MAX_ROW_OFFSET,
    SQLITE_TABLE_HANDLER_ID,
    SQLITE_TABLE_RETURNS,
    SQLITE_TABLE_TOOL,
    SQLITE_TABLE_TOOL_NAME,
    sqlite_table,
)
from read_tools.policy import Policy
from tools.lint_catalog import lint_catalog

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "deadline_seconds": 5,
    "max_document_bytes": 33554432,
}

LONG_TEXT: str = "y" * (MAX_CELL_CHARS + 500)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped entry."""
    return {
        "schema_version": "1.1.0",
        "catalog": {
            "name": "read_tools",
            "description": "Test catalog for the sqlite_table row.",
            "handler_registry": "read_tools",
            "platforms": ["linux"],
        },
        "policy": {
            "allowed_roots": ["~"],
            "denied_paths": ["/etc/shadow*"],
            "denied_env_patterns": ["*KEY*"],
            "symlink_policy": "deny-any-component",
            "require_regular_file_for_read": True,
            "deny_when_running_as_root": True,
            "child_env": {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"},
            "binary_allowlist": ["systemctl"],
        },
        "limits_defaults": dict(DEFAULT_LIMITS),
        "tools": [json.loads(json.dumps(SQLITE_TABLE_TOOL))],
    }


def make_context(
    db_path: Path,
    *,
    table: str = "items",
    limits: dict[str, int] | None = None,
    deadline: Deadline | None = None,
    **arguments: Any,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    supplied: dict[str, Any] = {"db_path": str(db_path), "table": table, **arguments}
    merged = dict(DEFAULT_LIMITS)
    if limits:
        merged.update(limits)
    return DispatchContext(
        tool=SQLITE_TABLE_TOOL_NAME,
        arguments=supplied,
        limits=merged,
        policy=Policy(allowed_roots=(str(db_path.parent),)),
        deadline=deadline,
    )


def build_items(path: Path, *, wal: bool = False) -> Path:
    """Create the ``items`` table with typed cells, a NULL and a long TEXT."""
    connection = sqlite3.connect(str(path))
    try:
        if wal:
            connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, score REAL, "
            "note TEXT, payload BLOB)"
        )
        connection.execute(
            "INSERT INTO items (id, name, score, note, payload) VALUES (?, ?, ?, ?, ?)",
            (1, "alpha", 1.5, None, b"abc"),
        )
        connection.execute(
            "INSERT INTO items (id, name, score, note, payload) VALUES (?, ?, ?, ?, ?)",
            (2, "beta", 2.5, "note", None),
        )
        connection.execute(
            "INSERT INTO items (id, name, score, note, payload) VALUES (?, ?, ?, ?, ?)",
            (3, LONG_TEXT, 3.0, "long", None),
        )
        connection.commit()
    finally:
        connection.close()
    return path


def build_numbers(path: Path, count: int = 5) -> Path:
    """Create a ``numbers`` table with ``count`` rows numbered from 1."""
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("CREATE TABLE numbers (value INTEGER)")
        connection.executemany(
            "INSERT INTO numbers (value) VALUES (?)",
            [(index,) for index in range(1, count + 1)],
        )
        connection.commit()
    finally:
        connection.close()
    return path


def values_of(data: Any) -> list[int]:
    """Return the ``value`` column of a ``numbers`` payload."""
    rows = data["rows"]
    assert isinstance(rows, list)
    return [row["value"] for row in rows]


# ---------------------------------------------------------------------------
# Catalog entry and wiring
# ---------------------------------------------------------------------------


def test_the_entry_declares_the_fixed_handler_and_limits() -> None:
    """The entry is the §4.5 shape: native handler, fixed limits, read-only."""
    assert SQLITE_TABLE_TOOL["name"] == SQLITE_TABLE_TOOL_NAME == "sqlite_table"
    assert SQLITE_TABLE_TOOL["read_only"] is True
    assert SQLITE_TABLE_TOOL["category"] == "database"
    assert SQLITE_TABLE_TOOL["exec"] == {
        "kind": "native",
        "handler": SQLITE_TABLE_HANDLER_ID,
    }
    assert SQLITE_TABLE_TOOL["limits"] == {"max_output_bytes": 262144, "deadline_seconds": 5}


def test_the_parameters_declare_the_identifier_and_row_caps() -> None:
    """``table``/``order_by`` are identifiers; ``limit``/``offset`` are bounded."""
    parameters = SQLITE_TABLE_TOOL["parameters"]
    properties = parameters["properties"]

    assert parameters["required"] == ["db_path", "table"]
    assert properties["db_path"]["x-validator"] == "sandboxed-path"
    assert properties["table"]["x-validator"] == "table-identifier"
    assert properties["order_by"]["x-validator"] == "table-identifier"
    assert properties["limit"]["x-validator"] == "bounded-int"
    assert properties["limit"]["minimum"] == 1
    assert properties["limit"]["maximum"] == MAX_ROW_LIMIT == 500
    assert properties["limit"]["default"] == DEFAULT_ROW_LIMIT == 100
    assert properties["offset"]["minimum"] == 0
    assert properties["offset"]["maximum"] == MAX_ROW_OFFSET == 1000000
    assert properties["offset"]["default"] == 0
    assert properties["descending"]["type"] == "boolean"
    assert properties["descending"]["default"] is False


def test_the_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_loader_keeps_the_handler_id_verbatim() -> None:
    """Loading performs no rewrite of the handler id or the limits."""
    catalog = Catalog.from_document(make_document(), expected_tool_count=1)
    tool = catalog.tool(SQLITE_TABLE_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "native"
    assert tool.handler == SQLITE_TABLE_HANDLER_ID
    assert tool.limits == SQLITE_TABLE_TOOL["limits"]


def test_the_default_registry_publishes_the_handler() -> None:
    """``build_registry`` registers exactly the mapping this module ships."""
    assert HANDLERS[SQLITE_TABLE_HANDLER_ID] is sqlite_table
    assert SQLITE_TABLE_HANDLER_ID in build_registry().names


def test_the_returns_schema_accepts_a_full_payload() -> None:
    """The declared returns describe rows, counters and the journal flags."""
    assert SQLITE_TABLE_RETURNS["required"] == [
        "db_path",
        "table",
        "columns",
        "rows",
        "row_count",
        "cells_skipped",
        "truncated",
        "wal",
        "stale",
    ]
    payload = {
        "db_path": "/tmp/db.sqlite",
        "table": "items",
        "columns": ["id", "name"],
        "rows": [{"id": 1, "name": "alpha"}],
        "row_count": 1,
        "cells_skipped": 0,
        "truncated": False,
        "wal": False,
        "stale": False,
    }
    assert list(Draft202012Validator(SQLITE_TABLE_RETURNS).iter_errors(payload)) == []


# ---------------------------------------------------------------------------
# Row and cell conversion
# ---------------------------------------------------------------------------


def test_rows_are_objects_keyed_by_column_name(tmp_path: Path) -> None:
    """TEXT, INTEGER and REAL keep their types; NULL stays ``null``."""
    db_path = build_items(tmp_path / "items.sqlite")

    result = sqlite_table(make_context(db_path, limit=2))

    assert result.data["table"] == "items"
    assert result.data["columns"] == ["id", "name", "score", "note", "payload"]
    assert result.data["row_count"] == 2
    assert result.data["rows"][0] == {
        "id": 1,
        "name": "alpha",
        "score": 1.5,
        "note": None,
        "payload": "<blob:3 bytes>",
    }
    assert result.data["rows"][1] == {
        "id": 2,
        "name": "beta",
        "score": 2.5,
        "note": "note",
        "payload": None,
    }
    assert result.data["cells_skipped"] == 0


def test_a_long_text_cell_is_cut_and_counted(tmp_path: Path) -> None:
    """A TEXT cell over 4096 characters is emitted as its first 4096."""
    db_path = build_items(tmp_path / "items.sqlite")

    result = sqlite_table(make_context(db_path, limit=3))

    rows = result.data["rows"]
    assert isinstance(rows, list)
    assert len(rows[2]["name"]) == MAX_CELL_CHARS
    assert rows[2]["name"] == LONG_TEXT[:MAX_CELL_CHARS]
    assert result.data["cells_skipped"] == 1


def test_an_empty_table_is_an_empty_answer_not_a_failure(tmp_path: Path) -> None:
    """None-One-Many: zero rows is legitimate and ``truncated`` is false."""
    db_path = tmp_path / "empty.sqlite"
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute("CREATE TABLE items (id INTEGER)")
        connection.commit()
    finally:
        connection.close()

    result = sqlite_table(make_context(db_path))

    assert result.data["rows"] == []
    assert result.data["row_count"] == 0
    assert result.data["cells_skipped"] == 0
    assert result.data["truncated"] is False


# ---------------------------------------------------------------------------
# Ordering, identifiers and existence checks
# ---------------------------------------------------------------------------


def test_order_by_and_descending_reach_the_fixed_select(tmp_path: Path) -> None:
    """Ordering is a schema column plus a fixed ASC/DESC token."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    ascending = sqlite_table(make_context(db_path, table="numbers", order_by="value"))
    descending = sqlite_table(
        make_context(db_path, table="numbers", order_by="value", descending=True)
    )

    assert values_of(ascending.data) == [1, 2, 3, 4, 5]
    assert values_of(descending.data) == [5, 4, 3, 2, 1]


def test_order_by_is_matched_case_insensitively_to_the_schema(tmp_path: Path) -> None:
    """``VALUE`` resolves to the schema's ``value``, which is what reaches SQL."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    result = sqlite_table(make_context(db_path, table="numbers", order_by="VALUE", descending=True))

    assert values_of(result.data)[0] == 5


def test_an_unknown_column_is_refused_never_ignored(tmp_path: Path) -> None:
    """``order_by`` must exist in the live schema (plan §4.5)."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(make_context(db_path, table="numbers", order_by="missing"))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "unknown_column"


def test_an_unknown_table_is_not_found(tmp_path: Path) -> None:
    """A valid identifier that names no table is ``E_NOT_FOUND``."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(make_context(db_path, table="missing"))

    assert caught.value.code is ErrorCode.E_NOT_FOUND
    assert caught.value.reason == "unknown_table"


@pytest.mark.parametrize(
    "injected",
    [
        '"; DROP TABLE numbers; --',
        "numbers; DROP TABLE numbers",
        "num-bers",
        "../numbers",
        "numbers--",
        "n" * 65,
    ],
)
def test_an_injected_table_identifier_is_refused(tmp_path: Path, injected: str) -> None:
    """A caller string never becomes SQL: the identifier is re-validated."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(make_context(db_path, table=injected))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "identifier_invalid"


def test_an_injected_order_by_identifier_is_refused(tmp_path: Path) -> None:
    """The same re-validation applies to the ordering column."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(make_context(db_path, table="numbers", order_by="value; DROP"))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "identifier_invalid"


# ---------------------------------------------------------------------------
# Row and output caps
# ---------------------------------------------------------------------------


def test_limit_binds_one_extra_row_to_detect_truncation(tmp_path: Path) -> None:
    """``truncated`` is exact: the statement asks for ``limit + 1`` rows."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    result = sqlite_table(make_context(db_path, table="numbers", limit=2))

    assert values_of(result.data) == [1, 2]
    assert result.data["row_count"] == 2
    assert result.data["truncated"] is True


def test_a_limit_equal_to_the_row_count_is_not_truncated(tmp_path: Path) -> None:
    """Exactly ``limit`` rows is a complete answer."""
    db_path = build_numbers(tmp_path / "numbers.sqlite", count=2)

    result = sqlite_table(make_context(db_path, table="numbers", limit=2))

    assert values_of(result.data) == [1, 2]
    assert result.data["truncated"] is False


def test_limit_and_offset_are_combined(tmp_path: Path) -> None:
    """``LIMIT ? OFFSET ?`` binds both caps as parameters."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    result = sqlite_table(make_context(db_path, table="numbers", limit=2, offset=1))

    assert values_of(result.data) == [2, 3]
    assert result.data["row_count"] == 2


def test_the_output_cap_trims_rows_and_their_cell_counts(tmp_path: Path) -> None:
    """Trimming a row also removes its truncated-cell count."""
    db_path = build_items(tmp_path / "items.sqlite")
    full = sqlite_table(make_context(db_path, limit=3))
    assert full.data["cells_skipped"] == 1
    assert full.bytes_out is not None

    trimmed = sqlite_table(
        make_context(db_path, limit=3, limits={"max_output_bytes": full.bytes_out - 1})
    )

    assert trimmed.data["truncated"] is True
    assert trimmed.data["row_count"] == 2
    assert trimmed.data["cells_skipped"] == 0, "the dropped row's long cell is gone"
    assert trimmed.bytes_out is not None
    assert trimmed.bytes_out <= full.bytes_out - 1


def test_an_output_cap_that_cannot_be_met_is_too_large(tmp_path: Path) -> None:
    """If even the empty payload exceeds the cap, dropping rows cannot help."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(make_context(db_path, table="numbers", limits={"max_output_bytes": 1}))

    assert caught.value.code is ErrorCode.E_TOO_LARGE


# ---------------------------------------------------------------------------
# Argument re-checks and read-only behaviour
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argument", "value", "reason"),
    [
        ("limit", 0, "integer_out_of_range"),
        ("limit", 501, "integer_out_of_range"),
        ("limit", True, "integer_out_of_range"),
        ("offset", -1, "integer_out_of_range"),
        ("offset", 1000001, "integer_out_of_range"),
        ("descending", "yes", "argument_not_boolean"),
    ],
)
def test_the_handler_re_checks_its_arguments(
    tmp_path: Path,
    argument: str,
    value: object,
    reason: str,
) -> None:
    """A context mutated after validation cannot widen a bound."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")
    context = make_context(db_path, table="numbers")
    supplied = {**dict(context.arguments), argument: value}
    object.__setattr__(context, "arguments", supplied)

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(context)

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == reason


def test_an_expired_deadline_stops_the_read(tmp_path: Path) -> None:
    """The cooperative budget is checked before the schema query."""
    db_path = build_numbers(tmp_path / "numbers.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(make_context(db_path, table="numbers", deadline=Deadline(seconds=0)))

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


def test_reading_a_wal_database_creates_no_sidecar_and_changes_nothing(
    tmp_path: Path,
) -> None:
    """The directory listing is unchanged after a WAL read (T-S3)."""
    db_path = build_items(tmp_path / "items.sqlite", wal=True)
    before = sorted(os.listdir(tmp_path))
    before_stat = os.lstat(db_path)

    result = sqlite_table(make_context(db_path, limit=1))

    assert sorted(os.listdir(tmp_path)) == before, "no -shm/-wal was created"
    assert not (tmp_path / "items.sqlite-shm").exists()
    after_stat = os.lstat(db_path)
    assert (after_stat.st_size, after_stat.st_mtime_ns) == (
        before_stat.st_size,
        before_stat.st_mtime_ns,
    )
    assert result.data["wal"] is True
    assert result.data["stale"] is False


def test_a_non_database_is_parse_failed(tmp_path: Path) -> None:
    """The shared header verification runs before SQLite sees the file."""
    db_path = tmp_path / "fake.sqlite"
    db_path.write_bytes(b"not a database")

    with pytest.raises(ExecutionError) as caught:
        sqlite_table(make_context(db_path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "not_a_database"
