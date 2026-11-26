"""Unit tests for the ``sqlite_schema`` native handler (v1.1 plan §4.4, §7.2).

The security-relevant claims are asserted directly:

* the file is verified by its 100-byte SQLite header *before* SQLite sees it, so
  a ``.db`` that is not a database is ``E_PARSE_FAILED``
  (``reason: not_a_database``);
* the database is opened through ``mode=ro&immutable=1``, so no ``-shm``,
  ``-wal`` or journal file is created and the directory listing is unchanged;
* ``wal`` comes from header bytes 18/19 and ``stale`` from a pre-existing
  ``-wal`` **or** ``-journal`` sidecar, which ``immutable=1`` ignores;
* ``max_tables`` and ``max_output_bytes`` are independent caps, each reporting
  ``truncated``, and an empty table list is a legitimate answer;
* the fixed schema statement excludes ``sqlite_%`` internals and orders by name,
  while column counts come from the table-valued ``pragma_table_info`` with the
  name bound as a parameter.

The databases are generated in ``tmp_path`` with stdlib ``sqlite3``; no fixture
database is checked in.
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
    DEFAULT_MAX_TABLES,
    HANDLERS,
    MAX_MAX_TABLES,
    SQLITE_HEADER_BYTES,
    SQLITE_MAGIC,
    SQLITE_SCHEMA_HANDLER_ID,
    SQLITE_SCHEMA_LIMITS,
    SQLITE_SCHEMA_RETURNS,
    SQLITE_SCHEMA_TOOL,
    SQLITE_SCHEMA_TOOL_NAME,
    quote_identifier,
    sqlite_schema,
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


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped entry."""
    return {
        "schema_version": "1.1.0",
        "catalog": {
            "name": "read_tools",
            "description": "Test catalog for the sqlite_schema row.",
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
        "tools": [json.loads(json.dumps(SQLITE_SCHEMA_TOOL))],
    }


def make_context(
    db_path: Path,
    *,
    limits: dict[str, int] | None = None,
    max_tables: int | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    arguments: dict[str, Any] = {"db_path": str(db_path)}
    if max_tables is not None:
        arguments["max_tables"] = max_tables
    merged = dict(DEFAULT_LIMITS)
    if limits:
        merged.update(limits)
    return DispatchContext(
        tool=SQLITE_SCHEMA_TOOL_NAME,
        arguments=arguments,
        limits=merged,
        policy=Policy(allowed_roots=(str(db_path.parent),)),
        deadline=deadline,
    )


def build_db(path: Path, *, wal: bool = False) -> Path:
    """Create a small database with two tables, a view and a sequence table."""
    connection = sqlite3.connect(str(path))
    try:
        if wal:
            connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE alpha (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")
        connection.execute("CREATE TABLE beta (value INTEGER)")
        connection.execute("CREATE VIEW gamma AS SELECT id FROM alpha")
        connection.commit()
    finally:
        connection.close()
    return path


def table_names(data: Any) -> list[str]:
    """Return the ``name`` field of every table entry in the payload."""
    assert isinstance(data["tables"], list)
    return [entry["name"] for entry in data["tables"]]


# ---------------------------------------------------------------------------
# Catalog entry and wiring
# ---------------------------------------------------------------------------


def test_the_entry_declares_the_fixed_handler_and_limits() -> None:
    """The entry is the §4.4 shape: native handler, fixed limits, read-only."""
    assert SQLITE_SCHEMA_TOOL["name"] == SQLITE_SCHEMA_TOOL_NAME == "sqlite_schema"
    assert SQLITE_SCHEMA_TOOL["read_only"] is True
    assert SQLITE_SCHEMA_TOOL["category"] == "database"
    assert SQLITE_SCHEMA_TOOL["exec"] == {
        "kind": "native",
        "handler": SQLITE_SCHEMA_HANDLER_ID,
    }
    assert (
        SQLITE_SCHEMA_TOOL["limits"]
        == dict(SQLITE_SCHEMA_LIMITS)
        == {
            "max_output_bytes": 262144,
            "deadline_seconds": 5,
        }
    )


def test_the_parameters_are_a_validated_path_and_a_bounded_table_cap() -> None:
    """``db_path`` is a sandboxed path; ``max_tables`` is bounded 1…500."""
    parameters = SQLITE_SCHEMA_TOOL["parameters"]
    properties = parameters["properties"]

    assert parameters["required"] == ["db_path"]
    assert properties["db_path"]["x-validator"] == "sandboxed-path"
    assert properties["max_tables"]["x-validator"] == "bounded-int"
    assert properties["max_tables"]["minimum"] == 1
    assert properties["max_tables"]["maximum"] == MAX_MAX_TABLES == 500
    assert properties["max_tables"]["default"] == DEFAULT_MAX_TABLES == 100


def test_the_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_loader_keeps_the_handler_id_verbatim() -> None:
    """Loading performs no rewrite of the handler id or the limits."""
    catalog = Catalog.from_document(make_document(), expected_tool_count=1)
    tool = catalog.tool(SQLITE_SCHEMA_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "native"
    assert tool.handler == SQLITE_SCHEMA_HANDLER_ID
    assert tool.limits == SQLITE_SCHEMA_LIMITS


def test_the_default_registry_publishes_the_handler() -> None:
    """``build_registry`` registers exactly the mapping this module ships."""
    assert HANDLERS[SQLITE_SCHEMA_HANDLER_ID] is sqlite_schema
    assert SQLITE_SCHEMA_HANDLER_ID in build_registry().names


def test_the_returns_schema_accepts_a_full_payload() -> None:
    """The declared returns describe the tables, caps and journal flags."""
    assert SQLITE_SCHEMA_RETURNS["required"] == [
        "db_path",
        "tables",
        "count",
        "truncated",
        "wal",
        "stale",
    ]
    payload = {
        "db_path": "/tmp/db.sqlite",
        "tables": [{"name": "alpha", "type": "table", "columns": 2}],
        "count": 1,
        "truncated": False,
        "wal": False,
        "stale": False,
    }
    assert list(Draft202012Validator(SQLITE_SCHEMA_RETURNS).iter_errors(payload)) == []


def test_quote_identifier_doubles_embedded_quotes() -> None:
    """SQLite spells a literal ``"`` inside an identifier by doubling it."""
    assert quote_identifier("alpha") == '"alpha"'
    assert quote_identifier('a"b') == '"a""b"'
    assert quote_identifier('""') == '""""""'
    assert quote_identifier("sqlite_sequence") == '"sqlite_sequence"'


# ---------------------------------------------------------------------------
# The fixed schema statement
# ---------------------------------------------------------------------------


def test_a_real_database_lists_tables_and_views_sorted_and_skips_internals(
    tmp_path: Path,
) -> None:
    """Tables and views come from sqlite_master, internals are excluded."""
    db_path = build_db(tmp_path / "db.sqlite")

    result = sqlite_schema(make_context(db_path))

    assert table_names(result.data) == ["alpha", "beta", "gamma"]
    assert result.data["count"] == 3
    assert result.data["truncated"] is False
    assert result.data["wal"] is False
    assert result.data["stale"] is False
    entries = {entry["name"]: entry for entry in result.data["tables"]}
    assert entries["alpha"] == {"name": "alpha", "type": "table", "columns": 2}
    assert entries["beta"] == {"name": "beta", "type": "table", "columns": 1}
    assert entries["gamma"] == {"name": "gamma", "type": "view", "columns": 1}
    assert "sqlite_sequence" not in entries, "internal tables are filtered"
    assert result.bytes_out is not None
    assert result.bytes_out > 0


def test_an_empty_database_yields_an_empty_list_not_a_failure(tmp_path: Path) -> None:
    """None-One-Many: no tables is a legitimate answer.

    A bare ``sqlite3.connect`` leaves a zero-byte file (no header at all), so
    the fixture creates and drops a table to commit a real database page. The
    dropped table does not linger in ``sqlite_master``.
    """
    db_path = tmp_path / "empty.sqlite"
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute("CREATE TABLE transient (id INTEGER)")
        connection.execute("DROP TABLE transient")
        connection.commit()
    finally:
        connection.close()

    result = sqlite_schema(make_context(db_path))

    assert result.data["tables"] == []
    assert result.data["count"] == 0
    assert result.data["truncated"] is False


# ---------------------------------------------------------------------------
# Header verification and open safety
# ---------------------------------------------------------------------------


def test_a_file_that_is_not_a_database_is_parse_failed(tmp_path: Path) -> None:
    """A ``.db`` that is not SQLite is refused before any parser sees it."""
    db_path = tmp_path / "fake.sqlite"
    db_path.write_bytes(b"not a database at all")

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(db_path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "not_a_database"


def test_a_truncated_header_is_not_a_database(tmp_path: Path) -> None:
    """Fewer than 100 bytes cannot be a SQLite header, even with the magic."""
    db_path = tmp_path / "short.sqlite"
    db_path.write_bytes(SQLITE_MAGIC)

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(db_path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "not_a_database"
    assert len(SQLITE_MAGIC) < SQLITE_HEADER_BYTES


def test_a_valid_header_with_garbage_pages_is_parse_failed(tmp_path: Path) -> None:
    """The header passes, but SQLite rejects the file: no traceback escapes."""
    db_path = tmp_path / "corrupt.sqlite"
    db_path.write_bytes(SQLITE_MAGIC + b"\x00" * (SQLITE_HEADER_BYTES * 4))

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(db_path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "database_unreadable"


def test_a_missing_database_is_not_found(tmp_path: Path) -> None:
    """An absent file maps through the shared errno table."""
    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(tmp_path / "absent.sqlite"))

    assert caught.value.code is ErrorCode.E_NOT_FOUND


def test_a_directory_is_not_a_regular_file(tmp_path: Path) -> None:
    """Opening a directory succeeds; the ``fstat`` regularity check refuses it."""
    db_path = tmp_path / "directory.sqlite"
    db_path.mkdir()

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(db_path))

    assert caught.value.code is ErrorCode.E_NOT_REGULAR_FILE


def test_a_symlinked_database_is_path_refused(tmp_path: Path) -> None:
    """``O_NOFOLLOW`` refuses a symlink even though the policy already would."""
    real = build_db(tmp_path / "real.sqlite")
    link = tmp_path / "link.sqlite"
    link.symlink_to(real)

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(link))

    assert caught.value.code is ErrorCode.E_PATH_REFUSED


def test_a_database_above_max_document_bytes_is_refused(tmp_path: Path) -> None:
    """``max_document_bytes`` is checked on ``fstat`` before the header read."""
    db_path = build_db(tmp_path / "db.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(db_path, limits={"max_document_bytes": 16}))

    assert caught.value.code is ErrorCode.E_TOO_LARGE
    assert caught.value.reason == "max_document_bytes"


# ---------------------------------------------------------------------------
# Journal flags and sidecars
# ---------------------------------------------------------------------------


def test_the_header_declares_wal_for_a_wal_database(tmp_path: Path) -> None:
    """A WAL-mode database has format version 2 in its header."""
    db_path = build_db(tmp_path / "wal.sqlite", wal=True)

    result = sqlite_schema(make_context(db_path))

    assert result.data["wal"] is True
    assert result.data["stale"] is False


def test_a_preexisting_wal_sidecar_sets_stale(tmp_path: Path) -> None:
    """A hot ``-wal`` file is ignored by ``immutable=1`` and reported as stale."""
    db_path = build_db(tmp_path / "wal.sqlite", wal=True)
    sidecar = tmp_path / "wal.sqlite-wal"
    sidecar.write_bytes(b"")

    result = sqlite_schema(make_context(db_path))

    assert result.data["wal"] is True
    assert result.data["stale"] is True
    assert sidecar.exists(), "the reader must not remove a file it did not create"


def test_a_preexisting_journal_sets_stale_without_wal(tmp_path: Path) -> None:
    """A hot rollback journal is exactly as stale as a WAL (plan §18 F12)."""
    db_path = build_db(tmp_path / "journal.sqlite")
    sidecar = tmp_path / "journal.sqlite-journal"
    sidecar.write_bytes(b"")

    result = sqlite_schema(make_context(db_path))

    assert result.data["wal"] is False
    assert result.data["stale"] is True


def test_reading_a_wal_database_creates_no_sidecar_and_changes_nothing(
    tmp_path: Path,
) -> None:
    """The directory listing is byte-identical after a WAL read (T-S3)."""
    db_path = build_db(tmp_path / "wal.sqlite", wal=True)
    fake_wal = tmp_path / "wal.sqlite-wal"
    fake_wal.write_bytes(b"")
    before = sorted(os.listdir(tmp_path))
    before_stat = os.lstat(db_path)

    result = sqlite_schema(make_context(db_path))

    assert sorted(os.listdir(tmp_path)) == before, "no -shm/-wal was created"
    assert not (tmp_path / "wal.sqlite-shm").exists()
    after_stat = os.lstat(db_path)
    assert (after_stat.st_size, after_stat.st_mtime_ns) == (
        before_stat.st_size,
        before_stat.st_mtime_ns,
    )
    assert result.data["stale"] is True


# ---------------------------------------------------------------------------
# Caps and deadline
# ---------------------------------------------------------------------------


def test_max_tables_caps_the_list_and_sets_truncated(tmp_path: Path) -> None:
    """The cap is applied after sorting, and the flag says so."""
    db_path = build_db(tmp_path / "db.sqlite")

    result = sqlite_schema(make_context(db_path, max_tables=2))

    assert table_names(result.data) == ["alpha", "beta"]
    assert result.data["count"] == 2
    assert result.data["truncated"] is True


def test_max_output_bytes_trims_trailing_tables(tmp_path: Path) -> None:
    """The output cap trims from the end; the payload still respects it."""
    db_path = build_db(tmp_path / "db.sqlite")
    full = sqlite_schema(make_context(db_path))
    assert full.bytes_out is not None

    result = sqlite_schema(make_context(db_path, limits={"max_output_bytes": full.bytes_out - 1}))

    assert result.data["truncated"] is True
    assert result.data["count"] < 3
    assert result.bytes_out is not None
    assert result.bytes_out <= full.bytes_out - 1
    assert table_names(result.data) == ["alpha", "beta"][: result.data["count"]]


def test_an_output_cap_that_cannot_be_met_is_too_large(tmp_path: Path) -> None:
    """If even the empty payload exceeds the cap, dropping entries cannot help."""
    db_path = build_db(tmp_path / "db.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(db_path, limits={"max_output_bytes": 1}))

    assert caught.value.code is ErrorCode.E_TOO_LARGE
    assert caught.value.reason == "max_output_bytes"


def test_an_expired_deadline_stops_the_listing(tmp_path: Path) -> None:
    """The cooperative budget is checked before each table."""
    db_path = build_db(tmp_path / "db.sqlite")

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(make_context(db_path, deadline=Deadline(seconds=0)))

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


@pytest.mark.parametrize("max_tables", [0, 501, -1, True, "5"])
def test_an_out_of_range_max_tables_is_refused(tmp_path: Path, max_tables: object) -> None:
    """A context mutated after validation cannot widen the table cap."""
    db_path = build_db(tmp_path / "db.sqlite")
    context = make_context(db_path)
    object.__setattr__(context, "arguments", {"db_path": str(db_path), "max_tables": max_tables})

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(context)

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "integer_out_of_range"


def test_a_non_string_db_path_is_refused(tmp_path: Path) -> None:
    """The handler re-checks the argument type as a wiring guard."""
    context = make_context(tmp_path / "db.sqlite")
    object.__setattr__(context, "arguments", {"db_path": 3})

    with pytest.raises(ExecutionError) as caught:
        sqlite_schema(context)

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "argument_not_a_string"
