"""Unit tests for the ``read_structured_config`` handler (plan §6, TODO row 18).

Contracts pinned here:

* ``json``, ``toml`` and ``ini`` are parsed **in process**; ``yaml`` and
  ``env`` are absent from the closed format enum (plan R10);
* INI parsing runs with interpolation disabled, so ``%(name)s`` stays the
  literal text the caller can inspect, and duplicate sections/options are
  parse errors (``strict=True``);
* a dotted ``key`` selects a subtree and a missing/non-mapping path is
  ``E_INVALID_ARGUMENT``;
* malformed content is ``E_PARSE_FAILED`` — not a traceback, not
  ``E_UPSTREAM_FAILED`` (finding M3) — including invalid UTF-8 and values JSON
  cannot carry;
* binary content is refused with the classifier's name in
  ``details["detected"]``; a non-regular file is ``E_NOT_REGULAR_FILE``;
* ``max_input_bytes``, ``max_output_bytes`` and the cooperative deadline are
  all enforced, and a document that exceeds a cap is an error rather than a
  silently truncated parse;
* the handler never spawns a process and never writes to the file it reads.

Fixtures are built under ``tmp_path``: FIFOs, symlinks and binary content are
not reliably representable in a committed fixture tree.
"""

from __future__ import annotations

import errno
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from read_tools.catalog import Catalog
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    AuditOutcome,
    Deadline,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
)
from read_tools.native.config import (
    CONFIG_FORMATS,
    HANDLERS,
    MAX_KEY_LENGTH,
    READ_STRUCTURED_CONFIG_HANDLER_ID,
    read_structured_config,
)
from read_tools.policy import PathRefused, Policy
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "max_input_bytes": 1048576,
    "max_lines": 2000,
    "max_entries": 1000,
    "max_visited": 50000,
    "max_depth": 8,
    "max_matches": 500,
    "deadline_seconds": 5,
}

#: The catalog entry ``read_structured_config`` is dispatched through. Defining
#: it here (not in the shipped document, which row 26 owns) gives the
#: integration tests the real schema and linter without depending on a later
#: row.
READ_STRUCTURED_CONFIG_TOOL: dict[str, Any] = {
    "name": "read_structured_config",
    "title": "Read structured config",
    "category": "config",
    "read_only": True,
    "description": "Parses a JSON, TOML or INI document and returns it or a subtree.",
    "exec": {"kind": "native", "handler": "config.read_structured_config"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["path", "format"],
        "properties": {
            "path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Absolute or ~-relative path to a regular config file.",
            },
            "format": {
                "type": "string",
                "enum": list(CONFIG_FORMATS),
                "x-validator": "enum-token",
                "description": "Document syntax: json, toml or ini.",
            },
            "key": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_KEY_LENGTH,
                "description": "Optional dotted path to the subtree of interest.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["path", "format", "key", "value"],
        "properties": {
            "path": {"type": "string"},
            "format": {"enum": list(CONFIG_FORMATS)},
            "key": {"type": ["string", "null"]},
            "value": {},
        },
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def build_policy(root: Path, denied_paths: tuple[str, ...] = ()) -> Policy:
    """Return a policy whose only allowed root is ``root``."""
    return Policy(allowed_roots=(str(root),), denied_paths=denied_paths, cwd=str(root))


def build_context(
    root: Path,
    path: Path,
    *,
    document_format: str = "json",
    key: str | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    policy = build_policy(root)
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    arguments: dict[str, Any] = {
        "path": policy.validate_path(str(path)),
        "format": document_format,
    }
    if key is not None:
        arguments["key"] = key
    return DispatchContext(
        tool="read_structured_config",
        arguments=arguments,
        limits=effective,
        policy=policy,
        handler_id=READ_STRUCTURED_CONFIG_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def raw_context(
    arguments: Mapping[str, Any],
    *,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build a context without path validation (for wiring-guard tests)."""
    effective = dict(DEFAULT_LIMITS) if limits is None else dict(limits)
    return DispatchContext(
        tool="read_structured_config",
        arguments=arguments,
        limits=effective,
        policy=build_policy(TEST_DIR),
        handler_id=READ_STRUCTURED_CONFIG_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def run(root: Path, path: Path, **kwargs: Any) -> HandlerResult:
    """Call the handler directly and assert it returned a result."""
    result = read_structured_config(build_context(root, path, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def write(root: Path, name: str, content: str | bytes) -> Path:
    """Write ``content`` under ``root`` and return the path."""
    path = root / name
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def encoded_size(data: Mapping[str, object]) -> int:
    """Return the wire size of a payload, matching the handler's encoder."""
    return len(json.dumps(dict(data), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def error_of(call: Any) -> ExecutionError:
    """Call ``call`` and return the ``ExecutionError`` it raises."""
    with pytest.raises(ExecutionError) as caught:
        call()
    return caught.value


def build_catalog(root: Path, denied_paths: tuple[str, ...] = ()) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = list(denied_paths)
    document["tools"] = [json.loads(json.dumps(READ_STRUCTURED_CONFIG_TOOL))]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


def build_executor(root: Path, denied_paths: tuple[str, ...] = ()) -> Executor:
    """Build an executor wired to the real catalog and this module's handlers."""
    return Executor(
        build_catalog(root, denied_paths),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    """Return an empty directory usable as both ``allowed_roots`` and cwd."""
    sandbox = tmp_path / "config"
    sandbox.mkdir()
    return sandbox


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def test_json_whole_document_is_returned(root: Path) -> None:
    """Every JSON type survives, the key is null, and the payload is sized."""
    path = write(
        root,
        "app.json",
        json.dumps(
            {
                "name": "demo",
                "port": 8080,
                "ratio": 0.5,
                "enabled": True,
                "missing": None,
                "hosts": ["a", "b"],
                "nested": {"deep": {"value": 1}},
            }
        ),
    )

    result = run(root, path, document_format="json")

    assert result.data["path"] == str(path)
    assert result.data["format"] == "json"
    assert result.data["key"] is None
    assert result.data["value"] == {
        "name": "demo",
        "port": 8080,
        "ratio": 0.5,
        "enabled": True,
        "missing": None,
        "hosts": ["a", "b"],
        "nested": {"deep": {"value": 1}},
    }
    assert result.bytes_out == encoded_size(result.data)
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)

    Draft202012Validator.check_schema(READ_STRUCTURED_CONFIG_TOOL["returns"])
    Draft202012Validator(READ_STRUCTURED_CONFIG_TOOL["returns"]).validate(result.data)


def test_json_subtree_is_selected_by_a_dotted_key(root: Path) -> None:
    """The key is echoed and the value is the subtree, not the document."""
    path = write(root, "app.json", '{"nested": {"deep": {"value": 1}}}')

    result = run(root, path, key="nested.deep")

    assert result.data["key"] == "nested.deep"
    assert result.data["value"] == {"value": 1}


def test_json_subtree_can_be_a_scalar_or_a_list(root: Path) -> None:
    """A selected leaf keeps its JSON type instead of being stringified."""
    path = write(root, "app.json", '{"port": 8080, "hosts": ["a"]}')

    assert run(root, path, key="port").data["value"] == 8080
    assert run(root, path, key="hosts").data["value"] == ["a"]


def test_json_scalar_root_is_returned_whole(root: Path) -> None:
    """A scalar JSON document parses; only ``key`` traversal needs a mapping."""
    path = write(root, "scalar.json", "42")

    result = run(root, path)

    assert result.data["value"] == 42
    assert error_of(lambda: run(root, path, key="a")).reason == "key_not_found"


@pytest.mark.parametrize("key", ["missing", "nested.missing", "nested.deep.missing"])
def test_json_missing_key_is_invalid_argument(root: Path, key: str) -> None:
    """A well-formed document with an absent key is a rejected argument."""
    path = write(root, "app.json", '{"nested": {"deep": {"value": 1}}}')

    error = error_of(lambda: run(root, path, key=key))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "key_not_found"


def test_json_key_through_a_scalar_is_invalid_argument(root: Path) -> None:
    """Descending into a scalar or a list is a missing mapping, not a crash."""
    path = write(root, "app.json", '{"port": 8080, "hosts": ["a"]}')

    assert error_of(lambda: run(root, path, key="port.value")).reason == "key_not_found"
    assert error_of(lambda: run(root, path, key="hosts.0")).reason == "key_not_found"


# ---------------------------------------------------------------------------
# TOML
# ---------------------------------------------------------------------------


def test_toml_whole_document_parses_tables_and_arrays(root: Path) -> None:
    """Tables, nested tables and arrays of tables become nested mappings/lists."""
    path = write(
        root,
        "app.toml",
        """
title = "demo"
ports = [80, 443]

[database]
host = "localhost"
pool = 5

[[server]]
name = "one"

[[server]]
name = "two"
""",
    )

    result = run(root, path, document_format="toml")

    assert result.data["value"] == {
        "title": "demo",
        "ports": [80, 443],
        "database": {"host": "localhost", "pool": 5},
        "server": [{"name": "one"}, {"name": "two"}],
    }


def test_toml_subtree_is_selected_by_a_dotted_key(root: Path) -> None:
    """A TOML table is addressable with the same dotted syntax as JSON."""
    path = write(root, "app.toml", '[database]\nhost = "localhost"\n')

    assert run(root, path, document_format="toml", key="database.host").data["value"] == (
        "localhost"
    )


def test_toml_dates_and_times_become_iso_strings(root: Path) -> None:
    """JSON has no temporal type, so TOML temporals are rendered as ISO 8601."""
    path = write(
        root,
        "when.toml",
        """
stamp = 2024-05-01T12:30:00Z
day = 2024-05-01
clock = 12:30:00
""",
    )

    result = run(root, path, document_format="toml")

    assert result.data["value"] == {
        "stamp": "2024-05-01T12:30:00+00:00",
        "day": "2024-05-01",
        "clock": "12:30:00",
    }
    json.dumps(result.data)  # the envelope can always be encoded


def test_toml_empty_document_is_an_empty_mapping(root: Path) -> None:
    """An empty TOML document is valid and yields ``{}``."""
    path = write(root, "empty.toml", "")

    assert run(root, path, document_format="toml").data["value"] == {}


def test_toml_non_finite_float_is_parse_failed(root: Path) -> None:
    """TOML allows ``nan``; JSON cannot carry it, so the result is refused."""
    path = write(root, "nan.toml", "value = nan\n")

    error = error_of(lambda: run(root, path, document_format="toml"))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "non_finite_number"


# ---------------------------------------------------------------------------
# INI
# ---------------------------------------------------------------------------


def test_ini_sections_become_nested_mappings(root: Path) -> None:
    """Every section is a mapping of option strings; every value is a string."""
    path = write(
        root,
        "app.ini",
        """
[server]
host = localhost
port = 8080

[client]
retries = 3
""",
    )

    result = run(root, path, document_format="ini")

    assert result.data["value"] == {
        "server": {"host": "localhost", "port": "8080"},
        "client": {"retries": "3"},
    }


def test_ini_interpolation_is_disabled(root: Path) -> None:
    """``%(host)s`` is data to inspect, never a template this tool expands."""
    path = write(
        root,
        "interp.ini",
        """
[urls]
host = example
base = %(host)s/path
nested = %(base)s/more
percent = 100%
""",
    )

    result = run(root, path, document_format="ini")

    assert result.data["value"] == {
        "urls": {
            "host": "example",
            "base": "%(host)s/path",
            "nested": "%(base)s/more",
            "percent": "100%",
        }
    }


def test_ini_default_values_are_inherited_and_default_is_not_a_section(root: Path) -> None:
    """``[DEFAULT]`` follows configparser's model: values appear in each section."""
    path = write(
        root,
        "defaults.ini",
        """
[DEFAULT]
timeout = 30

[server]
host = localhost
""",
    )

    result = run(root, path, document_format="ini")

    assert result.data["value"] == {"server": {"timeout": "30", "host": "localhost"}}
    assert "DEFAULT" not in result.data["value"]


def test_ini_key_selects_an_option(root: Path) -> None:
    """The first key segment is the section; the rest are option names."""
    path = write(root, "app.ini", "[server]\nhost = localhost\n")

    assert run(root, path, document_format="ini", key="server.host").data["value"] == "localhost"
    assert (
        error_of(lambda: run(root, path, document_format="ini", key="server.missing")).reason
        == "key_not_found"
    )


def test_ini_empty_document_is_an_empty_mapping(root: Path) -> None:
    """A file with no sections parses to ``{}``."""
    path = write(root, "empty.ini", "")

    assert run(root, path, document_format="ini").data["value"] == {}


def test_ini_duplicate_option_is_parse_failed(root: Path) -> None:
    """``strict=True`` turns a duplicate option into a parse failure."""
    path = write(root, "dupe.ini", "[server]\nhost = a\nhost = b\n")

    error = error_of(lambda: run(root, path, document_format="ini"))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "ini_parse_error"


# ---------------------------------------------------------------------------
# Parse failures (finding M3: E_PARSE_FAILED, never E_UPSTREAM_FAILED)
# ---------------------------------------------------------------------------


def test_malformed_json_is_parse_failed(root: Path) -> None:
    """A truncated JSON object is a parse failure with an auditable reason."""
    path = write(root, "bad.json", '{"a": ')

    error = error_of(lambda: run(root, path))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "json_parse_error"


def test_malformed_toml_is_parse_failed(root: Path) -> None:
    """A TOML syntax error is a parse failure."""
    path = write(root, "bad.toml", "key = \n")

    error = error_of(lambda: run(root, path, document_format="toml"))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "toml_parse_error"


def test_malformed_ini_is_parse_failed(root: Path) -> None:
    """A missing section header is a parse failure."""
    path = write(root, "bad.ini", "host = localhost\n")

    error = error_of(lambda: run(root, path, document_format="ini"))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "ini_parse_error"


def test_invalid_utf8_is_parse_failed(root: Path) -> None:
    """A config file must be UTF-8; the decode failure is a parse failure."""
    path = write(root, "latin1.json", b'{"name": "\xff"}')

    error = error_of(lambda: run(root, path))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "invalid_utf8"


def test_utf8_bom_is_stripped(root: Path) -> None:
    """A leading BOM is an encoding artefact, not JSON content."""
    path = write(root, "bom.json", b'\xef\xbb\xbf{"a": 1}')

    assert run(root, path).data["value"] == {"a": 1}


# ---------------------------------------------------------------------------
# File type and binary refusals
# ---------------------------------------------------------------------------


def test_binary_magic_is_refused_with_detection(root: Path) -> None:
    """A PNG header is ``E_BINARY_FILE`` with the classifier's name."""
    path = write(root, "image.json", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)

    error = error_of(lambda: run(root, path))

    assert error.code is ErrorCode.E_BINARY_FILE
    assert error.details == {"detected": "PNG"}
    assert error.detail == "PNG"


def test_nul_bytes_are_refused_as_binary(root: Path) -> None:
    """A text-looking file with an interior NUL is classified, not parsed."""
    path = write(root, "nul.json", b'{"a": "b\x00c"}')

    error = error_of(lambda: run(root, path))

    assert error.code is ErrorCode.E_BINARY_FILE
    assert error.details == {"detected": "NUL"}


def test_directory_is_not_a_regular_file(root: Path) -> None:
    """Opening a directory succeeds; the ``fstat`` check refuses it."""
    directory = root / "confdir"
    directory.mkdir()

    error = error_of(lambda: run(root, directory))

    assert error.code is ErrorCode.E_NOT_REGULAR_FILE
    assert error.reason == "not_regular_file"


def test_fifo_is_not_a_regular_file(root: Path) -> None:
    """``O_NONBLOCK`` lets the open finish so ``fstat`` can refuse the FIFO."""
    fifo = root / "conf.fifo"
    os.mkfifo(fifo)

    error = error_of(lambda: run(root, fifo))

    assert error.code is ErrorCode.E_NOT_REGULAR_FILE


def test_symlink_is_not_followed_by_the_open(root: Path) -> None:
    """``O_NOFOLLOW`` is the wiring guard behind the validator's lstat walk."""
    target = write(root, "target.json", '{"a": 1}')
    link = root / "link.json"
    link.symlink_to(target)

    with pytest.raises(OSError) as caught:
        read_structured_config(raw_context({"path": str(link), "format": "json"}))

    assert caught.value.errno == errno.ELOOP


# ---------------------------------------------------------------------------
# Caps and deadline
# ---------------------------------------------------------------------------


def test_input_cap_exactly_equal_to_the_file_parses(root: Path) -> None:
    """One probe byte tells "at the cap" from "more follows"."""
    content = '{"a": 1}'
    path = write(root, "app.json", content)

    result = run(root, path, limits={"max_input_bytes": len(content)})

    assert result.data["value"] == {"a": 1}


def test_input_cap_one_byte_short_is_too_large(root: Path) -> None:
    """A document truncated by the input budget cannot be parsed honestly."""
    content = '{"a": 1}'
    path = write(root, "app.json", content)

    error = error_of(lambda: run(root, path, limits={"max_input_bytes": len(content) - 1}))

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "input_cap_exceeded"


def test_output_cap_exactly_equal_to_the_payload_succeeds(root: Path) -> None:
    """The cap applies to the encoded payload, so equality is inside it."""
    path = write(root, "app.json", '{"a": 1}')
    data = {
        "path": str(path),
        "format": "json",
        "key": None,
        "value": {"a": 1},
    }
    size = encoded_size(data)

    result = run(root, path, limits={"max_output_bytes": size})

    assert result.bytes_out == size
    assert (
        error_of(lambda: run(root, path, limits={"max_output_bytes": size - 1})).code
        is ErrorCode.E_TOO_LARGE
    )


def test_output_cap_can_be_met_with_a_subtree(root: Path) -> None:
    """A whole document that does not fit is reachable one subtree at a time."""
    path = write(root, "app.json", json.dumps({"small": {"a": 1}, "big": "x" * 4096}))

    whole = error_of(lambda: run(root, path, limits={"max_output_bytes": 1024}))
    subtree = run(root, path, key="small", limits={"max_output_bytes": 1024})

    assert whole.code is ErrorCode.E_TOO_LARGE
    assert whole.reason == "output_cap_exceeded"
    assert subtree.data["value"] == {"a": 1}


def test_non_positive_limits_use_the_documented_fallbacks(root: Path) -> None:
    """A malformed/empty limit map cannot disable the caps silently."""
    path = write(root, "app.json", '{"a": 1}')

    result = run(
        root,
        path,
        limits={"max_input_bytes": 0, "max_output_bytes": 0},
    )

    assert result.data["value"] == {"a": 1}


def test_expired_deadline_is_deadline_exceeded(root: Path) -> None:
    """An already-exhausted budget abandons the call with the plan's code."""
    path = write(root, "app.json", '{"a": 1}')
    context = build_context(root, path, deadline=Deadline(0))

    error = error_of(lambda: read_structured_config(context))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED
    assert error.reason == "deadline_exceeded"


def test_deadline_expiring_mid_read_is_deadline_exceeded(root: Path) -> None:
    """The budget is checked between 64 KiB chunks, not only at the start."""
    path = write(root, "big.json", json.dumps({"blob": "x" * 300_000}))

    class AdvancingClock:
        """A monotonic clock that moves 0.2 s on every reading."""

        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            value = self.now
            self.now += 0.2
            return value

    context = build_context(root, path, deadline=Deadline(0.5, clock=AdvancingClock()))

    error = error_of(lambda: read_structured_config(context))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED


# ---------------------------------------------------------------------------
# Wiring guards: format, key, path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("document_format", ["yaml", "env", "JSON", "", "xml", None, 1])
def test_unsupported_format_is_invalid_argument(document_format: object) -> None:
    """``yaml``/``env`` are absent by decision (R10); comparison is byte-exact."""
    error = error_of(
        lambda: read_structured_config(raw_context({"path": "/tmp/x", "format": document_format}))
    )

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "argument_not_in_enum"


@pytest.mark.parametrize(
    "key",
    [
        "",
        "..",
        "a..b",
        ".a",
        "a.",
        "-rf",
        "--output=/etc/passwd",
        "a/b",
        "a b",
        "a\nb",
        "a\rb",
        "a\x00b",
        "~/.ssh/id_rsa",
        "../../etc/shadow",
        "../../../..",
        "a;b",
        "a|b",
        "$(id)",
        "`id`",
        "a>b",
        "a\\b",
        "naïve",
        "k" * (MAX_KEY_LENGTH + 1),
    ],
)
def test_invalid_keys_are_invalid_argument(key: str) -> None:
    """The injection corpus is rejected for this string-typed parameter too."""
    error = error_of(
        lambda: read_structured_config(
            raw_context({"path": "/tmp/x", "format": "json", "key": key})
        )
    )

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "invalid_key"


@pytest.mark.parametrize("key", [1, True, ["a"], {"a": 1}])
def test_non_string_keys_are_invalid_argument(key: object) -> None:
    """A non-string key is a wiring bug, not a document lookup."""
    error = error_of(
        lambda: read_structured_config(
            raw_context({"path": "/tmp/x", "format": "json", "key": key})
        )
    )

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "argument_not_a_string"


@pytest.mark.parametrize("key", ["a", "a.b", "_x", "a-1.b_2", "0"])
def test_valid_keys_are_accepted(root: Path, key: str) -> None:
    """Dotted tokens are the supported shape."""
    path = write(root, "app.json", '{"a": {"b": 1}, "_x": 2, "a-1": {"b_2": 3}, "0": 4}')

    result = run(root, path, key=key)

    assert result.data["key"] == key


def test_key_at_the_length_boundary_is_accepted_as_a_token(root: Path) -> None:
    """The length cap is inclusive; an absent key then fails on lookup only."""
    path = write(root, "app.json", "{}")

    error = error_of(lambda: run(root, path, key="k" * MAX_KEY_LENGTH))

    assert error.reason == "key_not_found"


def test_missing_path_is_invalid_argument() -> None:
    """The handler re-checks its required string argument as a wiring guard."""
    error = error_of(lambda: read_structured_config(raw_context({"format": "json"})))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "argument_not_a_string"


def test_handler_mapping_registers_the_catalog_identifier() -> None:
    """A host registers this module's mapping; the id is the logical one."""
    assert set(HANDLERS) == {READ_STRUCTURED_CONFIG_HANDLER_ID}
    assert READ_STRUCTURED_CONFIG_HANDLER_ID == "config.read_structured_config"


# ---------------------------------------------------------------------------
# Executor integration
# ---------------------------------------------------------------------------


def test_through_executor_returns_a_success_envelope(root: Path) -> None:
    """Full pipeline: validated path, parsed document, one success audit record."""
    path = write(root, "app.json", '{"name": "demo"}')
    executor = build_executor(root)

    envelope = executor.dispatch(
        "read_structured_config",
        {"path": str(path), "format": "json"},
    )

    assert envelope.ok is True
    assert envelope.tool == "read_structured_config"
    assert envelope.data == {
        "path": str(path),
        "format": "json",
        "key": None,
        "value": {"name": "demo"},
    }
    assert envelope.meta.truncated is False
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0
    assert envelope.meta.limits_applied["max_input_bytes"] == 1048576

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.paths == {"path": str(path)}
    assert record.bytes_out is not None


def test_through_executor_reports_parse_failure(root: Path) -> None:
    """A malformed document is an audited handler error, not E_INTERNAL."""
    path = write(root, "bad.json", "{")
    executor = build_executor(root)

    envelope = executor.dispatch(
        "read_structured_config",
        {"path": str(path), "format": "json"},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PARSE_FAILED

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.ERROR
    assert record.error_code is ErrorCode.E_PARSE_FAILED
    assert record.validator == "handler"
    assert record.reason == "json_parse_error"


def test_through_executor_keeps_binary_detection_details(root: Path) -> None:
    """The error payload carries the classification; the message stays fixed."""
    path = write(root, "image.json", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    executor = build_executor(root)

    envelope = executor.dispatch(
        "read_structured_config",
        {"path": str(path), "format": "json"},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_BINARY_FILE
    assert envelope.error.details == {"detected": "PNG"}
    assert envelope.error.message == "File content is binary, not text."


def test_through_executor_refuses_a_path_outside_allowed_roots(root: Path) -> None:
    """The sandboxed-path validator runs before the handler."""
    outside = TEST_DIR / "fixtures" / "files" / "text.txt"
    executor = build_executor(root)

    envelope = executor.dispatch(
        "read_structured_config",
        {"path": str(outside), "format": "json"},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.validator == "sandboxed-path"


def test_through_executor_refuses_a_symlink(root: Path) -> None:
    """A symlink is refused by the validator, before ``O_NOFOLLOW`` matters."""
    target = write(root, "target.json", '{"a": 1}')
    link = root / "link.json"
    link.symlink_to(target)
    executor = build_executor(root)

    envelope = executor.dispatch(
        "read_structured_config",
        {"path": str(link), "format": "json"},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED

    with pytest.raises(PathRefused):
        build_policy(root).validate_path(str(link))


def test_through_executor_rejects_an_unsupported_format(root: Path) -> None:
    """The schema's closed enum rejects ``yaml`` before the handler runs."""
    path = write(root, "app.json", "{}")
    executor = build_executor(root)

    envelope = executor.dispatch(
        "read_structured_config",
        {"path": str(path), "format": "yaml"},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.validator == "structural"
    assert record.reason is not None


def test_through_executor_rejects_an_invalid_key(root: Path) -> None:
    """The handler's key guard is audited as a handler error."""
    path = write(root, "app.json", "{}")
    executor = build_executor(root)

    envelope = executor.dispatch(
        "read_structured_config",
        {"path": str(path), "format": "json", "key": "../../etc/shadow"},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.ERROR
    assert record.reason == "invalid_key"


# ---------------------------------------------------------------------------
# Read-only and inertness
# ---------------------------------------------------------------------------


def test_read_structured_config_never_spawns_a_process(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Parsing is in process; no child is ever created."""
    import subprocess

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("read_structured_config must never spawn a process")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    path = write(root, "app.json", '{"a": 1}')

    assert run(root, path).data["value"] == {"a": 1}


def test_read_structured_config_does_not_modify_the_file(root: Path) -> None:
    """Metadata and content are byte-identical before and after the call."""
    path = write(root, "app.toml", 'title = "demo"\n')
    before = path.read_bytes()
    before_stat = os.stat(path)

    run(root, path, document_format="toml")
    run(root, path, document_format="toml", key="title")

    after_stat = os.stat(path)
    assert path.read_bytes() == before
    assert (after_stat.st_mode, after_stat.st_size, after_stat.st_mtime_ns) == (
        before_stat.st_mode,
        before_stat.st_size,
        before_stat.st_mtime_ns,
    )
