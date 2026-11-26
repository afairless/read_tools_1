"""Unit tests for the environment tools (plan §6, TODO row 19).

Contracts pinned here:

* ``list_env_names`` returns **names only** — sorted, prefix-filtered and
  filtered through the catalog's ``denied_env_patterns``. Values are never part
  of the payload, so a listing cannot leak a secret even when the name filter
  misses one (plan finding M1/M25).
* ``read_env_var`` refuses a name that matches ``denied_env_patterns`` or ends
  in ``_FILE``, and refuses a value that is an **existing** path matching a
  ``denied_paths`` glob. A denied-looking but absent path is returned because
  the plan's rule is about a path that exists.
* values are truncated at 4096 **bytes** on a UTF-8 boundary, and truncation is
  reported both in the payload and on ``HandlerResult.truncated``;
* a missing variable is ``found: false`` rather than an error, while a denied
  name is refused before the lookup (so presence is not an oracle);
* the catalog loader places ``denied_env_patterns`` on the handed-out policy,
  which is what makes an executor-dispatched listing filter the declared
  patterns rather than a module default;
* caps and the cooperative deadline are enforced without a traceback.

Environment names are namespaced with ``RT19_`` and cleared before each test
so the host's real environment cannot make a result order- or content-flaky.
``monkeypatch.setenv`` keeps :data:`os.environb` in sync with :data:`os.environ`,
which is the pair the handler deliberately reads.
"""

from __future__ import annotations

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
    Deadline,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
)
from read_tools.native.env import (
    HANDLERS,
    LIST_ENV_NAMES_HANDLER_ID,
    MAX_ENV_VALUE_BYTES,
    READ_ENV_VAR_HANDLER_ID,
    _truncate_utf8,
    list_env_names,
    read_env_var,
)
from read_tools.policy import Policy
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

#: The catalog's coarse name filter (plan §5.3). The fixture document declares
#: the same list, and the executor-wiring test proves the loader copies it.
DENIED_ENV_PATTERNS: tuple[str, ...] = ("*KEY*", "*TOKEN*", "*SECRET*", "*PASSW*")

#: Prefix used by every test variable. Cleared before each test.
TEST_PREFIX = "RT19_"

#: The catalog entries the tools are dispatched through. Defining them here
#: (rather than in the shipped catalog, which row 26 owns) lets the integration
#: test use the real schema and linter without depending on a later row.
LIST_ENV_NAMES_TOOL: dict[str, Any] = {
    "name": "list_env_names",
    "title": "List environment names",
    "category": "config",
    "read_only": True,
    "description": "Lists sorted environment-variable names, never values.",
    "exec": {"kind": "native", "handler": "config.list_env_names"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "prefix": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "pattern": "^[A-Za-z_][A-Za-z0-9_]*$",
                "description": "Optional leading identifier the name must start with.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["prefix", "names"],
        "properties": {
            "prefix": {"type": ["string", "null"]},
            "names": {"type": "array", "items": {"type": "string"}},
        },
    },
}

READ_ENV_VAR_TOOL: dict[str, Any] = {
    "name": "read_env_var",
    "title": "Read environment variable",
    "category": "config",
    "read_only": True,
    "description": "Returns one exact environment variable, truncated at 4096 bytes.",
    "exec": {"kind": "native", "handler": "config.read_env_var"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["name"],
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "pattern": "^[A-Za-z_][A-Za-z0-9_]{0,127}$",
                "x-validator": "env-name",
                "description": "Exact variable name; denied patterns and _FILE are refused.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["name", "found", "value", "truncated"],
        "properties": {
            "name": {"type": "string"},
            "found": {"type": "boolean"},
            "value": {"type": ["string", "null"]},
            "truncated": {"type": "boolean"},
        },
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_policy(
    root: Path,
    *,
    denied_paths: tuple[str, ...] = (),
    denied_env_patterns: tuple[str, ...] = DENIED_ENV_PATTERNS,
) -> Policy:
    """Return a policy rooted at ``root`` with the catalog's env filter."""
    return Policy(
        allowed_roots=(str(root),),
        denied_paths=denied_paths,
        cwd=str(root),
        denied_env_patterns=denied_env_patterns,
    )


def build_context(
    tool: str,
    arguments: Mapping[str, object],
    *,
    policy: Policy,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    return DispatchContext(
        tool=tool,
        arguments=arguments,
        limits=effective,
        policy=policy,
        handler_id=(
            LIST_ENV_NAMES_HANDLER_ID if tool == "list_env_names" else READ_ENV_VAR_HANDLER_ID
        ),
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def run_list(
    root: Path,
    *,
    prefix: object = ...,
    policy: Policy | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> HandlerResult:
    """Invoke ``list_env_names`` directly and assert it returns a result."""
    arguments: dict[str, object] = {}
    if prefix is not ...:
        arguments["prefix"] = prefix
    result = list_env_names(
        build_context(
            "list_env_names",
            arguments,
            policy=policy if policy is not None else make_policy(root),
            limits=limits,
            deadline=deadline,
        )
    )
    assert isinstance(result, HandlerResult)
    return result


def run_read(
    root: Path,
    name: object,
    *,
    policy: Policy | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> HandlerResult:
    """Invoke ``read_env_var`` directly and assert it returns a result."""
    result = read_env_var(
        build_context(
            "read_env_var",
            {"name": name},
            policy=policy if policy is not None else make_policy(root),
            limits=limits,
            deadline=deadline,
        )
    )
    assert isinstance(result, HandlerResult)
    return result


def error_of(call: Any) -> ExecutionError:
    """Call ``call`` and return the ``ExecutionError`` it raises."""
    with pytest.raises(ExecutionError) as caught:
        call()
    return caught.value


def encoded_size(data: Mapping[str, object]) -> int:
    """Return the wire size of a payload, matching the handler's encoder."""
    return len(json.dumps(dict(data), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def clear_test_names(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove every ``RT19_`` variable the developer's shell may carry."""
    for name in [name for name in os.environ if name.startswith("RT19")]:
        monkeypatch.delenv(name)


def build_catalog(root: Path) -> Catalog:
    """Build a two-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = ["**/.ssh/**"]
    document["policy"]["denied_env_patterns"] = list(DENIED_ENV_PATTERNS)
    document["tools"] = [
        json.loads(json.dumps(LIST_ENV_NAMES_TOOL)),
        json.loads(json.dumps(READ_ENV_VAR_TOOL)),
    ]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=2)


def build_executor(root: Path) -> Executor:
    """Build an executor wired to the real catalog and this module's handlers."""
    return Executor(
        build_catalog(root),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    """Return an empty directory usable as both ``allowed_roots`` and cwd."""
    sandbox = tmp_path / "env"
    sandbox.mkdir()
    return sandbox


# ---------------------------------------------------------------------------
# list_env_names
# ---------------------------------------------------------------------------


def test_handler_ids_and_mapping_are_the_catalog_contract() -> None:
    """Both logical ids are dotted and the module exports exactly those two."""
    assert LIST_ENV_NAMES_HANDLER_ID == "config.list_env_names"
    assert READ_ENV_VAR_HANDLER_ID == "config.read_env_var"
    assert set(HANDLERS) == {LIST_ENV_NAMES_HANDLER_ID, READ_ENV_VAR_HANDLER_ID}
    assert HANDLERS[LIST_ENV_NAMES_HANDLER_ID] is list_env_names
    assert HANDLERS[READ_ENV_VAR_HANDLER_ID] is read_env_var


def test_list_returns_sorted_names_and_no_values(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The payload is a sorted name list; a value cannot appear by construction."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_ZULU", "z-value")
    monkeypatch.setenv("RT19_ALPHA", "a-value")
    monkeypatch.setenv("RT19_MIKE", "m-value")

    result = run_list(root, prefix="RT19_")

    assert result.data == {
        "prefix": "RT19_",
        "names": ["RT19_ALPHA", "RT19_MIKE", "RT19_ZULU"],
    }
    assert set(result.data) == {"prefix", "names"}
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)
    assert result.bytes_out == encoded_size(result.data)


def test_list_without_prefix_sorts_every_identifier(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An omitted prefix lists all readable names and never leaves a value key."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_OMEGA", "value")

    result = run_list(root)

    names = result.data["names"]
    assert isinstance(names, list)
    assert "RT19_OMEGA" in names
    assert names == sorted(names)
    assert result.data["prefix"] is None


def test_list_prefix_keeps_only_matching_names(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The prefix is a literal start-with filter, not a glob."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_ALPHA", "1")
    monkeypatch.setenv("RT18_BETA", "2")

    result = run_list(root, prefix="RT19_")

    assert result.data["names"] == ["RT19_ALPHA"]


def test_list_filters_denied_patterns_and_counts_them(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Secret-shaped names are omitted and counted in ``meta.skipped``."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_API_KEY", "secret")
    monkeypatch.setenv("RT19_SECRET_TOKEN", "secret")
    monkeypatch.setenv("RT19_DB_PASSWORD", "secret")
    monkeypatch.setenv("RT19_PLAIN", "visible")

    result = run_list(root, prefix="RT19_")

    assert result.data["names"] == ["RT19_PLAIN"]
    assert result.skipped == 3


def test_list_skips_names_that_cannot_be_read_back(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A non-identifier or over-long name cannot pass the env-name validator."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19 BAD NAME", "value")
    monkeypatch.setenv("RT19_" + "A" * 130, "value")
    monkeypatch.setenv("RT19_OK", "value")

    result = run_list(root, prefix="RT19")

    assert result.data["names"] == ["RT19_OK"]
    assert result.skipped == 2


def test_list_is_deterministic_before_the_entry_cap(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sorted list is cut, so the first N names are the alphabetically first."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_CHARLIE", "3")
    monkeypatch.setenv("RT19_ALPHA", "1")
    monkeypatch.setenv("RT19_BRAVO", "2")

    result = run_list(root, prefix="RT19_", limits={"max_entries": 2})

    assert result.data["names"] == ["RT19_ALPHA", "RT19_BRAVO"]
    assert result.truncated is True


@pytest.mark.parametrize("prefix", ["", "1ABC", "A-B", "A B", "A\n", "A" * 129])
def test_list_rejects_an_invalid_prefix(root: Path, prefix: str) -> None:
    """The plan's prefix pattern is enforced before the environment is scanned."""
    error = error_of(lambda: run_list(root, prefix=prefix))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "invalid_prefix"


@pytest.mark.parametrize("prefix", [1, 3.5, b"RT19_", ["RT19_"]])
def test_list_rejects_a_non_string_prefix(root: Path, prefix: object) -> None:
    """A non-string prefix is a caller error, never a silent conversion."""
    error = error_of(lambda: run_list(root, prefix=prefix))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "argument_not_a_string"


def test_list_rejects_an_output_payload_over_the_cap(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The encoded payload is bounded; a too-small cap is ``E_TOO_LARGE``."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_ALPHA", "1")

    error = error_of(lambda: run_list(root, prefix="RT19_", limits={"max_output_bytes": 10}))

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "output_cap_exceeded"


def test_list_expired_deadline_is_deadline_exceeded(root: Path) -> None:
    """An already-exhausted budget abandons the scan with the plan's code."""
    error = error_of(lambda: run_list(root, deadline=Deadline(0)))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED


def test_list_checks_the_deadline_between_names(root: Path) -> None:
    """The budget is cooperative: a slow scan stops rather than overrunning."""

    class AdvancingClock:
        """A monotonic clock that moves 0.2 s on every reading."""

        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            value = self.now
            self.now += 0.2
            return value

    error = error_of(lambda: run_list(root, deadline=Deadline(0.5, clock=AdvancingClock())))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED


def test_list_payload_matches_the_declared_returns(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Strict-returns mode validates against this schema, so pin it here."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_ALPHA", "1")

    result = run_list(root, prefix="RT19_")

    Draft202012Validator.check_schema(LIST_ENV_NAMES_TOOL["returns"])
    Draft202012Validator(LIST_ENV_NAMES_TOOL["returns"]).validate(result.data)


# ---------------------------------------------------------------------------
# read_env_var — values and truncation
# ---------------------------------------------------------------------------


def test_read_returns_the_exact_value(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A found variable is echoed with an explicit ``found`` and cut flag."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_PLAIN", "hello world")

    result = run_read(root, "RT19_PLAIN")

    assert result.data == {
        "name": "RT19_PLAIN",
        "found": True,
        "value": "hello world",
        "truncated": False,
    }
    assert result.truncated is False
    assert result.bytes_out == encoded_size(result.data)


def test_read_empty_value_is_found_not_missing(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty value is present; ``found`` distinguishes it from absence."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_EMPTY", "")

    result = run_read(root, "RT19_EMPTY")

    assert result.data["found"] is True
    assert result.data["value"] == ""
    assert result.data["truncated"] is False


def test_read_missing_variable_is_found_false(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Absence is a successful answer, not the path-shaped ``E_NOT_FOUND``."""
    clear_test_names(monkeypatch)
    monkeypatch.delenv("RT19_ABSENT", raising=False)

    result = run_read(root, "RT19_ABSENT")

    assert result.data == {
        "name": "RT19_ABSENT",
        "found": False,
        "value": None,
        "truncated": False,
    }
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)


def test_read_truncates_ascii_value_at_4096_bytes(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The byte cap is exact, and truncation is reported in both places."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_LONG", "x" * 5000)

    result = run_read(root, "RT19_LONG")

    assert result.data["truncated"] is True
    assert result.truncated is True
    assert result.data["value"] == "x" * MAX_ENV_VALUE_BYTES
    assert len(result.data["value"].encode("utf-8")) == MAX_ENV_VALUE_BYTES


def test_read_truncates_multibyte_value_on_a_boundary(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 3-byte character split by the cap is dropped, never replaced."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_EURO", "\u20ac" * 2000)

    result = run_read(root, "RT19_EURO")

    value = result.data["value"]
    assert isinstance(value, str)
    assert value == "\u20ac" * 1365
    assert len(value.encode("utf-8")) == 4095
    assert "\ufffd" not in value
    assert result.data["truncated"] is True


def test_read_replaces_invalid_utf8_instead_of_emitting_a_surrogate(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Invalid bytes are representable JSON: ``U+FFFD``, not a lone surrogate."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_BYTES", "\udcff")

    result = run_read(root, "RT19_BYTES")

    assert result.data["value"] == "\ufffd"
    assert result.data["truncated"] is False


def test_truncate_helper_handles_an_empty_prefix() -> None:
    """The helper never indexes into an empty byte string."""
    assert _truncate_utf8(b"") == ""


def test_read_payload_matches_the_declared_returns(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Strict-returns mode validates against this schema, so pin it here."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_PLAIN", "value")

    result = run_read(root, "RT19_PLAIN")

    Draft202012Validator.check_schema(READ_ENV_VAR_TOOL["returns"])
    Draft202012Validator(READ_ENV_VAR_TOOL["returns"]).validate(result.data)


# ---------------------------------------------------------------------------
# read_env_var — name refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("RT19_API_KEY", "denied_pattern"),
        ("RT19_SECRET", "denied_pattern"),
        ("RT19_SESSION_TOKEN", "denied_pattern"),
        ("RT19_DB_PASSWORD", "denied_pattern"),
    ],
)
def test_read_refuses_denied_names_before_the_lookup(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    reason: str,
) -> None:
    """A name matched by ``denied_env_patterns`` is refused, set or unset."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv(name, "must-not-appear")

    error = error_of(lambda: run_read(root, name))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == reason
    assert "must-not-appear" not in str(error)


def test_read_refuses_an_absent_denied_name_too(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Presence of a denied name is not an oracle: the refusal is unconditional."""
    clear_test_names(monkeypatch)
    monkeypatch.delenv("RT19_ABSENT_SECRET", raising=False)

    error = error_of(lambda: run_read(root, "RT19_ABSENT_SECRET"))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "denied_pattern"


def test_read_refuses_a_file_suffixed_name(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``_FILE`` variables conventionally point at secrets (plan §5.3)."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_CONFIG_FILE", "/etc/shadow")

    error = error_of(lambda: run_read(root, "RT19_CONFIG_FILE"))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "file_suffix"
    assert "/etc/shadow" not in str(error)


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("", "empty"),
        ("1ABC", "invalid_token"),
        ("A-B", "invalid_token"),
        ("A B", "invalid_token"),
        ("A\nB", "control_character"),
        ("A" * 129, "too_long"),
    ],
)
def test_read_rejects_malformed_names(root: Path, name: str, reason: str) -> None:
    """The env-name shape is rechecked inside the handler as a wiring guard."""
    error = error_of(lambda: run_read(root, name))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == reason


@pytest.mark.parametrize("name", [None, 1, 3.5, b"RT19_PLAIN", ["RT19_PLAIN"]])
def test_read_rejects_a_non_string_name(root: Path, name: object) -> None:
    """A non-string name is a caller error, never a silent conversion."""
    error = error_of(lambda: run_read(root, name))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "not_a_string"


# ---------------------------------------------------------------------------
# read_env_var — value-path screening
# ---------------------------------------------------------------------------


def test_read_refuses_a_value_naming_an_existing_denied_path(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An innocent variable naming ``~/.ssh/id_rsa`` does not leak the path."""
    clear_test_names(monkeypatch)
    secret = root / ".ssh" / "id_rsa"
    secret.parent.mkdir()
    secret.write_text("private", encoding="utf-8")
    monkeypatch.setenv("RT19_SSH_ID", str(secret))
    policy = make_policy(root, denied_paths=("**/.ssh/**",))

    error = error_of(lambda: run_read(root, "RT19_SSH_ID", policy=policy))

    assert error.code is ErrorCode.E_PATH_REFUSED
    assert error.reason == "denied_value_path"
    assert str(secret) not in str(error)


def test_read_screens_a_relative_value_against_the_policy_cwd(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A relative value joins ``policy.cwd`` before deny matching."""
    clear_test_names(monkeypatch)
    secret = root / ".ssh" / "id_ed25519"
    secret.parent.mkdir()
    secret.write_text("private", encoding="utf-8")
    monkeypatch.setenv("RT19_RELATIVE", ".ssh/id_ed25519")
    policy = make_policy(root, denied_paths=("**/.ssh/**",))

    error = error_of(lambda: run_read(root, "RT19_RELATIVE", policy=policy))

    assert error.code is ErrorCode.E_PATH_REFUSED


def test_read_returns_a_denied_looking_value_when_the_path_is_absent(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan's rule is about an *existing* path; a missing one is just text."""
    clear_test_names(monkeypatch)
    missing = root / ".ssh" / "missing"
    monkeypatch.setenv("RT19_MISSING_PATH", str(missing))
    policy = make_policy(root, denied_paths=("**/.ssh/**",))

    result = run_read(root, "RT19_MISSING_PATH", policy=policy)

    assert result.data["found"] is True
    assert result.data["value"] == str(missing)


def test_read_returns_an_ordinary_value_that_is_not_a_path(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Value screening never refuses a value just for looking path-shaped."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_TEXT", "hello world / not a path")

    result = run_read(root, "RT19_TEXT")

    assert result.data["value"] == "hello world / not a path"


def test_read_returns_a_value_naming_an_allowed_existing_path(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An existing path under no deny pattern is returned unchanged."""
    clear_test_names(monkeypatch)
    visible = root / "visible.txt"
    visible.write_text("ok", encoding="utf-8")
    monkeypatch.setenv("RT19_VISIBLE", str(visible))
    policy = make_policy(root, denied_paths=("**/.ssh/**",))

    result = run_read(root, "RT19_VISIBLE", policy=policy)

    assert result.data["value"] == str(visible)


# ---------------------------------------------------------------------------
# read_env_var — caps and deadlines
# ---------------------------------------------------------------------------


def test_read_expired_deadline_is_deadline_exceeded(root: Path) -> None:
    """An exhausted budget abandons the call with the plan's code."""
    error = error_of(lambda: run_read(root, "RT19_PLAIN", deadline=Deadline(0)))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED


def test_read_rejects_an_output_payload_over_the_cap(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The encoded payload is bounded even though the value itself is small."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_PLAIN", "value")

    error = error_of(lambda: run_read(root, "RT19_PLAIN", limits={"max_output_bytes": 5}))

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "output_cap_exceeded"


# ---------------------------------------------------------------------------
# Executor wiring: the catalog's patterns reach the policy
# ---------------------------------------------------------------------------


def test_catalog_places_env_patterns_on_the_policy(root: Path) -> None:
    """The loader is the only place that turns document patterns into policy."""
    catalog = build_catalog(root)

    assert catalog.policy.denied_env_patterns == DENIED_ENV_PATTERNS
    assert catalog.denied_env_patterns == DENIED_ENV_PATTERNS


def test_executor_dispatched_listing_filters_catalog_patterns(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dispatched listing uses the catalog's filter, not a module default."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_SECRET_TOKEN", "secret")
    monkeypatch.setenv("RT19_PLAIN", "visible")
    executor = build_executor(root)

    envelope = executor.dispatch("list_env_names", {"prefix": "RT19_"})

    assert envelope.ok is True
    assert envelope.data == {"prefix": "RT19_", "names": ["RT19_PLAIN"]}
    assert envelope.meta.skipped == 1


def test_executor_dispatched_read_returns_and_refuses(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same filter protects a direct read through the dispatch pipeline."""
    clear_test_names(monkeypatch)
    monkeypatch.setenv("RT19_PLAIN", "visible")
    monkeypatch.setenv("RT19_API_KEY", "secret")
    executor = build_executor(root)

    success = executor.dispatch("read_env_var", {"name": "RT19_PLAIN"})
    refused = executor.dispatch("read_env_var", {"name": "RT19_API_KEY"})

    assert success.ok is True
    assert success.data == {
        "name": "RT19_PLAIN",
        "found": True,
        "value": "visible",
        "truncated": False,
    }
    assert refused.ok is False
    assert refused.error is not None
    assert refused.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert refused.error.details == {"argument": "name", "validator": "env-name"}
