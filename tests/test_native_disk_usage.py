"""Unit tests for the ``disk_usage`` native handler (plan §6, TODO row 20).

Contracts pinned here:

* the probe is :func:`os.statvfs`, never ``df``; no child process is created;
* byte totals are derived from the ``statvfs`` block counts with
  ``f_frsize`` (falling back to ``f_bsize`` only when ``f_frsize`` is zero), and
  used + free equals total exactly;
* inode totals come from ``f_files``/``f_ffree``/``f_favail``;
* human-readable strings are computed by the handler, are deterministic and
  use binary units;
* ``{cwd}`` is the default and the base for a relative path — ``/`` is never
  probed implicitly (plan finding M30);
* the handler re-validates the path, so a symlink component, a denied glob, an
  out-of-root path and a missing path all fail with ``E_PATH_REFUSED``;
* a ``statvfs`` with no usable block size is ``E_UNSUPPORTED_PLATFORM`` rather
  than a plausible-looking zero;
* the cooperative deadline is checked before the probe, and the encoded
  payload is bounded by ``max_output_bytes``.

The ``statvfs`` cases monkeypatch :func:`os.statvfs` with a synthetic
``statvfs_result`` so expected values are arithmetic, not a snapshot of the
developer's disk. One live case against ``tmp_path`` checks the derivation on a
real filesystem.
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
from read_tools.native.metrics import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DISK_USAGE_HANDLER_ID,
    HANDLERS,
    LIST_PROCESSES_HANDLER_ID,
    LOAD_AVERAGE_HANDLER_ID,
    MEMORY_USAGE_HANDLER_ID,
    disk_usage,
    human_bytes,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": DEFAULT_MAX_OUTPUT_BYTES,
    "max_input_bytes": 1048576,
    "max_lines": 2000,
    "max_entries": 1000,
    "max_visited": 50000,
    "max_depth": 8,
    "max_matches": 500,
    "deadline_seconds": 5,
}

#: The catalog entry ``disk_usage`` is dispatched through. ``path`` carries a
#: ``{cwd}`` default and is therefore *not* listed in ``required``: the executor
#: checks required keys (pipeline step 3) before it applies defaults (step 4),
#: so marking the key required would make the default unreachable — the same
#: class of bug as finding M30. Defining the entry here (rather than in the
#: shipped catalog, which row 26 owns) lets the integration test use the real
#: schema and linter without depending on a later row.
DISK_USAGE_TOOL: dict[str, Any] = {
    "name": "disk_usage",
    "title": "Disk usage",
    "category": "system",
    "read_only": True,
    "description": "Reports byte and inode totals for the filesystem holding path.",
    "exec": {"kind": "native", "handler": "system.disk_usage"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "default": "{cwd}",
                "x-validator": "sandboxed-path",
                "description": "Existing path on the filesystem to report; defaults to {cwd}.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "path",
            "total_bytes",
            "used_bytes",
            "free_bytes",
            "available_bytes",
            "total_inodes",
            "used_inodes",
            "free_inodes",
            "available_inodes",
            "total_human",
            "used_human",
            "free_human",
            "available_human",
        ],
        "properties": {
            "path": {"type": "string"},
            "total_bytes": {"type": "integer", "minimum": 0},
            "used_bytes": {"type": "integer", "minimum": 0},
            "free_bytes": {"type": "integer", "minimum": 0},
            "available_bytes": {"type": "integer", "minimum": 0},
            "total_inodes": {"type": "integer", "minimum": 0},
            "used_inodes": {"type": "integer", "minimum": 0},
            "free_inodes": {"type": "integer", "minimum": 0},
            "available_inodes": {"type": "integer", "minimum": 0},
            "total_human": {"type": "string"},
            "used_human": {"type": "string"},
            "free_human": {"type": "string"},
            "available_human": {"type": "string"},
        },
    },
    "limits": {"max_output_bytes": 262144},
}

#: Every key the handler emits; asserted so the shape stays closed.
EXPECTED_DATA_KEYS = frozenset(DISK_USAGE_TOOL["returns"]["properties"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_policy(
    root: Path,
    *,
    denied_paths: tuple[str, ...] = (),
) -> Policy:
    """Return a policy rooted at ``root`` with the given deny globs."""
    return Policy(
        allowed_roots=(str(root),),
        denied_paths=denied_paths,
        cwd=str(root),
    )


def build_context(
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
        tool="disk_usage",
        arguments=arguments,
        limits=effective,
        policy=policy,
        handler_id=DISK_USAGE_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def run_disk(
    root: Path,
    path: object = ...,
    *,
    policy: Policy | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> HandlerResult:
    """Invoke ``disk_usage`` directly and assert it returns a result."""
    arguments: dict[str, object] = {}
    if path is not ...:
        arguments["path"] = path
    result = disk_usage(
        build_context(
            arguments,
            policy=policy if policy is not None else make_policy(root),
            limits=limits,
            deadline=deadline,
        )
    )
    assert isinstance(result, HandlerResult)
    return result


def statvfs_result(
    *,
    bsize: int = 4096,
    frsize: int = 4096,
    blocks: int = 1000,
    bfree: int = 250,
    bavail: int = 200,
    files: int = 5000,
    ffree: int = 4000,
    favail: int = 3900,
    flag: int = 0,
    namemax: int = 255,
) -> os.statvfs_result:
    """Build a synthetic ``statvfs`` result with explicit field values."""
    return os.statvfs_result(
        (bsize, frsize, blocks, bfree, bavail, files, ffree, favail, flag, namemax)
    )


def error_of(call: Any) -> ExecutionError:
    """Call ``call`` and return the ``ExecutionError`` it raises."""
    with pytest.raises(ExecutionError) as caught:
        call()
    return caught.value


def encoded_size(data: Mapping[str, object]) -> int:
    """Return the wire size of a payload, matching the handler's encoder."""
    return len(json.dumps(dict(data), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def build_catalog(root: Path) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = ["**/denied/**"]
    document["tools"] = [json.loads(json.dumps(DISK_USAGE_TOOL))]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


def build_executor(root: Path) -> Executor:
    """Build an executor wired to the real catalog and this module's handler."""
    return Executor(
        build_catalog(root),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    """Return a directory usable as both ``allowed_roots`` and ``{cwd}``."""
    sandbox = tmp_path / "metrics"
    sandbox.mkdir()
    return sandbox


# ---------------------------------------------------------------------------
# Module contract
# ---------------------------------------------------------------------------


def test_handler_id_and_mapping_are_the_catalog_contract() -> None:
    """The logical id is dotted and the module exports the metrics handlers."""
    assert DISK_USAGE_HANDLER_ID == "system.disk_usage"
    assert set(HANDLERS) == {
        DISK_USAGE_HANDLER_ID,
        MEMORY_USAGE_HANDLER_ID,
        LOAD_AVERAGE_HANDLER_ID,
        LIST_PROCESSES_HANDLER_ID,
    }
    assert HANDLERS[DISK_USAGE_HANDLER_ID] is disk_usage


def test_payload_matches_the_declared_returns(root: Path) -> None:
    """Strict-returns mode validates handler output against this schema."""
    result = run_disk(root)

    assert set(result.data) == EXPECTED_DATA_KEYS
    Draft202012Validator.check_schema(DISK_USAGE_TOOL["returns"])
    Draft202012Validator(DISK_USAGE_TOOL["returns"]).validate(result.data)


# ---------------------------------------------------------------------------
# statvfs derivation
# ---------------------------------------------------------------------------


def test_statvfs_counts_are_multiplied_by_the_fundamental_block_size(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bytes and inodes come straight from the block counts."""
    seen: list[str] = []

    def fake_statvfs(path: str) -> os.statvfs_result:
        seen.append(path)
        return statvfs_result()

    monkeypatch.setattr(os, "statvfs", fake_statvfs)

    result = run_disk(root, str(root))

    assert seen == [str(root)]
    assert result.data["path"] == str(root)
    assert result.data["total_bytes"] == 1000 * 4096
    assert result.data["free_bytes"] == 250 * 4096
    assert result.data["used_bytes"] == (1000 - 250) * 4096
    assert result.data["available_bytes"] == 200 * 4096
    assert result.data["total_inodes"] == 5000
    assert result.data["free_inodes"] == 4000
    assert result.data["used_inodes"] == 5000 - 4000
    assert result.data["available_inodes"] == 3900
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)
    assert result.bytes_out == encoded_size(result.data)


def test_used_plus_free_equals_total(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The byte figures are internally consistent, never independent sums."""
    monkeypatch.setattr(os, "statvfs", lambda _path: statvfs_result())

    data = run_disk(root).data

    assert data["used_bytes"] + data["free_bytes"] == data["total_bytes"]
    assert data["used_inodes"] + data["free_inodes"] == data["total_inodes"]
    assert data["available_bytes"] <= data["free_bytes"]
    assert data["available_inodes"] <= data["free_inodes"]


@pytest.mark.parametrize(
    ("frsize", "bsize", "expected_block"),
    [(4096, 512, 4096), (0, 8192, 8192)],
)
def test_fundamental_block_size_is_preferred_with_bsize_fallback(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    frsize: int,
    bsize: int,
    expected_block: int,
) -> None:
    """``f_frsize`` wins; a zero there falls back to ``f_bsize``."""
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda _path: statvfs_result(bsize=bsize, frsize=frsize, blocks=2, bfree=1, bavail=1),
    )

    data = run_disk(root).data

    assert data["total_bytes"] == 2 * expected_block
    assert data["free_bytes"] == 1 * expected_block
    assert data["used_bytes"] == 1 * expected_block


def test_a_statvfs_without_block_size_is_unsupported(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both sizes zero cannot describe bytes; report the platform, not zero."""
    monkeypatch.setattr(os, "statvfs", lambda _path: statvfs_result(bsize=0, frsize=0))

    error = error_of(lambda: run_disk(root))

    assert error.code is ErrorCode.E_UNSUPPORTED_PLATFORM
    assert error.reason == "statvfs_without_block_size"


def test_live_statvfs_on_a_real_filesystem(root: Path) -> None:
    """One live probe keeps the derivation honest against the real syscall."""
    result = run_disk(root)

    data = result.data
    assert data["path"] == str(root)
    assert isinstance(data["total_bytes"], int)
    assert data["total_bytes"] > 0
    assert 0 <= data["used_bytes"] <= data["total_bytes"]
    assert data["used_bytes"] + data["free_bytes"] == data["total_bytes"]
    assert 0 <= data["available_bytes"] <= data["free_bytes"]
    assert isinstance(data["total_inodes"], int)
    assert data["used_inodes"] + data["free_inodes"] == data["total_inodes"]


# ---------------------------------------------------------------------------
# Human-readable formatting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("count", "expected"),
    [
        (0, "0 B"),
        (1, "1 B"),
        (1023, "1023 B"),
        (1024, "1.0 KiB"),
        (1536, "1.5 KiB"),
        (1024**2, "1.0 MiB"),
        (1024**3, "1.0 GiB"),
        (1024**4, "1.0 TiB"),
        (1024**6, "1.0 EiB"),
        (1024**6 * 1536, "1536.0 EiB"),
    ],
)
def test_human_bytes_uses_binary_units(count: int, expected: str) -> None:
    """The formatter is exact below 1024 bytes and one-decimal above it."""
    assert human_bytes(count) == expected


@pytest.mark.parametrize("bad", [-1, -1024])
def test_human_bytes_rejects_negative_counts(bad: int) -> None:
    """A negative byte count is a programming error, not a silent zero."""
    with pytest.raises(ValueError):
        human_bytes(bad)


@pytest.mark.parametrize("bad", [True, 1.5, "1024", None])
def test_human_bytes_rejects_non_integers(bad: object) -> None:
    """``bool`` is an ``int`` subclass and is refused explicitly."""
    with pytest.raises(TypeError):
        human_bytes(bad)  # type: ignore[arg-type]


def test_payload_human_strings_match_the_formatter(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The four human fields are derived from the four byte fields."""
    monkeypatch.setattr(os, "statvfs", lambda _path: statvfs_result())

    data = run_disk(root).data

    assert data["total_human"] == human_bytes(data["total_bytes"]) == "3.9 MiB"
    assert data["used_human"] == human_bytes(data["used_bytes"]) == "2.9 MiB"
    assert data["free_human"] == human_bytes(data["free_bytes"]) == "1000.0 KiB"
    assert data["available_human"] == human_bytes(data["available_bytes"]) == "800.0 KiB"


# ---------------------------------------------------------------------------
# Path argument: {cwd} default and relative resolution
# ---------------------------------------------------------------------------


def test_absent_path_defaults_to_cwd(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default probes ``{cwd}``, never ``/`` (plan finding M30)."""
    seen: list[str] = []
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda path: seen.append(path) or statvfs_result(),
    )

    data = run_disk(root).data

    assert seen == [str(root)]
    assert data["path"] == str(root)


def test_relative_path_is_joined_to_cwd(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A relative request resolves against the policy's ``{cwd}``."""
    sub = root / "sub"
    sub.mkdir()
    seen: list[str] = []
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda path: seen.append(path) or statvfs_result(),
    )

    data = run_disk(root, "sub").data

    assert seen == [str(sub)]
    assert data["path"] == str(sub)


def test_explicit_absolute_path_is_probed_unchanged(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An absolute in-root path is normalized and used as given."""
    sub = root / "sub"
    sub.mkdir()
    seen: list[str] = []
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda path: seen.append(path) or statvfs_result(),
    )

    data = run_disk(root, f"{sub}/./").data

    assert seen == [str(sub)]
    assert data["path"] == str(sub)


# ---------------------------------------------------------------------------
# Path refusals and argument errors
# ---------------------------------------------------------------------------


def test_path_outside_allowed_roots_is_refused(root: Path, tmp_path: Path) -> None:
    """Re-validation keeps a direct call inside the sandbox."""
    error = error_of(lambda: run_disk(root, str(tmp_path)))

    assert error.code is ErrorCode.E_PATH_REFUSED
    assert error.reason == "outside_allowed_roots"


def test_symlink_component_is_refused(root: Path) -> None:
    """The uniform symlink rule applies before ``statvfs`` is reached."""
    target = root / "target"
    target.mkdir()
    link = root / "link"
    link.symlink_to(target, target_is_directory=True)

    error = error_of(lambda: run_disk(root, str(link)))

    assert error.code is ErrorCode.E_PATH_REFUSED
    assert error.reason == "symlink_component"


def test_denied_path_glob_is_refused(root: Path) -> None:
    """A denied glob refuses the probe even when the path is in-root."""
    denied = root / "denied"
    nested = denied / "nested"
    nested.mkdir(parents=True)
    policy = make_policy(root, denied_paths=("**/denied/**",))

    error = error_of(lambda: run_disk(root, str(nested), policy=policy))

    assert error.code is ErrorCode.E_PATH_REFUSED
    assert error.reason == "denied_pattern"


def test_missing_path_is_refused_not_probed(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing path fails through the policy, not as an OS error."""
    called: list[str] = []
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda path: called.append(path) or statvfs_result(),
    )

    error = error_of(lambda: run_disk(root, str(root / "missing")))

    assert error.code is ErrorCode.E_PATH_REFUSED
    assert error.reason == "not_found"
    assert called == []


@pytest.mark.parametrize("bad", [123, "", ["/"], {"path": "/"}])
def test_non_string_path_is_invalid_argument(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad: object,
) -> None:
    """A non-string or empty ``path`` is a structural error, not a path refusal."""
    called: list[str] = []
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda path: called.append(path) or statvfs_result(),
    )

    error = error_of(lambda: run_disk(root, bad))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.detail == "path"
    assert called == []


# ---------------------------------------------------------------------------
# Caps and deadline
# ---------------------------------------------------------------------------


def test_expired_deadline_is_deadline_exceeded(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The deadline is checked before the probe; nothing is read afterwards."""
    called: list[str] = []
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda path: called.append(path) or statvfs_result(),
    )

    error = error_of(lambda: run_disk(root, deadline=Deadline(0)))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED
    assert called == []


def test_output_payload_over_the_cap_is_too_large(root: Path) -> None:
    """The encoded payload is bounded even though the result is small."""
    error = error_of(lambda: run_disk(root, limits={"max_output_bytes": 5}))

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "output_cap_exceeded"


@pytest.mark.parametrize("bad_cap", [0, -1])
def test_non_positive_output_limit_falls_back_to_the_default(root: Path, bad_cap: int) -> None:
    """A missing or non-positive cap uses the module default, not a zero cap."""
    data = run_disk(root, limits={"max_output_bytes": bad_cap}).data

    assert data["path"] == str(root)
    assert data["total_bytes"] > 0


# ---------------------------------------------------------------------------
# Executor wiring
# ---------------------------------------------------------------------------


def test_catalog_expands_the_cwd_default(root: Path) -> None:
    """The loader is the only place that turns ``{cwd}`` into a real path."""
    catalog = build_catalog(root)
    tool = catalog.tool("disk_usage")

    assert tool is not None
    assert tool.parameters["properties"]["path"]["default"] == str(root)


def test_executor_dispatched_default_probes_cwd(root: Path) -> None:
    """A dispatched call with no argument uses the expanded ``{cwd}``."""
    executor = build_executor(root)

    envelope = executor.dispatch("disk_usage", {})

    assert envelope.ok is True
    assert envelope.data is not None
    assert envelope.data["path"] == str(root)
    assert envelope.data["total_bytes"] > 0
    assert set(envelope.data) == EXPECTED_DATA_KEYS


def test_executor_dispatched_relative_path_resolves(root: Path) -> None:
    """A relative argument is joined to the catalog's ``{cwd}``."""
    sub = root / "sub"
    sub.mkdir()
    executor = build_executor(root)

    envelope = executor.dispatch("disk_usage", {"path": "sub"})

    assert envelope.ok is True
    assert envelope.data is not None
    assert envelope.data["path"] == str(sub)


def test_executor_dispatched_invalid_argument_is_rejected(root: Path) -> None:
    """Structural validation rejects a non-string path before the handler."""
    executor = build_executor(root)

    envelope = executor.dispatch("disk_usage", {"path": 5})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT


def test_executor_dispatched_missing_path_is_refused(root: Path) -> None:
    """A path outside the sandbox never reaches ``statvfs``."""
    executor = build_executor(root)

    envelope = executor.dispatch("disk_usage", {"path": str(root / "missing")})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED
