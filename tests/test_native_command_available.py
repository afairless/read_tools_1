"""Unit tests for the ``command_available`` handler (plan §6, TODO row 17).

The contracts pinned here are the ones the plan states explicitly:

* the search order is ``policy.child_env["PATH"]`` — the host's own
  ``os.environ`` is never consulted, so a caller cannot widen the lookup;
* a hit is the first candidate whose **whole** component chain is symlink-free
  and which is a regular executable file, which is why a merged-``/usr`` host
  never reports ``/bin/<tool>`` (``/bin`` is a symlink there);
* the binary is **never executed** (plan R11); a script that would create a
  marker file proves it;
* ELF metadata comes from the on-disk header (``EI_CLASS``, ``e_machine`` and
  the ``PT_INTERP`` string), parsed in process and never by running the file;
* invalid names are ``E_INVALID_ARGUMENT``, and an exhausted deadline is
  ``E_DEADLINE_EXCEEDED`` rather than a traceback.

Fake PATH directories are built under ``tmp_path`` because symlinks, FIFOs and
executable scripts are not reliably representable in a committed fixture tree.
"""

from __future__ import annotations

import json
import os
import stat
import struct
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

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
from read_tools.native.search import (
    COMMAND_AVAILABLE_HANDLER_ID,
    HANDLERS,
    command_available,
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

#: The catalog's shipped child PATH (plan §5.3). ``/bin`` and ``/sbin`` are
#: forbidden there by the loader, and this test file never adds them silently.
CATALOG_PATH = "/usr/bin:/usr/sbin"

#: The catalog entry ``command_available`` is dispatched through. Defining it
#: here (not in the shipped document, which row 26 owns) gives the integration
#: test the real schema and linter without depending on a later row.
COMMAND_AVAILABLE_TOOL: dict[str, Any] = {
    "name": "command_available",
    "title": "Command available",
    "category": "system",
    "read_only": True,
    "description": "Reports whether a program exists on the sandboxed child PATH.",
    "exec": {"kind": "native", "handler": "system.command_available"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["name"],
        "properties": {
            "name": {
                "type": "string",
                "minLength": 1,
                "maxLength": 64,
                "pattern": "^[A-Za-z0-9._+-]{1,64}$",
                "description": "Bare program name, without a path or leading dash.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["name", "available", "path", "mode", "size", "elf"],
        "properties": {
            "name": {"type": "string"},
            "available": {"type": "boolean"},
            "path": {"type": ["string", "null"]},
            "mode": {"type": ["integer", "null"]},
            "size": {"type": ["integer", "null"]},
            "elf": {
                "type": ["object", "null"],
                "additionalProperties": False,
                "required": ["class", "machine", "interpreter"],
                "properties": {
                    "class": {"type": "string"},
                    "machine": {"type": ["integer", "null"]},
                    "interpreter": {"type": ["string", "null"]},
                },
            },
        },
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def build_policy(
    path_value: str | None = CATALOG_PATH,
    *,
    root: Path = TEST_DIR,
    denied_paths: tuple[str, ...] = (),
) -> Policy:
    """Return a policy whose child PATH is ``path_value`` (``None`` omits it)."""
    child_env: dict[str, str] = {} if path_value is None else {"PATH": path_value}
    return Policy(
        allowed_roots=(str(root),),
        denied_paths=denied_paths,
        cwd=str(root),
        child_env=child_env,
    )


def build_context(
    name: object,
    *,
    path_value: str | None = CATALOG_PATH,
    denied_paths: tuple[str, ...] = (),
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    effective = dict(DEFAULT_LIMITS)
    return DispatchContext(
        tool="command_available",
        arguments={"name": name},
        limits=effective,
        policy=build_policy(path_value, denied_paths=denied_paths),
        handler_id=COMMAND_AVAILABLE_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def run(name: str, **kwargs: Any) -> HandlerResult:
    """Call the handler directly and assert it returns a result."""
    result = command_available(build_context(name, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def make_executable(path: Path, *, content: bytes = b"", mode: int = 0o755) -> Path:
    """Write ``content`` to ``path`` and give it an explicit mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return path


def build_elf64_le(*, machine: int = 62, interpreter: str = "/lib64/ld-linux.so.2") -> bytes:
    """Return a minimal 64-bit little-endian ELF with one ``PT_INTERP`` entry."""
    interp = interpreter.encode() + b"\x00"
    phoff = 64
    phentsize = 56
    interp_offset = phoff + phentsize

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # e_type = ET_EXEC
        machine,
        1,  # e_version
        0,  # e_entry
        phoff,
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        phentsize,
        1,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    program_header = struct.pack(
        "<IIQQQQQQ",
        3,  # p_type = PT_INTERP
        4,  # p_flags = PF_R
        interp_offset,
        0,  # p_vaddr
        0,  # p_paddr
        len(interp),
        len(interp),
        0,  # p_align
    )
    return header + program_header + interp


def build_elf32_be(*, machine: int = 3) -> bytes:
    """Return a minimal 32-bit big-endian ELF header with no program headers."""
    ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + bytes(8)
    header = ident + struct.pack(
        ">HHIIIIIHHHHHH",
        2,
        machine,
        1,
        0,
        0,
        0,
        0,
        52,
        0,
        0,
        0,
        0,
        0,
    )
    return header


# ---------------------------------------------------------------------------
# Registration and result shape
# ---------------------------------------------------------------------------


def test_handlers_mapping_includes_command_available() -> None:
    """The module exposes the handler under the catalog's logical id."""
    assert HANDLERS[COMMAND_AVAILABLE_HANDLER_ID] is command_available
    assert COMMAND_AVAILABLE_HANDLER_ID == "system.command_available"


def test_command_available_finds_the_first_path_hit(tmp_path: Path) -> None:
    """PATH order decides; mode and size come from ``lstat``."""
    first = tmp_path / "first"
    second = tmp_path / "second"
    hit = make_executable(first / "tool", content=b"#!/bin/sh\n", mode=0o755)
    make_executable(second / "tool", content=b"#!/bin/sh\necho other\n")

    result = run("tool", path_value=f"{first}{os.pathsep}{second}")

    assert result.data["name"] == "tool"
    assert result.data["available"] is True
    assert result.data["path"] == str(hit)
    assert result.data["mode"] == hit.stat().st_mode
    assert result.data["size"] == hit.stat().st_size
    assert result.data["elf"] is None
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)


def test_command_available_reports_absence_as_a_successful_answer(tmp_path: Path) -> None:
    """An absent command is ``available: false``, not an error envelope."""
    (tmp_path / "bin").mkdir()

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data == {
        "name": "tool",
        "available": False,
        "path": None,
        "mode": None,
        "size": None,
        "elf": None,
    }
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)


# ---------------------------------------------------------------------------
# Name validation (wiring guard)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "",
        "bad/name",
        "/usr/bin/tool",
        "-rf",
        "-",
        "with space",
        "semi;colon",
        "a\nb",
        "x" * 65,
        "../tool",
    ],
)
def test_command_available_rejects_invalid_names(name: str) -> None:
    """Every malformed name is ``E_INVALID_ARGUMENT``, never a lookup."""
    with pytest.raises(ExecutionError) as excinfo:
        run(name)

    assert excinfo.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert excinfo.value.detail == "name"


@pytest.mark.parametrize("name", [None, 123, True, b"tool", ["tool"]])
def test_command_available_rejects_non_string_names(name: object) -> None:
    """A non-string name is a wiring error with the auditable argument key."""
    with pytest.raises(ExecutionError) as excinfo:
        build_context_and_call(name)

    assert excinfo.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert excinfo.value.reason == "argument_not_a_string"


def build_context_and_call(name: object) -> HandlerResult:
    """Call the handler with a raw, unvalidated ``name`` value."""
    context = build_context(name)
    return command_available(context)


@pytest.mark.parametrize("name", ["a", "x" * 64, "gcc-12", "python3.12", "tool_1+2"])
def test_command_available_accepts_the_plan_name_shape(name: str, tmp_path: Path) -> None:
    """The full closed alphabet of the plan's name pattern is accepted."""
    make_executable(tmp_path / "bin" / name)

    result = run(name, path_value=str(tmp_path / "bin"))

    assert result.data["available"] is True


# ---------------------------------------------------------------------------
# PATH source and PATH entry handling
# ---------------------------------------------------------------------------


def test_command_available_never_reads_the_host_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A host PATH entry cannot widen the lookup; only ``child_env`` counts."""
    host_dir = tmp_path / "host"
    sandbox_dir = tmp_path / "sandbox"
    make_executable(host_dir / "tool")
    sandbox_dir.mkdir()
    monkeypatch.setenv("PATH", str(host_dir))

    result = run("tool", path_value=str(sandbox_dir))

    assert result.data["available"] is False


def test_command_available_without_a_child_path_is_an_internal_error() -> None:
    """Missing ``child_env.PATH`` is a catalog wiring bug, never a host fallback."""
    with pytest.raises(ExecutionError) as excinfo:
        run("tool", path_value=None)

    assert excinfo.value.code is ErrorCode.E_INTERNAL
    assert excinfo.value.reason == "child_path_unavailable"


def test_command_available_with_an_empty_path_finds_nothing() -> None:
    """An explicit empty PATH answers "not available" instead of guessing."""
    result = run("tool", path_value="")

    assert result.data["available"] is False


def test_command_available_skips_empty_and_relative_path_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty entries mean the cwd and relative entries are untrusted, so both skip."""
    make_executable(tmp_path / "relative" / "tool")
    absolute = tmp_path / "absolute"
    make_executable(absolute / "tool", content=b"absolute")
    monkeypatch.chdir(tmp_path)

    result = run("tool", path_value=f"{os.pathsep}relative{os.pathsep}{absolute}")

    assert result.data["available"] is True
    assert result.data["path"] == str(absolute / "tool")


def test_command_available_deduplicates_path_entries(tmp_path: Path) -> None:
    """A repeated directory is visited once; order and the hit are unchanged."""
    hit = make_executable(tmp_path / "bin" / "tool")

    result = run("tool", path_value=f"{tmp_path / 'bin'}{os.pathsep}{tmp_path / 'bin'}")

    assert result.data["path"] == str(hit)


# ---------------------------------------------------------------------------
# What counts as a hit
# ---------------------------------------------------------------------------


def test_command_available_skips_a_non_executable_regular_file(tmp_path: Path) -> None:
    """An executable bit is required for a command to be available."""
    make_executable(tmp_path / "bin" / "tool", mode=0o644)

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["available"] is False


def test_command_available_skips_a_directory_named_like_the_command(tmp_path: Path) -> None:
    """Only regular files are commands; a same-named directory is not a hit."""
    (tmp_path / "first" / "tool").mkdir(parents=True)
    hit = make_executable(tmp_path / "second" / "tool")

    result = run("tool", path_value=f"{tmp_path / 'first'}{os.pathsep}{tmp_path / 'second'}")

    assert result.data["path"] == str(hit)


def test_command_available_skips_a_fifo(tmp_path: Path) -> None:
    """A FIFO is not a command, and opening it would be a hang risk."""
    fifo = tmp_path / "bin" / "tool"
    fifo.parent.mkdir()
    try:
        os.mkfifo(fifo)
    except (AttributeError, OSError):  # pragma: no cover - platform without mkfifo
        pytest.skip("mkfifo is not available")
    fifo.chmod(0o755)

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["available"] is False


# ---------------------------------------------------------------------------
# Symlink policy (the merged-/usr guarantee)
# ---------------------------------------------------------------------------


def test_command_available_refuses_a_symlinked_directory_component(tmp_path: Path) -> None:
    """A candidate reached through a symlinked directory is never the hit."""
    real = tmp_path / "real"
    make_executable(real / "bin" / "tool")
    link = tmp_path / "linked"
    link.symlink_to(real, target_is_directory=True)

    only_link = run("tool", path_value=str(link))
    both = run("tool", path_value=f"{link}{os.pathsep}{real / 'bin'}")

    assert only_link.data["available"] is False
    assert both.data["path"] == str(real / "bin" / "tool")


def test_command_available_refuses_a_symlinked_candidate(tmp_path: Path) -> None:
    """A symlink to an executable is not itself an available command."""
    target = make_executable(tmp_path / "target" / "tool")
    link = tmp_path / "bin" / "tool"
    link.parent.mkdir()
    link.symlink_to(target)

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["available"] is False


@pytest.mark.skipif(not os.path.islink("/bin"), reason="/bin is not a symlink on this host")
def test_command_available_never_reports_bin_on_a_merged_usr_host(tmp_path: Path) -> None:
    """With ``/bin`` in PATH, the symlink chain refuses it even if it is a hit."""
    # ``sh`` is a symlink on Debian-derived hosts, so the regular-file rule
    # already refuses it; ``bash`` is the plan's own example.
    name = "bash"
    if not os.path.isfile(f"/usr/bin/{name}"):
        pytest.skip("/usr/bin/bash is not present on this host")

    result = run(name, path_value=f"/bin{os.pathsep}/usr/bin")

    assert result.data["available"] is True
    assert result.data["path"] == f"/usr/bin/{name}"
    assert not str(result.data["path"]).startswith("/bin/")


def test_command_available_finds_a_real_host_binary_under_usr_bin() -> None:
    """The catalog PATH resolves a real program, and never through ``/bin``."""
    for name in ("sh", "bash", "env", "ls"):
        result = run(name, path_value=CATALOG_PATH)
        if result.data["available"]:
            break
    else:  # pragma: no cover - every minimal host has at least one of these
        pytest.skip("no representative binary in /usr/bin:/usr/sbin")

    assert str(result.data["path"]).startswith("/usr/bin/")
    assert not str(result.data["path"]).startswith("/bin/")


# ---------------------------------------------------------------------------
# Policy deny list and deadline
# ---------------------------------------------------------------------------


def test_command_available_counts_a_denied_candidate_as_skipped(tmp_path: Path) -> None:
    """A deny-matched candidate is pruned before ``lstat`` and counted."""
    make_executable(tmp_path / "denied" / "bin" / "tool")

    result = run(
        "tool",
        path_value=str(tmp_path / "denied" / "bin"),
        denied_paths=("**/denied/**",),
    )

    assert result.data["available"] is False
    assert result.skipped == 1


def test_command_available_raises_when_the_deadline_is_already_spent(tmp_path: Path) -> None:
    """An exhausted cooperative budget is ``E_DEADLINE_EXCEEDED``."""
    make_executable(tmp_path / "bin" / "tool")

    with pytest.raises(ExecutionError) as excinfo:
        run("tool", path_value=str(tmp_path / "bin"), deadline=Deadline(0))

    assert excinfo.value.code is ErrorCode.E_DEADLINE_EXCEEDED


# ---------------------------------------------------------------------------
# ELF metadata (parsed, never executed)
# ---------------------------------------------------------------------------


def test_command_available_reports_elf_class_machine_and_interpreter(tmp_path: Path) -> None:
    """A 64-bit ELF exposes its class, machine and ``PT_INTERP`` string."""
    hit = make_executable(tmp_path / "bin" / "tool", content=build_elf64_le(machine=62))

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["available"] is True
    assert result.data["path"] == str(hit)
    assert result.data["elf"] == {
        "class": "ELFCLASS64",
        "machine": 62,
        "interpreter": "/lib64/ld-linux.so.2",
    }


def test_command_available_parses_a_big_endian_elf32_header(tmp_path: Path) -> None:
    """Endianness comes from ``EI_DATA``; a header with no PT_INTERP has none."""
    make_executable(tmp_path / "bin" / "tool", content=build_elf32_be(machine=3))

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["elf"] == {
        "class": "ELFCLASS32",
        "machine": 3,
        "interpreter": None,
    }


def test_command_available_reports_no_elf_for_a_non_elf_file(tmp_path: Path) -> None:
    """A shebang script is not an ELF and carries no ELF metadata."""
    make_executable(tmp_path / "bin" / "tool", content=b"#!/bin/sh\nexit 0\n")

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["elf"] is None


def test_command_available_tolerates_a_truncated_elf(tmp_path: Path) -> None:
    """A damaged header is not an error; availability does not depend on it."""
    make_executable(tmp_path / "bin" / "tool", content=b"\x7fELF\x02\x01")

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["available"] is True
    assert result.data["elf"] is None


def test_command_available_never_executes_the_binary(tmp_path: Path) -> None:
    """A marker-writing script proves the handler only reads metadata (R11)."""
    marker = tmp_path / "executed"
    script = f"#!/bin/sh\ntouch {marker}\n"
    make_executable(tmp_path / "bin" / "tool", content=script.encode())

    result = run("tool", path_value=str(tmp_path / "bin"))

    assert result.data["available"] is True
    assert not marker.exists()


# ---------------------------------------------------------------------------
# Executor integration
# ---------------------------------------------------------------------------


def build_catalog(bin_dir: Path) -> Catalog:
    """Build a one-tool catalog whose child PATH is ``bin_dir``."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = []
    document["policy"]["child_env"] = {"PATH": str(bin_dir), "LC_ALL": "C"}
    document["tools"] = [json.loads(json.dumps(COMMAND_AVAILABLE_TOOL))]
    return Catalog.from_document(document, cwd=str(bin_dir.parent), expected_tool_count=1)


def test_command_available_through_executor_returns_envelope(tmp_path: Path) -> None:
    """The handler runs through the real dispatch pipeline with the catalog PATH."""
    bin_dir = tmp_path / "bin"
    hit = make_executable(bin_dir / "tool", content=build_elf64_le())
    executor = Executor(
        build_catalog(bin_dir),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("command_available", {"name": "tool"})

    assert envelope.ok is True
    assert envelope.tool == "command_available"
    assert envelope.data["available"] is True
    assert envelope.data["path"] == str(hit)
    assert envelope.data["elf"]["class"] == "ELFCLASS64"
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.tool == "command_available"


def test_command_available_through_executor_answers_absence(tmp_path: Path) -> None:
    """A missing command is a successful envelope with ``available: false``."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executor = Executor(
        build_catalog(bin_dir),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("command_available", {"name": "tool"})

    assert envelope.ok is True
    assert envelope.data["available"] is False
    assert envelope.data["path"] is None


def test_command_available_through_executor_rejects_a_path_like_name(tmp_path: Path) -> None:
    """Structural validation refuses a name that is a path before the handler runs."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executor = Executor(
        build_catalog(bin_dir),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("command_available", {"name": "/usr/bin/env"})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert envelope.meta.errors == 0


def test_result_payload_is_bounded_and_serialisable(tmp_path: Path) -> None:
    """The result is plain JSON data with an encoded size the pipeline can audit."""
    make_executable(tmp_path / "bin" / "tool")

    result = run("tool", path_value=str(tmp_path / "bin"))

    encoded = json.dumps(result.data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert result.bytes_out == len(encoded)
    assert isinstance(result.data, Mapping)
    assert stat.S_ISREG(result.data["mode"])
