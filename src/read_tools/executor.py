"""Dispatch pipeline, in-memory audit trail, and envelope construction (plan §7.1).

Every call — successful or rejected — runs the same ordered pipeline and exits
through the single :meth:`Executor._finish` door:

1. refuse privileged execution (``geteuid() == 0`` with the policy flag set);
2. exact tool lookup in the already-loaded catalog;
3. structural validation against the tool's parameter schema;
4. default resolution (JSON Schema ``default`` is annotation-only);
5. semantic validation through the §7.2 validator chain;
6. effective-limit merge (tool limits may only lower ``limits_defaults``);
7. execute: a native handler from the registry, or the injected argv runner;
8. normalise the handler result (row 10 adds bounded argv post-processing) and,
   when ``READ_TOOLS_STRICT_RETURNS=1``, validate its ``data`` against the
   tool's declared ``returns`` schema (plan §5.2, §12.9);
9. append an audit record to the bounded in-memory ring buffer;
10. return a :class:`read_tools.envelope.Envelope`.

The executor writes nothing (plan R6): no log files, caches, temp files, or pid
files. Audit records live in a ``deque(maxlen=capacity)`` and can be observed
with :meth:`Executor.get_audit` or an optional host callback. Rejections are
audited too — they are the security-relevant events (finding B4).

Audit hygiene is part of the contract. A record carries argument *names*, the
values of ``sandboxed-path`` parameters (explicitly allowed by plan §7.1 step
9), effective limits, counters, and machine-readable refusal reasons. It never
carries environment values, file contents, query strings, deny patterns, or
symlink targets. Envelope messages stay the fixed literals from
:mod:`read_tools.envelope`; detail lives in the audit record and in the
``details`` data object.

Rows 9 and 10 split the original executor step: row 9 owns the pipeline,
registry seam, defaults, semantic checks, audit, and envelope; row 10 adds the
cooperative :class:`Deadline` handed to native handlers and the bounded
:class:`BoundedCommandRunner` behind the :class:`CommandRunner` seam (plan
§7.4, §7.5). A native handler is looked up by its logical catalog id in
:class:`read_tools.registry.HandlerRegistry`: the catalog names a capability,
the host decides whether it exists.
"""

from __future__ import annotations

import contextlib
import copy
import errno
import json
import math
import os
import re
import select
import shutil
import stat
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final, Protocol, cast

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from read_tools.catalog import Catalog, CatalogError, CatalogTool
from read_tools.envelope import (
    Envelope,
    ErrorCode,
    ErrorPayload,
    Meta,
    code_for_os_error,
)
from read_tools.policy import PathRefused, Policy
from read_tools.registry import HandlerRegistry
from read_tools.validate import (
    VALIDATOR_NAMES,
    ValidationError,
    validate_parameter,
)

__all__ = [
    "ARGV_CHUNK_BYTES",
    "ARGV_KILL_GRACE_SECONDS",
    "ARGV_STDERR_TAIL_BYTES",
    "AUDIT_CAPACITY",
    "AuditOutcome",
    "AuditRecord",
    "BoundedCommandRunner",
    "CommandRunner",
    "Deadline",
    "DispatchContext",
    "ExecutionError",
    "Executor",
    "HandlerResult",
    "build_argv",
    "merge_limits",
]

#: Default size of the in-memory audit ring buffer (plan §7.1 step 9).
AUDIT_CAPACITY: Final = 1024

#: Pipeline stages, kept as short stable strings because they are audit data.
_STAGE_PRIVILEGE = "privilege"
_STAGE_LOOKUP = "tool_lookup"
_STAGE_STRUCTURE = "structure"
_STAGE_DEFAULTS = "defaults"
_STAGE_SEMANTIC = "semantic"
_STAGE_LIMITS = "limits"
_STAGE_EXECUTE = "execute"
_STAGE_POSTPROCESS = "postprocess"
_STAGE_RETURN = "return"

#: Environment variable enabling the handler-output contract check of plan
#: §5.2. ``scripts/check.sh`` exports it for the whole verification gate; a
#: production host leaves it unset so ordinary dispatch pays nothing for it.
_STRICT_RETURNS_ENV: Final = "READ_TOOLS_STRICT_RETURNS"

#: Stages whose failure is a *rejection* (bad input) rather than an execution
#: error. Both are audited; the distinction is useful to a host.
_REJECTION_STAGES: Final[frozenset[str]] = frozenset(
    {
        _STAGE_PRIVILEGE,
        _STAGE_LOOKUP,
        _STAGE_STRUCTURE,
        _STAGE_DEFAULTS,
        _STAGE_SEMANTIC,
        _STAGE_LIMITS,
    }
)


class AuditOutcome(StrEnum):
    """The three outcomes an audit record can describe."""

    SUCCESS = "success"
    REJECTED = "rejected"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class HandlerResult:
    """What a handler (or the future argv runner) returns to the pipeline.

    A handler may return a plain mapping instead; the executor wraps it as
    ``HandlerResult(data=mapping)``. The extra fields are the counters plan
    §7.3 requires in ``meta`` — a vanished pid or unreadable directory must
    never be silently dropped (finding M23) — plus optional audit measurements.
    """

    data: Any
    truncated: bool = False
    skipped: int = 0
    errors: int = 0
    bytes_out: int | None = None
    exit_code: int | None = None

    def __post_init__(self) -> None:
        """Reject impossible counters at the boundary instead of auditing them."""
        if not isinstance(self.truncated, bool):
            raise TypeError("HandlerResult.truncated must be a bool")
        for name in ("skipped", "errors"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"HandlerResult.{name} must be an int")
            if value < 0:
                raise ValueError(f"HandlerResult.{name} must be non-negative")
        if self.bytes_out is not None:
            if isinstance(self.bytes_out, bool) or not isinstance(self.bytes_out, int):
                raise TypeError("HandlerResult.bytes_out must be an int or None")
            if self.bytes_out < 0:
                raise ValueError("HandlerResult.bytes_out must be non-negative")
        if self.exit_code is not None and (
            isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int)
        ):
            raise TypeError("HandlerResult.exit_code must be an int or None")


@dataclass(frozen=True, slots=True)
class Deadline:
    """A cooperative monotonic budget a native handler must not overrun.

    Plan §7.4: a handler checks the deadline between iterations (per directory,
    file, 64 KiB chunk, pid) and abandons work with ``E_DEADLINE_EXCEEDED``
    when it expires. The budget is measured with a monotonic clock and cannot
    be extended, reset, or paused — a handler receives a finished object.

    ``seconds is None`` means "no deadline": :attr:`expired` stays ``False``
    and :meth:`remaining` is infinite. A budget of ``0`` is already expired,
    because the schema's limits are non-negative integers.

    Residual risk (plan §7.4): a single blocking syscall cannot be
    interrupted. A hung ``statvfs``, an NSS lookup, and some ``sysfs`` reads
    can block past the deadline; the deadline bounds iteration, not I/O.
    """

    seconds: float | None = None
    started: float | None = None
    clock: Callable[[], float] = time.monotonic

    def __post_init__(self) -> None:
        """Validate the budget and capture the start time exactly once."""
        if self.clock is None or not callable(self.clock):
            raise TypeError("Deadline.clock must be callable")
        if self.seconds is not None:
            if isinstance(self.seconds, bool) or not isinstance(self.seconds, (int, float)):
                raise TypeError("Deadline.seconds must be a number or None")
            if not math.isfinite(self.seconds) or self.seconds < 0:
                raise ValueError("Deadline.seconds must be finite and non-negative")
            object.__setattr__(self, "seconds", float(self.seconds))
        if self.started is None:
            object.__setattr__(self, "started", float(self.clock()))
        elif isinstance(self.started, bool) or not isinstance(self.started, (int, float)):
            raise TypeError("Deadline.started must be a number or None")
        else:
            object.__setattr__(self, "started", float(self.started))

    @classmethod
    def from_limits(
        cls,
        limits: Mapping[str, int],
        *,
        clock: Callable[[], float] | None = None,
    ) -> Deadline:
        """Build a deadline from the merged ``deadline_seconds`` limit.

        A limit map without ``deadline_seconds`` (argv tools carry
        ``timeout_seconds`` instead) yields an unlimited deadline, so a
        handler always receives an object and never needs a ``None`` check.
        """
        raw = limits.get("deadline_seconds") if isinstance(limits, Mapping) else None
        seconds = float(raw) if isinstance(raw, int) and not isinstance(raw, bool) else None
        return cls(seconds) if clock is None else cls(seconds, clock=clock)

    def elapsed(self) -> float:
        """Return whole seconds consumed since construction (never negative)."""
        started = cast(float, self.started)
        return max(0.0, float(self.clock()) - started)

    def remaining(self) -> float:
        """Return the seconds left before expiry, or ``inf`` when unlimited."""
        if self.seconds is None:
            return math.inf
        return max(0.0, self.seconds - self.elapsed())

    @property
    def unlimited(self) -> bool:
        """Return whether this deadline never expires."""
        return self.seconds is None

    @property
    def expired(self) -> bool:
        """Return whether the budget is exhausted."""
        return self.seconds is not None and self.remaining() <= 0.0

    def check(self) -> None:
        """Raise the plan's deadline error when the budget is exhausted."""
        if self.expired:
            raise ExecutionError(
                ErrorCode.E_DEADLINE_EXCEEDED,
                reason="deadline_exceeded",
            )


@dataclass(frozen=True, slots=True)
class DispatchContext:
    """The validated inputs a native handler receives.

    ``arguments`` contains only values that passed structural and semantic
    validation, with defaults applied; a ``sandboxed-path`` value is the
    normalized absolute path the component-wise ``lstat`` walk visited (plan
    R5/T11). ``limits`` is the merged effective cap set. ``deadline`` is the
    cooperative budget of plan §7.4: a native handler checks it between
    iterations; an argv runner enforces its own wall-clock timeout and leaves
    this ``None``.
    """

    tool: str
    arguments: Mapping[str, Any]
    limits: Mapping[str, int]
    policy: Policy
    handler_id: str | None = None
    deadline: Deadline | None = None

    def __post_init__(self) -> None:
        """Detach the mutable members so a handler cannot poison the audit."""
        object.__setattr__(self, "arguments", copy.deepcopy(dict(self.arguments)))
        object.__setattr__(self, "limits", dict(self.limits))


class CommandRunner(Protocol):
    """Execution seam for ``exec.kind == "argv"`` tools.

    Row 9 defines the seam; row 10 supplies the bounded ``Popen`` reader. The
    runner receives the catalog tool (its fixed argv template, slots, env,
    cwd) and the already-validated context, so no raw model value ever reaches
    ``subprocess`` unfiltered.
    """

    def run(
        self,
        tool: CatalogTool,
        context: DispatchContext,
    ) -> HandlerResult | Mapping[str, Any]:
        """Execute ``tool`` with ``context`` and return its result."""
        ...


class ExecutionError(Exception):
    """A handler needs to fail with a specific plan error code.

    Handler rows use this to return domain failures (``E_PARSE_FAILED``,
    ``E_BINARY_MISSING``) without constructing envelopes or reaching into the
    audit buffer. ``reason``/``detail`` are auditable machine-readable data;
    neither is spliced into the fixed wire message (plan §7.3).
    """

    def __init__(
        self,
        code: ErrorCode,
        *,
        reason: str,
        detail: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        if not isinstance(code, ErrorCode):
            raise TypeError("ExecutionError.code must be an ErrorCode")
        self.code = code
        self.reason = reason
        self.detail = detail
        self.details = dict(details) if details is not None else None
        super().__init__(f"{code.value}: {reason}")


#: Size of one incremental ``os.read`` chunk from a child pipe (plan §7.5).
ARGV_CHUNK_BYTES: Final = 65536

#: How long a child gets to honour SIGTERM before SIGKILL (plan §7.5).
ARGV_KILL_GRACE_SECONDS: Final = 0.25

#: Longest child stderr tail carried in an ``E_UPSTREAM_FAILED`` payload.
#: Plan §6 requires the tail for ``service_status`` (≤512 bytes).
ARGV_STDERR_TAIL_BYTES: Final = 512

#: Fallback caps when a caller supplies a limit map without the argv keys.
_DEFAULT_ARGV_MAX_OUTPUT_BYTES: Final = 262144
_DEFAULT_ARGV_TIMEOUT_SECONDS: Final = 15.0

#: Longest single ``select`` wait, so an exited child is noticed promptly.
_SELECT_POLL_SECONDS: Final = 0.05

#: Placeholders substituted by argv slot values (``{unit}``).
_ARGV_PLACEHOLDER_RE: Final = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

#: C0/C1 control characters stripped from child output, except tab and newline.
_CONTROL_CHAR_RE: Final = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

#: A ``Popen`` factory; injectable so a test can observe the exact syscall args.
PopenFactory = Callable[..., subprocess.Popen[bytes]]


def build_argv(tool: CatalogTool, arguments: Mapping[str, Any]) -> list[str]:
    """Render ``tool.argv`` with only its named slots substituted.

    Plan §7.5 / §9 Step 11: the rendered list is byte-identical to the
    template except for ``{slot}`` values. Every substituted value already
    passed a named validator, and an unknown or unfilled placeholder is a
    wiring error (``E_INTERNAL``), never a pass-through to the child.
    """
    if not tool.argv:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_template_missing")
    values = _slot_values(tool.slots, arguments)
    rendered: list[str] = []
    for item in tool.argv:
        value = _ARGV_PLACEHOLDER_RE.sub(
            lambda match: values.get(match.group(1), match.group(0)),
            item,
        )
        if _ARGV_PLACEHOLDER_RE.search(value):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_placeholder_unresolved")
        rendered.append(value)
    return rendered


def _slot_values(
    slots: Mapping[str, Mapping[str, str]],
    arguments: Mapping[str, Any],
) -> dict[str, str]:
    """Return the string value for each named argv slot.

    ``from`` names the parameter whose validated value fills the slot. A slot
    with no source or no supplied value cannot be rendered: substituting an
    empty string would silently change the child's argv, so it is refused.
    """
    values: dict[str, str] = {}
    for name, slot in slots.items():
        source = slot.get("from") if isinstance(slot, Mapping) else None
        if not isinstance(source, str) or source not in arguments:
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_slot_missing", detail=str(name))
        value = arguments[source]
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ExecutionError(
                ErrorCode.E_INTERNAL,
                reason="argv_slot_not_scalar",
                detail=str(name),
            )
        values[name] = value if isinstance(value, str) else str(value)
    return values


class BoundedCommandRunner:
    """The plan §7.5 argv executor: bounded output, bounded time, no shell.

    The child is started with ``shell=False``, ``stdin=DEVNULL``,
    ``stdout``/``stderr`` pipes, ``cwd="/"`` (or the directory resolved from
    the tool's ``exec.cwd_slot``), an explicit environment,
    ``start_new_session=True`` and ``close_fds=True``. Output is read
    incrementally in 64 KiB chunks with :func:`os.read`, never buffered by
    :func:`subprocess.run`/``capture_output`` (finding B5). The child is
    SIGTERMed the moment ``max_output_bytes`` is exceeded and SIGKILLed after a
    short grace period if it ignores that signal.

    Everything the runner needs is already validated: ``tool`` is the loaded
    catalog entry (fixed argv template, slots, env), ``context.arguments`` holds
    validator outputs only, and ``context.limits`` is the effective merged cap
    set. The runner itself re-checks the two caps it enforces, so a limit map
    mutated after validation cannot widen them.
    """

    __slots__ = (
        "_base_env",
        "_chunk_size",
        "_clock",
        "_default_max_output_bytes",
        "_default_timeout_seconds",
        "_kill_grace_seconds",
        "_popen",
        "_which",
    )

    def __init__(
        self,
        *,
        popen: PopenFactory | None = None,
        clock: Callable[[], float] | None = None,
        which: Callable[..., str | None] | None = None,
        base_env: Mapping[str, str] | None = None,
        chunk_size: int = ARGV_CHUNK_BYTES,
        kill_grace_seconds: float = ARGV_KILL_GRACE_SECONDS,
        default_max_output_bytes: int = _DEFAULT_ARGV_MAX_OUTPUT_BYTES,
        default_timeout_seconds: float = _DEFAULT_ARGV_TIMEOUT_SECONDS,
    ) -> None:
        """Bind the seams a test (or a host) may replace; validate the rest."""
        if popen is not None and not callable(popen):
            raise TypeError("popen must be callable or None")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None")
        if which is not None and not callable(which):
            raise TypeError("which must be callable or None")
        if base_env is not None and not isinstance(base_env, Mapping):
            raise TypeError("base_env must be a mapping or None")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int):
            raise TypeError("chunk_size must be an int")
        if chunk_size < 1:
            raise ValueError("chunk_size must be at least 1")
        if isinstance(kill_grace_seconds, bool) or not isinstance(kill_grace_seconds, (int, float)):
            raise TypeError("kill_grace_seconds must be a number")
        if not math.isfinite(kill_grace_seconds) or kill_grace_seconds < 0:
            raise ValueError("kill_grace_seconds must be finite and non-negative")
        for name, value in (
            ("default_max_output_bytes", default_max_output_bytes),
            ("default_timeout_seconds", default_timeout_seconds),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError(f"{name} must be a number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and positive")
        self._popen = popen if popen is not None else subprocess.Popen
        self._clock = clock if clock is not None else time.monotonic
        self._which = which if which is not None else shutil.which
        self._base_env = dict(base_env) if base_env is not None else {}
        self._chunk_size = chunk_size
        self._kill_grace_seconds = float(kill_grace_seconds)
        self._default_max_output_bytes = int(default_max_output_bytes)
        self._default_timeout_seconds = float(default_timeout_seconds)

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        """Run one argv tool and return its bounded, sanitised output.

        ``data`` is ``{"stdout": str, "stderr": str}``; parsing belongs to the
        tool-specific layer. Failures use the plan's closed codes:
        ``E_BINARY_MISSING``, ``E_TIMEOUT``, ``E_UPSTREAM_FAILED``, and
        ``E_INTERNAL`` for an invalid template.
        """
        argv = build_argv(tool, context.arguments)
        env = {**self._base_env, **dict(tool.env)}
        executable = self._resolve_binary(tool.binary, env)
        max_output_bytes = _positive_int_limit(
            context.limits,
            "max_output_bytes",
            self._default_max_output_bytes,
        )
        timeout_seconds = _positive_seconds_limit(
            context.limits,
            "timeout_seconds",
            self._default_timeout_seconds,
        )
        deadline = Deadline(timeout_seconds, clock=self._clock)
        if deadline.expired:
            raise ExecutionError(ErrorCode.E_TIMEOUT, reason="timeout")
        cwd = self._resolve_cwd(tool, context)

        try:
            process = self._popen(
                argv,
                executable=executable,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=env,
                start_new_session=True,
                close_fds=True,
                bufsize=0,
            )
        except FileNotFoundError:
            raise ExecutionError(ErrorCode.E_BINARY_MISSING, reason="binary_unavailable") from None
        except PermissionError:
            raise ExecutionError(
                ErrorCode.E_PERMISSION_DENIED,
                reason="binary_not_executable",
            ) from None

        stdout, stderr, bytes_out, truncated, exit_code = self._collect(
            process,
            max_output_bytes=max_output_bytes,
            deadline=deadline,
        )
        if exit_code != 0 and not truncated:
            details: dict[str, Any] = {"exit_code": exit_code}
            tail = _stderr_tail(stderr)
            if tail:
                details["stderr_tail"] = tail
            raise ExecutionError(
                ErrorCode.E_UPSTREAM_FAILED,
                reason="nonzero_exit",
                details=details,
            )
        return HandlerResult(
            data={"stdout": stdout, "stderr": stderr},
            truncated=truncated,
            bytes_out=bytes_out,
            exit_code=exit_code,
        )

    def _resolve_cwd(self, tool: CatalogTool, context: DispatchContext) -> str:
        """Return the child working directory for ``tool``.

        Plan v1.1 section 3.1: a tool without ``exec.cwd_slot`` keeps the
        fixed ``/`` of v1. A tool that declares one takes the directory from
        the named parameter — already validated once by the dispatch pipeline —
        and the runner *re-walks* it with the path policy here, so a tool
        runner bug or a mutated context cannot widen what the child sees. A
        value that is not a directory is refused; ``validate_path`` only
        requires the intermediate components to be directories.
        """
        slot = tool.cwd_slot
        if slot is None:
            return "/"
        value = context.arguments.get(slot)
        if not isinstance(value, str) or not value:
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="cwd_slot_missing", detail=slot)

        resolved = context.policy.validate_path(value)
        try:
            info = os.lstat(resolved)
        except OSError as exc:
            raise ExecutionError(
                code_for_os_error(exc),
                reason="cwd_unreadable",
                detail=slot,
            ) from exc
        if not stat.S_ISDIR(info.st_mode):
            raise ExecutionError(ErrorCode.E_NOT_A_DIRECTORY, reason="cwd_not_directory")
        return resolved

    def _resolve_binary(self, binary: str | None, env: Mapping[str, str]) -> str:
        """Resolve the catalog's bare binary name to an absolute path.

        Resolution happens in Python so a missing program is
        ``E_BINARY_MISSING`` rather than a ``FileNotFoundError`` mapping to
        ``E_NOT_FOUND``. ``argv[0]`` stays byte-identical to the template:
        the resolved path travels as ``Popen(executable=...)``.
        """
        if not isinstance(binary, str) or not binary:
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_binary_missing")
        search_path = env.get("PATH", os.defpath)
        found = self._which(binary, path=search_path)
        if not isinstance(found, str) or not found:
            raise ExecutionError(
                ErrorCode.E_BINARY_MISSING,
                reason="binary_not_found",
                details={"binary": binary},
            )
        return found

    def _collect(
        self,
        process: subprocess.Popen[bytes],
        *,
        max_output_bytes: int,
        deadline: Deadline,
    ) -> tuple[str, str, int, bool, int]:
        """Read both pipes incrementally until EOF, the cap, or the timeout."""
        stdout = bytearray()
        stderr = bytearray()
        total = 0
        truncated = False
        stdout_fd: int | None = None
        open_fds: dict[int, int] = {}
        if process.stdout is not None:
            stdout_fd = process.stdout.fileno()
            open_fds[stdout_fd] = stdout_fd
        if process.stderr is not None:
            stderr_fd = process.stderr.fileno()
            open_fds[stderr_fd] = stderr_fd
        try:
            for fd in open_fds:
                os.set_blocking(fd, False)
            while open_fds and not truncated:
                wait = min(deadline.remaining(), _SELECT_POLL_SECONDS)
                if wait <= 0.0:
                    self._terminate(process)
                    raise ExecutionError(ErrorCode.E_TIMEOUT, reason="timeout")
                readable, _, _ = select.select(list(open_fds), [], [], wait)
                if not readable:
                    if process.poll() is not None:
                        break
                    continue
                for fd in readable:
                    try:
                        chunk = os.read(fd, self._chunk_size)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        del open_fds[fd]
                        continue
                    room = max_output_bytes - total
                    if len(chunk) > room:
                        chunk = chunk[:room]
                        truncated = True
                    buffer = stdout if fd == stdout_fd else stderr
                    buffer += chunk
                    total += len(chunk)
                    if truncated:
                        break
            if truncated:
                self._terminate(process)
            exit_code = self._wait(process, deadline)
        finally:
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
        return (
            _sanitise_output(bytes(stdout)),
            _sanitise_output(bytes(stderr)),
            total,
            truncated,
            exit_code,
        )

    def _wait(self, process: subprocess.Popen[bytes], deadline: Deadline) -> int:
        """Reap the child, converting a timeout into ``E_TIMEOUT``."""
        wait_for = deadline.remaining()
        if deadline.unlimited:
            wait_for = self._default_timeout_seconds
        if wait_for <= 0.0:
            self._terminate(process)
            raise ExecutionError(ErrorCode.E_TIMEOUT, reason="timeout")
        try:
            return int(process.wait(timeout=max(wait_for, _SELECT_POLL_SECONDS)))
        except subprocess.TimeoutExpired:
            self._terminate(process)
            raise ExecutionError(ErrorCode.E_TIMEOUT, reason="timeout") from None

    def _terminate(self, process: subprocess.Popen[bytes]) -> None:
        """SIGTERM the child, then SIGKILL it after the grace period."""
        if process.poll() is not None:
            return
        with contextlib.suppress(OSError):
            process.terminate()
        try:
            process.wait(timeout=self._kill_grace_seconds)
            return
        except subprocess.TimeoutExpired:
            pass
        with contextlib.suppress(OSError):
            process.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            process.wait(timeout=self._kill_grace_seconds)


def _sanitise_output(raw: bytes) -> str:
    """Decode child output lossily and strip control characters (§7.1 step 8)."""
    return _CONTROL_CHAR_RE.sub("", raw.decode("utf-8", errors="replace"))


def _stderr_tail(text: str) -> str:
    """Return the last :data:`ARGV_STDERR_TAIL_BYTES` of sanitised stderr.

    ``text`` already passed :func:`_sanitise_output`, so it carries no control
    characters. Slicing the UTF-8 encoding bounds the *byte* length (plan §6);
    ``errors="ignore"`` drops a code point cut in half at the boundary.
    """
    encoded = text.encode("utf-8", errors="replace")
    return encoded[-ARGV_STDERR_TAIL_BYTES:].decode("utf-8", errors="ignore")


def _positive_int_limit(
    limits: Mapping[str, int],
    key: str,
    fallback: int,
) -> int:
    """Return a positive integer limit, or the runner's fallback when absent."""
    value = limits.get(key)
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="invalid_limit", detail=key)
    return value


def _positive_seconds_limit(
    limits: Mapping[str, int],
    key: str,
    fallback: float,
) -> float:
    """Return a positive wall-clock limit in seconds, or the runner fallback."""
    value = limits.get(key)
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="invalid_limit", detail=key)
    if not math.isfinite(value) or value <= 0:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="invalid_limit", detail=key)
    return float(value)


class _Rejection(Exception):
    """Internal control flow: one pipeline refusal with its audit diagnostics."""

    def __init__(
        self,
        code: ErrorCode,
        *,
        stage: str,
        validator: str,
        reason: str,
        detail: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.stage = stage
        self.validator = validator
        self.reason = reason
        self.detail = detail
        self.details = dict(details) if details is not None else None
        super().__init__(f"{stage}:{validator}:{reason}")

    @property
    def outcome(self) -> AuditOutcome:
        """Return ``rejected`` for validation refusals, ``error`` otherwise."""
        if self.stage in _REJECTION_STAGES:
            return AuditOutcome.REJECTED
        return AuditOutcome.ERROR


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One in-memory audit entry (plan §7.1 step 9).

    ``timestamp`` is a start-of-call :func:`time.monotonic` reading, so records
    are comparable without a wall clock. ``validator`` names the rule that
    rejected the call (``sandboxed-path``, ``structural``, ``privilege`` …);
    ``reason`` is its machine-readable category. ``paths`` is the only place an
    argument *value* is retained, and only for ``sandboxed-path`` parameters.

    There is deliberately no field for environment values, file contents, query
    strings, deny patterns, or symlink targets.
    """

    call_id: int
    timestamp: float
    tool: str
    outcome: AuditOutcome
    stage: str
    error_code: ErrorCode | None = None
    validator: str | None = None
    reason: str | None = None
    detail: str | None = None
    effective_limits: Mapping[str, int] = field(default_factory=dict)
    duration_ms: int = 0
    exit_code: int | None = None
    bytes_out: int | None = None
    skipped: int = 0
    errors: int = 0
    argument_names: tuple[str, ...] = ()
    paths: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Freeze the mutable members and check the counter invariants."""
        object.__setattr__(self, "effective_limits", dict(self.effective_limits))
        object.__setattr__(self, "argument_names", tuple(self.argument_names))
        object.__setattr__(self, "paths", dict(self.paths))
        for name in ("call_id", "duration_ms", "skipped", "errors"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"audit.{name} must be an int")
            if value < 0:
                raise ValueError(f"audit.{name} must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready audit projection used by hosts and ``--explain``."""
        return {
            "call_id": self.call_id,
            "timestamp": self.timestamp,
            "tool": self.tool,
            "outcome": str(self.outcome),
            "stage": self.stage,
            "error_code": None if self.error_code is None else str(self.error_code),
            "validator": self.validator,
            "reason": self.reason,
            "detail": self.detail,
            "effective_limits": dict(self.effective_limits),
            "duration_ms": self.duration_ms,
            "exit_code": self.exit_code,
            "bytes_out": self.bytes_out,
            "skipped": self.skipped,
            "errors": self.errors,
            "argument_names": list(self.argument_names),
            "paths": dict(self.paths),
        }


@dataclass(slots=True)
class _CallState:
    """Mutable per-call bookkeeping for the single ``_finish`` door."""

    supplied_arguments: Mapping[str, Any]
    tool: str = ""
    catalog_tool: CatalogTool | None = None
    arguments: Mapping[str, Any] | None = None
    limits: Mapping[str, int] = field(default_factory=dict)
    stage: str = _STAGE_PRIVILEGE
    validator: str = "privilege"


def merge_limits(
    defaults: Mapping[str, int],
    overrides: Mapping[str, int],
) -> dict[str, int]:
    """Merge tool ``limits`` over ``limits_defaults``, taking ``min`` per key.

    Plan §7.1 step 6 / §5.4: a per-tool limit may only *lower* a default. The
    catalog loader already refuses a higher value, but taking ``min`` here means
    a catalog mutated after load still cannot widen a cap. Keys present only in
    ``overrides`` are carried through (the schema restricts the key set).
    """
    merged: dict[str, int] = {}
    for key, value in defaults.items():
        if isinstance(key, str) and _is_int(value):
            merged[key] = value
    for key, value in overrides.items():
        if not isinstance(key, str) or not _is_int(value):
            continue
        default = merged.get(key)
        merged[key] = value if default is None else min(value, default)
    return merged


class Executor:
    """Reference dispatch pipeline over one already-loaded :class:`Catalog`.

    The catalog is never re-read mid-call, so a catalog swap cannot race a
    dispatch (plan §7.1). Reloading is an explicit host action that constructs
    a new :class:`Executor` around a new catalog.
    """

    __slots__ = (
        "_audit",
        "_audit_callback",
        "_audit_capacity",
        "_call_counter",
        "_clock",
        "_command_runner",
        "_geteuid",
        "_lock",
        "_registry",
        "catalog",
    )

    def __init__(
        self,
        catalog: Catalog,
        registry: HandlerRegistry | None = None,
        *,
        command_runner: CommandRunner | None = None,
        audit_capacity: int = AUDIT_CAPACITY,
        audit_callback: Callable[[AuditRecord], None] | None = None,
        clock: Callable[[], float] | None = None,
        geteuid: Callable[[], int] | None = None,
    ) -> None:
        """Create an executor around ``catalog`` and a handler registry."""
        if isinstance(audit_capacity, bool) or not isinstance(audit_capacity, int):
            raise TypeError("audit_capacity must be an int")
        if audit_capacity < 1:
            raise ValueError("audit_capacity must be at least 1")
        if audit_callback is not None and not callable(audit_callback):
            raise TypeError("audit_callback must be callable or None")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None")
        if geteuid is not None and not callable(geteuid):
            raise TypeError("geteuid must be callable or None")
        if command_runner is not None and not callable(getattr(command_runner, "run", None)):
            raise TypeError("command_runner must provide a callable run()")

        self.catalog = catalog
        self._registry = registry if registry is not None else HandlerRegistry()
        self._command_runner = command_runner
        self._audit: deque[AuditRecord] = deque(maxlen=audit_capacity)
        self._audit_capacity = audit_capacity
        self._audit_callback = audit_callback
        self._clock = clock if clock is not None else time.monotonic
        self._geteuid = geteuid
        self._lock = threading.RLock()
        self._call_counter = 0

    @property
    def registry(self) -> HandlerRegistry:
        """Return the handler registry this executor dispatches through."""
        return self._registry

    @property
    def audit_capacity(self) -> int:
        """Return the fixed size of the audit ring buffer."""
        return self._audit_capacity

    def get_audit(self) -> tuple[AuditRecord, ...]:
        """Return a snapshot of the audit ring buffer, oldest first.

        The tuple is a copy: a host cannot mutate the executor's records, and
        records falling out of the bounded buffer stay gone (plan R6).
        """
        with self._lock:
            return tuple(self._audit)

    def clear_audit(self) -> None:
        """Drop every buffered record without resetting the call counter."""
        with self._lock:
            self._audit.clear()

    def dispatch(self, name: str, arguments: Mapping[str, Any] | None = None) -> Envelope:
        """Run one tool call through the plan §7.1 pipeline.

        ``arguments`` is the model-supplied argument object. Every failure —
        unknown tool, unknown key, refused path, missing handler, handler
        exception — returns an :class:`Envelope` and appends exactly one audit
        record. This method never raises for ordinary tool failures.
        """
        call_id, started = self._begin_call()
        tool_name = name if isinstance(name, str) and name else "<invalid>"
        supplied: Mapping[str, Any] = arguments if isinstance(arguments, Mapping) else {}
        state = _CallState(
            supplied_arguments=supplied,
            tool=tool_name,
            limits=dict(self.catalog.limits_defaults),
        )

        try:
            result = self._run_pipeline(name, arguments, state)
        except _Rejection as rejection:
            return self._finish(call_id, started, state, rejection=rejection)
        except ExecutionError as exc:
            rejection = _Rejection(
                exc.code,
                stage=_STAGE_EXECUTE,
                validator="handler",
                reason=exc.reason,
                detail=exc.detail,
                details=exc.details,
            )
            return self._finish(call_id, started, state, rejection=rejection)
        except ValidationError as exc:
            rejection = _Rejection(
                exc.code,
                stage=_STAGE_SEMANTIC,
                validator=exc.validator,
                reason=exc.reason,
                detail=exc.detail,
                details={"argument": exc.parameter, "validator": exc.validator},
            )
            return self._finish(call_id, started, state, rejection=rejection)
        except PathRefused as exc:
            rejection = _Rejection(
                ErrorCode.E_PATH_REFUSED,
                stage=_STAGE_SEMANTIC,
                validator="sandboxed-path",
                reason=exc.reason.value,
                detail=exc.detail,
            )
            return self._finish(call_id, started, state, rejection=rejection)
        except CatalogError as exc:
            rejection = _Rejection(
                exc.code,
                stage=_STAGE_EXECUTE,
                validator="catalog",
                reason=exc.reason,
                detail=exc.detail,
                details=exc.to_payload().details,
            )
            return self._finish(call_id, started, state, rejection=rejection)
        except OSError as exc:
            code = code_for_os_error(exc)
            rejection = _Rejection(
                code,
                stage=_STAGE_EXECUTE,
                validator="handler",
                reason=_errno_reason(exc),
            )
            return self._finish(call_id, started, state, rejection=rejection)
        except Exception as exc:
            # A handler may only fail through a plan code. Anything else is a
            # bug and becomes E_INTERNAL; the audit keeps the class name, never
            # ``str(exc)``, which could echo file content or a path.
            rejection = _Rejection(
                ErrorCode.E_INTERNAL,
                stage=_STAGE_EXECUTE,
                validator="handler",
                reason=type(exc).__name__,
            )
            return self._finish(call_id, started, state, rejection=rejection)

        return self._finish(call_id, started, state, result=result)

    def call(self, name: str, arguments: Mapping[str, Any] | None = None) -> Envelope:
        """Alias for :meth:`dispatch`, matching the plan's "call" vocabulary."""
        return self.dispatch(name, arguments)

    # ------------------------------------------------------------------
    # Pipeline
    # ------------------------------------------------------------------

    def _run_pipeline(
        self,
        name: object,
        arguments: object,
        state: _CallState,
    ) -> HandlerResult:
        """Execute pipeline steps 1-8 and return the normalised handler result."""
        state.stage = _STAGE_PRIVILEGE
        state.validator = "privilege"
        geteuid = self._geteuid if self._geteuid is not None else os.geteuid
        if self.catalog.deny_when_running_as_root and geteuid() == 0:
            raise _Rejection(
                ErrorCode.E_PRIVILEGED,
                stage=state.stage,
                validator=state.validator,
                reason="euid_is_root",
            )

        state.stage = _STAGE_LOOKUP
        state.validator = "tool-lookup"
        tool = self.catalog.tool(name) if isinstance(name, str) else None
        if tool is None:
            raise _Rejection(
                ErrorCode.E_UNKNOWN_TOOL,
                stage=state.stage,
                validator=state.validator,
                reason="unknown_tool",
            )
        state.tool = tool.name
        state.catalog_tool = tool
        state.limits = merge_limits(self.catalog.limits_defaults, tool.limits)

        state.stage = _STAGE_STRUCTURE
        state.validator = "structural"
        validated = _validate_structure(tool, arguments)

        state.stage = _STAGE_DEFAULTS
        state.validator = "defaults"
        resolved = _apply_defaults(validated, tool.parameters)
        state.arguments = resolved

        state.stage = _STAGE_SEMANTIC
        _validate_semantics(
            tool,
            resolved,
            limits=state.limits,
            policy=self.catalog.policy,
            denied_env_patterns=self.catalog.denied_env_patterns,
            state=state,
        )

        state.stage = _STAGE_LIMITS
        state.validator = "limits"
        # The merge itself is deterministic and cannot fail for a loaded
        # catalog; re-checking keeps a post-load mutation from widening a cap.
        if any(
            key in tool.limits
            and key in self.catalog.limits_defaults
            and tool.limits[key] > self.catalog.limits_defaults[key]
            for key in tool.limits
        ):
            raise _Rejection(
                ErrorCode.E_INVALID_CATALOG,
                stage=state.stage,
                validator=state.validator,
                reason="limit_exceeds_default",
            )

        state.stage = _STAGE_EXECUTE
        state.validator = "handler"
        raw = self._execute(tool, resolved, state.limits)

        state.stage = _STAGE_POSTPROCESS
        state.validator = "postprocess"
        result = _normalise_result(raw)
        _enforce_returns_contract(tool, result.data)
        return result

    def _execute(
        self,
        tool: CatalogTool,
        arguments: Mapping[str, Any],
        limits: Mapping[str, int],
    ) -> HandlerResult | Mapping[str, Any]:
        """Dispatch to a native handler or the injected argv runner (step 7)."""
        context = DispatchContext(
            tool=tool.name,
            arguments=arguments,
            limits=limits,
            policy=self.catalog.policy,
            handler_id=tool.handler,
            # Native handlers get a cooperative budget (§7.4). The argv runner
            # enforces its own wall-clock timeout from ``timeout_seconds``.
            deadline=Deadline.from_limits(limits) if tool.exec_kind != "argv" else None,
        )
        if tool.exec_kind == "argv":
            if self._command_runner is None:
                raise ExecutionError(
                    ErrorCode.E_INTERNAL,
                    reason="command_runner_unavailable",
                )
            return self._command_runner.run(tool, context)

        handler_id = tool.handler
        if not handler_id:
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="handler_id_missing")
        handler = self._registry.get(handler_id)
        if handler is None:
            raise ExecutionError(
                ErrorCode.E_INTERNAL,
                reason="handler_not_registered",
                detail=handler_id,
            )
        return handler(context)

    # ------------------------------------------------------------------
    # The single exit
    # ------------------------------------------------------------------

    def _begin_call(self) -> tuple[int, float]:
        """Allocate a call id and a monotonic start timestamp atomically."""
        with self._lock:
            self._call_counter += 1
            call_id = self._call_counter
        return call_id, self._clock()

    def _finish(
        self,
        call_id: int,
        started: float,
        state: _CallState,
        *,
        result: HandlerResult | None = None,
        rejection: _Rejection | None = None,
    ) -> Envelope:
        """Build the envelope, append the audit record, and return the envelope."""
        if rejection is not None and result is not None:
            raise ValueError("a call cannot both succeed and be rejected")
        if rejection is None and result is None:
            raise ValueError("a call must have a result or a rejection")

        duration_ms = _duration_ms(self._clock() - started)
        arguments = state.arguments if state.arguments is not None else state.supplied_arguments
        argument_names = tuple(key for key in arguments if isinstance(key, str))
        paths = _path_values(state.catalog_tool, arguments)

        if result is not None:
            audit = AuditRecord(
                call_id=call_id,
                timestamp=started,
                tool=state.tool,
                outcome=AuditOutcome.SUCCESS,
                stage=_STAGE_RETURN,
                effective_limits=state.limits,
                duration_ms=duration_ms,
                exit_code=result.exit_code,
                bytes_out=(
                    result.bytes_out if result.bytes_out is not None else _payload_size(result.data)
                ),
                skipped=result.skipped,
                errors=result.errors,
                argument_names=argument_names,
                paths=paths,
            )
            meta = Meta(
                truncated=result.truncated,
                duration_ms=duration_ms,
                limits_applied=state.limits,
                skipped=result.skipped,
                errors=result.errors,
            )
            envelope = Envelope.success(state.tool, result.data, meta)
        else:
            assert rejection is not None
            payload = ErrorPayload.for_code(rejection.code, rejection.details)
            audit = AuditRecord(
                call_id=call_id,
                timestamp=started,
                tool=state.tool,
                outcome=rejection.outcome,
                stage=rejection.stage,
                error_code=rejection.code,
                validator=rejection.validator,
                reason=rejection.reason,
                detail=rejection.detail,
                effective_limits=state.limits,
                duration_ms=duration_ms,
                argument_names=argument_names,
                paths=paths,
            )
            meta = Meta(duration_ms=duration_ms, limits_applied=state.limits)
            envelope = Envelope.failure(state.tool, payload, meta)

        self._append_audit(audit)
        return envelope

    def _append_audit(self, record: AuditRecord) -> None:
        """Append ``record`` to the ring buffer and notify the optional callback."""
        with self._lock:
            self._audit.append(record)
            callback = self._audit_callback
        if callback is None:
            return
        with contextlib.suppress(Exception):
            callback(record)


# ---------------------------------------------------------------------------
# Structural validation (step 3)
# ---------------------------------------------------------------------------


def _validate_structure(tool: CatalogTool, arguments: object) -> dict[str, Any]:
    """Validate shape, unknown keys, required keys, and validator names.

    Returns a shallow copy of the argument object. JSON Schema is used for the
    keyword checks the catalog publishes (type, range, enum, pattern, lengths);
    object-level unknown/required keys are checked here so the offending key is
    exact and deterministic, including in nested objects.
    """
    if not isinstance(arguments, Mapping):
        raise _structure_rejection("arguments_not_object")
    for key in arguments:
        if not isinstance(key, str):
            raise _structure_rejection("argument_name_not_string")

    _check_object_constraints(arguments, tool.parameters, "")
    _check_implemented_validators(tool.parameters)

    try:
        Draft202012Validator.check_schema(tool.parameters)
        validator = Draft202012Validator(tool.parameters)
        errors = sorted(
            validator.iter_errors(dict(arguments)),
            key=lambda error: (
                tuple(str(part) for part in error.absolute_path),
                str(error.validator or ""),
            ),
        )
    except SchemaError:
        raise _Rejection(
            ErrorCode.E_INTERNAL,
            stage=_STAGE_STRUCTURE,
            validator="structural",
            reason="invalid_parameter_schema",
        ) from None

    if not errors:
        return dict(arguments)

    error = errors[0]
    argument = _error_argument(error)
    reason = str(error.validator or "schema")
    raise _Rejection(
        ErrorCode.E_INVALID_ARGUMENT,
        stage=_STAGE_STRUCTURE,
        validator="structural",
        reason=reason,
        details={"argument": argument, "reason": reason},
    )


def _check_object_constraints(
    value: object,
    schema: Mapping[str, Any],
    prefix: str,
) -> None:
    """Reject unknown/missing keys recursively so the audit names the key."""
    if not isinstance(value, Mapping):
        return
    properties = _properties(schema)
    additional = schema.get("additionalProperties")
    if additional is False:
        for key in value:
            if key not in properties:
                raise _structure_rejection("unknown_key", _join(prefix, str(key)))
    required = schema.get("required")
    if isinstance(required, list):
        for name in required:
            if isinstance(name, str) and name not in value:
                raise _structure_rejection("missing_required", _join(prefix, name))
    for name, subschema in properties.items():
        if name in value:
            _check_object_constraints(value[name], subschema, _join(prefix, name))
    if isinstance(additional, Mapping):
        for key, item in value.items():
            if key not in properties:
                _check_object_constraints(item, additional, _join(prefix, str(key)))


def _check_implemented_validators(schema: Mapping[str, Any]) -> None:
    """Refuse any ``x-validator`` this host does not implement (plan §7.1 step 3)."""
    for path, subschema in _walk_schema(schema, ""):
        validator = subschema.get("x-validator")
        if isinstance(validator, str) and validator not in VALIDATOR_NAMES:
            raise _Rejection(
                ErrorCode.E_INVALID_ARGUMENT,
                stage=_STAGE_STRUCTURE,
                validator="structural",
                reason="unimplemented_validator",
                details={"argument": path or None, "validator": validator},
            )


def _error_argument(error: Any) -> str | None:
    """Return the dotted argument path for a ``jsonschema`` error, if any."""
    parts = [str(part) for part in error.absolute_path]
    if parts:
        return ".".join(parts)
    if error.validator == "required" and isinstance(error.instance, Mapping):
        wanted = error.validator_value
        if isinstance(wanted, list):
            missing = sorted(
                name for name in wanted if isinstance(name, str) and name not in error.instance
            )
            if missing:
                return missing[0]
    return None


def _structure_rejection(reason: str, argument: str | None = None) -> _Rejection:
    """Build a structural ``E_INVALID_ARGUMENT`` rejection with audit details."""
    details: dict[str, Any] = {"reason": reason}
    if argument is not None:
        details["argument"] = argument
    return _Rejection(
        ErrorCode.E_INVALID_ARGUMENT,
        stage=_STAGE_STRUCTURE,
        validator="structural",
        reason=reason,
        details=details,
    )


# ---------------------------------------------------------------------------
# Default resolution (step 4)
# ---------------------------------------------------------------------------


def _apply_defaults(value: object, schema: Mapping[str, Any]) -> Any:
    """Recursively apply JSON Schema ``default`` values to absent properties.

    The loader already proved every default satisfies its own constraints, so
    this only fills gaps; it never overrides a supplied value and never mutates
    the caller's argument object.
    """
    if isinstance(value, Mapping):
        result: dict[Any, Any] = {key: copy.deepcopy(item) for key, item in value.items()}
        properties = _properties(schema)
        for name, subschema in properties.items():
            if name not in result and "default" in subschema:
                result[name] = copy.deepcopy(subschema["default"])
            if name in result:
                result[name] = _apply_defaults(result[name], subschema)
        additional = schema.get("additionalProperties")
        if isinstance(additional, Mapping):
            for key in tuple(result):
                if key not in properties:
                    result[key] = _apply_defaults(result[key], additional)
        return result
    if isinstance(value, list):
        items = schema.get("items")
        if isinstance(items, Mapping):
            return [_apply_defaults(item, items) for item in value]
    return copy.deepcopy(value)


# ---------------------------------------------------------------------------
# Semantic validation (step 5)
# ---------------------------------------------------------------------------


def _validate_semantics(
    tool: CatalogTool,
    arguments: dict[str, Any],
    *,
    limits: Mapping[str, int],
    policy: Policy,
    denied_env_patterns: Iterable[str],
    state: _CallState,
) -> None:
    """Run the §7.2 validator chain over every supplied parameter.

    The returned value replaces the argument in place. For ``sandboxed-path``
    that is the normalized, component-checked absolute path a handler may open;
    for every other validator the value is byte-identical to the input.
    """
    _validate_object(tool.parameters, arguments, "", limits, policy, denied_env_patterns, state)


def _validate_object(
    schema: Mapping[str, Any],
    value: dict[str, Any],
    prefix: str,
    limits: Mapping[str, int],
    policy: Policy,
    denied_env_patterns: Iterable[str],
    state: _CallState,
) -> None:
    """Validate one object's named parameters and descend into nested objects."""
    properties = _properties(schema)
    for name, subschema in properties.items():
        if name not in value:
            continue
        path = _join(prefix, name)
        validator = subschema.get("x-validator")
        if isinstance(validator, str):
            state.stage = _STAGE_SEMANTIC
            state.validator = validator
            try:
                value[name] = validate_parameter(
                    path,
                    value[name],
                    validator=validator,
                    policy=policy,
                    denied_env_patterns=denied_env_patterns,
                    minimum=_schema_int(subschema, "minimum"),
                    maximum=_schema_int(subschema, "maximum"),
                    caps=_caps_for(name, limits),
                    enum=_schema_enum(subschema),
                )
            except ValidationError as exc:
                raise _Rejection(
                    exc.code,
                    stage=state.stage,
                    validator=exc.validator,
                    reason=exc.reason,
                    detail=exc.detail,
                    details={"argument": exc.parameter, "validator": exc.validator},
                ) from None
        elif isinstance(value[name], Mapping):
            nested = dict(value[name])
            _validate_object(
                subschema,
                nested,
                path,
                limits,
                policy,
                denied_env_patterns,
                state,
            )
            value[name] = nested
        elif isinstance(value[name], list):
            items = subschema.get("items")
            if isinstance(items, Mapping):
                value[name] = [
                    _validate_array_item(
                        item,
                        items,
                        f"{path}[{index}]",
                        limits,
                        policy,
                        denied_env_patterns,
                        state,
                    )
                    for index, item in enumerate(value[name])
                ]


def _validate_array_item(
    item: object,
    schema: Mapping[str, Any],
    path: str,
    limits: Mapping[str, int],
    policy: Policy,
    denied_env_patterns: Iterable[str],
    state: _CallState,
) -> object:
    """Validate one array item; object items recurse, scalar items pass through."""
    if isinstance(item, Mapping):
        materialised = dict(item)
        _validate_object(
            schema,
            materialised,
            path,
            limits,
            policy,
            denied_env_patterns,
            state,
        )
        return materialised
    return item


def _caps_for(parameter: str, limits: Mapping[str, int]) -> tuple[int, ...]:
    """Return effective-limit caps that apply to an integer parameter by name.

    The plan's §5.4 limit keys and the §6 tool parameters share vocabulary for
    ``max_depth``, ``max_matches``, ``max_visited``, ``deadline_seconds`` and
    ``timeout_seconds``; those exact names are intersected here. Result-shape
    limits (``max_entries``/``max_lines``) are enforced by the handlers that
    materialise those shapes, because one ``limit`` parameter means different
    things to different tools.
    """
    cap = limits.get(parameter)
    return () if cap is None else (cap,)


# ---------------------------------------------------------------------------
# Result normalisation (row 9's part of step 8)
# ---------------------------------------------------------------------------


def _normalise_result(raw: object) -> HandlerResult:
    """Wrap a raw handler mapping as :class:`HandlerResult`, or reject it."""
    if isinstance(raw, HandlerResult):
        return raw
    if isinstance(raw, Mapping):
        return HandlerResult(data=raw)
    raise _Rejection(
        ErrorCode.E_INTERNAL,
        stage=_STAGE_POSTPROCESS,
        validator="postprocess",
        reason="handler_result_not_mapping",
    )


def _strict_returns_enabled() -> bool:
    """Return whether ``READ_TOOLS_STRICT_RETURNS`` is exactly ``"1"``.

    The plan names ``=1`` as the switch, so ``true``, an empty value and any
    other spelling leave the check off. Reading the environment at dispatch
    time (never at import time) keeps the gate a property of the process that
    runs the test suite, not of a daemon that imported the module earlier.
    """
    return os.environ.get(_STRICT_RETURNS_ENV) == "1"


def _enforce_returns_contract(tool: CatalogTool, data: Any) -> None:
    """Validate handler output against the catalog's declared ``returns``.

    Plan §5.2: ``returns`` is a contract, not decoration. Production dispatch
    does not pay for the check; the test suite and ``scripts/check.sh`` set
    :data:`_STRICT_RETURNS_ENV` so every handler's payload is validated against
    the schema the catalog publishes (acceptance criterion 9).

    A violation is a *host wiring bug*, not a caller error, so it becomes
    ``E_INTERNAL`` with a machine-readable audit reason. The wire message stays
    the fixed literal; the dotted instance path is audit/``details`` data only,
    because it can name a field of the returned payload. A tool without a
    ``returns`` schema is skipped: the catalog schema requires ``returns`` for
    shipped tools, but a host may register a private tool without one.
    """
    if tool.returns is None or not _strict_returns_enabled():
        return
    try:
        Draft202012Validator.check_schema(tool.returns)
        errors = sorted(
            Draft202012Validator(tool.returns).iter_errors(data),
            key=lambda error: (
                tuple(str(part) for part in error.absolute_path),
                str(error.validator or ""),
            ),
        )
    except SchemaError:
        raise _Rejection(
            ErrorCode.E_INTERNAL,
            stage=_STAGE_RETURN,
            validator="returns",
            reason="invalid_returns_schema",
        ) from None
    if not errors:
        return

    path = ".".join(str(part) for part in errors[0].absolute_path) or None
    raise _Rejection(
        ErrorCode.E_INTERNAL,
        stage=_STAGE_RETURN,
        validator="returns",
        reason="returns_contract_violation",
        detail=path,
        details={"reason": "returns_contract_violation", "path": path},
    )


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _properties(schema: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """Return the mapping-valued ``properties`` of ``schema``."""
    raw = schema.get("properties")
    if not isinstance(raw, Mapping):
        return {}
    return {
        name: subschema
        for name, subschema in raw.items()
        if isinstance(name, str) and isinstance(subschema, Mapping)
    }


def _walk_schema(
    schema: Mapping[str, Any],
    path: str,
) -> Iterator[tuple[str, Mapping[str, Any]]]:
    """Yield ``(dotted_path, subschema)`` for a schema and its descendants."""
    yield path, schema
    for name, subschema in _properties(schema).items():
        yield from _walk_schema(subschema, _join(path, name))
    items = schema.get("items")
    if isinstance(items, Mapping):
        yield from _walk_schema(items, f"{path}[]" if path else "[]")
    additional = schema.get("additionalProperties")
    if isinstance(additional, Mapping):
        yield from _walk_schema(additional, f"{path}.*" if path else "*")


def _path_values(tool: CatalogTool | None, arguments: Mapping[str, Any]) -> dict[str, str]:
    """Return the path-typed argument values allowed into the audit record."""
    if tool is None:
        return {}
    paths: dict[str, str] = {}
    for name, subschema in _properties(tool.parameters).items():
        if subschema.get("x-validator") != "sandboxed-path":
            continue
        value = arguments.get(name)
        if isinstance(value, str):
            paths[name] = value
    return paths


def _payload_size(data: object) -> int | None:
    """Return the JSON-encoded size of ``data``, or ``None`` if not encodable."""
    try:
        return len(json.dumps(data, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        return None


def _duration_ms(seconds: float) -> int:
    """Convert a non-negative monotonic duration to whole milliseconds."""
    return max(0, int(seconds * 1000))


def _errno_reason(exc: OSError) -> str:
    """Return a fixed errno symbol for the audit trail (never ``str(exc)``)."""
    if exc.errno is None:
        return "os_error"
    return errno.errorcode.get(exc.errno, "os_error")


def _schema_int(schema: Mapping[str, Any], key: str) -> int | None:
    """Return an integer bound from ``schema``; JSON booleans are not integers."""
    value = schema.get(key)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _schema_enum(schema: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the string members of a schema ``enum`` in declaration order."""
    raw = schema.get("enum")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return ()
    return tuple(item for item in raw if isinstance(item, str))


def _join(prefix: str, name: str) -> str:
    """Join a dotted parameter path without a leading separator."""
    return f"{prefix}.{name}" if prefix else name


def _is_int(value: object) -> bool:
    """Return whether ``value`` is a JSON integer (``bool`` excluded)."""
    return isinstance(value, int) and not isinstance(value, bool)
