"""argv-backed service inspection: ``service_status`` (plan §5.5, §6, §9 Step 11).

``service_status`` answers "is this unit running?" by running **one** fixed
read-only command, never by talking to D-Bus or reading ``/run`` directly:

    systemctl show --no-pager --no-legend \
        --property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath \
        -- {unit}

Three properties of that template are load-bearing (plan §5.5, T7):

* **No write verb exists in the template.** Only ``show`` is ever executed;
  ``start``, ``stop``, ``restart``, ``enable``, ``disable``, ``reload``,
  ``mask``, ``edit`` and friends cannot be reached through a parameter.
* **``--`` guards the slot.** ``{unit}`` is the only substituted argv item and
  it sits after the terminator, so a value that survives the
  ``systemd-unit-name`` validator can never be parsed as an option.
* **The property list is fixed in the template.** The caller cannot request a
  different property (for example one that would leak environment data); the
  parser then drops every key the plan does not name.

The bounded child process itself is :class:`read_tools.executor.BoundedCommandRunner`
(``shell=False``, ``stdin=DEVNULL``, ``cwd="/"``, explicit environment, no
``capture_output``). This module only supplies the catalog entry, the
line-oriented result parser, and a :class:`ServiceStatusRunner` that composes
the two behind the executor's ``CommandRunner`` seam. A missing binary stays
``E_BINARY_MISSING``; a non-zero exit stays ``E_UPSTREAM_FAILED`` and carries
the child's sanitised stderr tail (≤512 bytes, plan §6) as ``details`` data.

Parsing is line-based ``Key=Value`` → dict, per plan §5.5. The five properties
the template asks for are mapped to snake_case fields and **always** present in
the payload: a property the child did not print is ``null``, while a property
printed with an empty value stays ``""`` (systemd does that for an unset
``UnitFileState``). Unknown keys are dropped, never passed through. A
non-blank line without ``=`` is ignored by the parser but counted in
``meta.errors`` by the runner, so machine-incomprehensible output is visible
rather than silent (finding M23).

The runner re-checks that the tool still carries the plan's exact template
before spawning. That is defence in depth against a catalog mutated after load:
a rewritten ``argv`` (a write verb, a missing ``--``) is ``E_INTERNAL`` wiring
error, not something the child ever sees.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from read_tools.catalog import CatalogTool
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    BoundedCommandRunner,
    CommandRunner,
    DispatchContext,
    ExecutionError,
    HandlerResult,
)

__all__ = [
    "SERVICE_STATUS_ARGV",
    "SERVICE_STATUS_BINARY",
    "SERVICE_STATUS_CWD",
    "SERVICE_STATUS_ENV",
    "SERVICE_STATUS_FIELDS",
    "SERVICE_STATUS_LIMITS",
    "SERVICE_STATUS_RESULT_FIELDS",
    "SERVICE_STATUS_RETURNS",
    "SERVICE_STATUS_SLOTS",
    "SERVICE_STATUS_STDIN",
    "SERVICE_STATUS_TOOL",
    "SERVICE_STATUS_TOOL_NAME",
    "ServiceStatusRunner",
    "parse_service_status",
]

#: Catalog tool name; the executor looks tools up by exact match (plan §7.1).
SERVICE_STATUS_TOOL_NAME: Final = "service_status"

#: The only allowed binary (plan §5.3 policy ``binary_allowlist``).
SERVICE_STATUS_BINARY: Final = "systemctl"

#: The complete argv template of plan §5.5, in order. ``{unit}`` is the sole
#: placeholder and the sole item after the ``--`` terminator.
SERVICE_STATUS_ARGV: Final[tuple[str, ...]] = (
    "show",
    "--no-pager",
    "--no-legend",
    "--property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath",
    "--",
    "{unit}",
)

#: Named slots: one validated parameter fills one argv item (plan §5.5).
SERVICE_STATUS_SLOTS: Final[Mapping[str, Mapping[str, str]]] = {
    "unit": {"from": "unit", "validator": "systemd-unit-name"},
}

#: Explicit child environment. ``SYSTEMD_PAGER=cat`` keeps ``systemctl`` from
#: spawning a pager even if a host sets one; the runner passes exactly this.
SERVICE_STATUS_ENV: Final[Mapping[str, str]] = {
    "PATH": "/usr/bin:/usr/sbin",
    "LC_ALL": "C",
    "SYSTEMD_PAGER": "cat",
}

#: ``cwd="/"`` so no relative path can depend on the host's directory.
SERVICE_STATUS_CWD: Final = "/"

#: ``stdin`` is a devnull handle; the child can never consume a pipe.
SERVICE_STATUS_STDIN: Final = "devnull"

#: Per-tool limits may only lower ``limits_defaults`` (plan §5.4).
SERVICE_STATUS_LIMITS: Final[Mapping[str, int]] = {
    "max_output_bytes": 8192,
    "timeout_seconds": 3,
}

#: systemd property name → result field. This closed mapping is the whole
#: parse contract: anything else the child prints is dropped (plan §5.5).
SERVICE_STATUS_FIELDS: Final[Mapping[str, str]] = {
    "LoadState": "load_state",
    "ActiveState": "active_state",
    "SubState": "sub_state",
    "UnitFileState": "unit_file_state",
    "FragmentPath": "fragment_path",
}

#: Result field names in stable declaration order.
SERVICE_STATUS_RESULT_FIELDS: Final[tuple[str, ...]] = tuple(SERVICE_STATUS_FIELDS.values())

#: Declared ``returns`` schema. Every field is present; ``null`` means the
#: child did not print that property, ``""`` means it printed an empty value.
SERVICE_STATUS_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "One snapshot of the requested systemd unit properties.",
    "required": list(SERVICE_STATUS_RESULT_FIELDS),
    "additionalProperties": False,
    "properties": {
        "load_state": {
            "type": ["string", "null"],
            "description": "systemd LoadState, e.g. loaded or not-found.",
        },
        "active_state": {
            "type": ["string", "null"],
            "description": "systemd ActiveState, e.g. active or inactive.",
        },
        "sub_state": {
            "type": ["string", "null"],
            "description": "systemd SubState, e.g. running or dead.",
        },
        "unit_file_state": {
            "type": ["string", "null"],
            "description": "systemd UnitFileState, e.g. enabled or disabled.",
        },
        "fragment_path": {
            "type": ["string", "null"],
            "description": "Path of the loaded unit file, if any.",
        },
    },
}

#: The catalog entry of plan §5.5, ready to place in ``tools[]``. Row 26
#: assembles the shipped ``tools.json``; keeping the canonical entry here means
#: the template, slots, env and limits have exactly one definition.
SERVICE_STATUS_TOOL: Final[Mapping[str, Any]] = {
    "name": SERVICE_STATUS_TOOL_NAME,
    "title": "Service status",
    "category": "system_state",
    "read_only": True,
    "description": (
        "Reports LoadState/ActiveState/SubState/UnitFileState/FragmentPath for a "
        "systemd unit. Never starts, stops, enables, or reloads anything."
    ),
    "exec": {
        "kind": "argv",
        "binary": SERVICE_STATUS_BINARY,
        "argv": list(SERVICE_STATUS_ARGV),
        "slots": {name: dict(slot) for name, slot in SERVICE_STATUS_SLOTS.items()},
        "env": dict(SERVICE_STATUS_ENV),
        "cwd": SERVICE_STATUS_CWD,
        "stdin": SERVICE_STATUS_STDIN,
    },
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["unit"],
        "properties": {
            "unit": {
                "type": "string",
                "maxLength": 128,
                "x-validator": "systemd-unit-name",
                "description": "Unit name, e.g. ssh.service. Must not start with '-'.",
            }
        },
    },
    "returns": SERVICE_STATUS_RETURNS,
    "limits": dict(SERVICE_STATUS_LIMITS),
}


def parse_service_status(stdout: str) -> dict[str, str | None]:
    """Parse ``systemctl show`` output into the declared result fields.

    The input is line-oriented ``Key=Value`` text. Only keys in
    :data:`SERVICE_STATUS_FIELDS` are kept; a repeated key keeps its last value
    (systemd prints each property once, so a duplicate means the output is not
    what it claims to be, and the last line is the closest to the truth).
    Values are not trimmed or interpreted, and a value may itself contain ``=``
    because only the first one separates key from value. Blank lines and lines
    without ``=`` are ignored here; the runner counts the latter in
    ``meta.errors``.

    Returns a dict with exactly :data:`SERVICE_STATUS_RESULT_FIELDS` keys, in
    declaration order. A property the child did not print is ``None``.
    """
    if not isinstance(stdout, str):
        raise TypeError("stdout must be a string")
    found: dict[str, str] = {}
    for line in stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator:
            continue
        field = SERVICE_STATUS_FIELDS.get(key)
        if field is not None:
            found[field] = value
    return {field: found.get(field) for field in SERVICE_STATUS_RESULT_FIELDS}


class ServiceStatusRunner:
    """``CommandRunner`` for ``service_status``: run one child, parse its stdout.

    The default delegate is :class:`~read_tools.executor.BoundedCommandRunner`,
    which already enforces ``shell=False``, ``stdin=DEVNULL``, ``cwd="/"``, the
    explicit environment, incremental output caps and the wall-clock timeout
    (plan §7.5). A host may inject another runner — a test double, or a shared
    runner configured for a whole catalog.

    Semantics kept outside the generic runner:

    * the catalog entry must still carry the plan's exact ``systemctl show``
      template and binary; anything else is ``E_INTERNAL`` before spawning;
    * the raw ``{"stdout", "stderr"}`` result becomes the parsed property dict;
    * non-blank lines without ``=`` increment ``errors`` (finding M23);
    * ``truncated``, ``bytes_out`` and ``exit_code`` pass through unchanged.
    """

    __slots__ = ("_delegate",)

    def __init__(self, delegate: CommandRunner | None = None) -> None:
        """Bind the runner used for the child process."""
        if delegate is not None and not callable(getattr(delegate, "run", None)):
            raise TypeError("delegate must provide a callable run()")
        self._delegate = delegate if delegate is not None else BoundedCommandRunner()

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        """Execute the template and return the parsed service status."""
        _require_service_status_tool(tool)
        raw = self._delegate.run(tool, context)
        result = _as_handler_result(raw)
        data = result.data
        if not isinstance(data, Mapping):
            raise ExecutionError(
                ErrorCode.E_INTERNAL,
                reason="argv_result_not_mapping",
            )
        stdout = data.get("stdout")
        if not isinstance(stdout, str):
            raise ExecutionError(
                ErrorCode.E_INTERNAL,
                reason="argv_stdout_not_string",
            )
        return HandlerResult(
            data=parse_service_status(stdout),
            truncated=result.truncated,
            skipped=result.skipped,
            errors=result.errors + _malformed_line_count(stdout),
            bytes_out=result.bytes_out,
            exit_code=result.exit_code,
        )


def _require_service_status_tool(tool: CatalogTool) -> None:
    """Refuse a tool that no longer carries the plan's fixed read-only template.

    The loader and linter already enforce this shape; re-checking here means a
    catalog object mutated *after* load still cannot make this runner execute a
    different program or a write verb (plan T7).
    """
    if tool.exec_kind != "argv":
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="service_status_not_argv",
            detail=tool.exec_kind,
        )
    if tool.binary != SERVICE_STATUS_BINARY:
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="service_status_binary_mismatch",
        )
    if tuple(tool.argv) != SERVICE_STATUS_ARGV:
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="service_status_argv_mismatch",
        )


def _as_handler_result(raw: HandlerResult | Mapping[str, Any]) -> HandlerResult:
    """Normalise a delegate's raw mapping into a :class:`HandlerResult`."""
    if isinstance(raw, HandlerResult):
        return raw
    if isinstance(raw, Mapping):
        return HandlerResult(data=raw)
    raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_result_not_mapping")


def _malformed_line_count(stdout: str) -> int:
    """Count non-blank lines that are not ``Key=Value`` pairs."""
    return sum(1 for line in stdout.splitlines() if line.strip() and "=" not in line)
