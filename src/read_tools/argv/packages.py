"""argv-backed installed-package listing: ``list_installed_packages`` (plan §6).

The tool answers "what is installed?" with **one** fixed read-only command,
selected from a closed set of package managers. No caller value is ever spliced
into an argv item and no package manager is asked to perform a write:

* ``dpkg`` → ``dpkg-query -W`` (default format: ``name<TAB>version``)
* ``rpm`` → ``rpm -qa``
* ``pacman`` → ``pacman -Q``

``manager: auto`` is resolved without executing a probe (plan R11):

1. read the bounded, symlink-refusing ``/etc/os-release`` (falling back to
   ``/usr/lib/os-release`` when the first path is a symlink, as it is on a
   merged-``/usr`` host) and map ``ID``/``ID_LIKE`` tokens to a manager;
2. only when the distribution is unknown, pick the first manager binary that
   the sandboxed child ``PATH`` can see, reusing the same visibility rules as
   ``command_available`` (``lstat`` only, never an execution).

A distribution that names a manager but lacks its binary stays
``E_BINARY_MISSING``; a host where neither ``os-release`` nor any allowlisted
manager is visible is ``E_UNSUPPORTED_PLATFORM`` (the plan's mapping for
"unknown package manager").

The child itself is run by :class:`~read_tools.executor.BoundedCommandRunner`:
``shell=False``, ``stdin=DEVNULL``, ``cwd="/"``, an explicit environment and an
incremental ``max_output_bytes`` cap. ``limit`` (≤2000) is applied to the
captured output in our process, after the child has been read and never by
asking the binary for fewer rows. The captured rows are sorted by package name
before the limit is applied so the same package set always produces the same
payload.

Parsing is intentionally manager-specific but conservative:

* ``dpkg`` rows are ``name<TAB>version``; a row without the tab is malformed and
  counted in ``meta.errors`` rather than interpreted as a package name.
* ``pacman`` rows are ``name version``; a missing version is represented as
  ``null``.
* ``rpm -qa`` prints one NVR string per line and does not expose a separate
  version field, so a row's whole token is the name and ``version`` is ``null``.

The parser never guesses a version boundary by splitting on ``-`` (a package
name may contain hyphens), and malformed rows never abort the listing.

Defence in depth: the runner re-checks that the catalog entry is still the
``list_installed_packages`` argv tool, then reconstructs the selected manager's
template from module constants. A catalog object mutated after load cannot make
this runner execute a different program or a write verb.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType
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
from read_tools.native.search import command_available
from read_tools.policy import Policy

__all__ = [
    "DEFAULT_PACKAGE_LIMIT",
    "MAX_OS_RELEASE_BYTES",
    "MAX_PACKAGE_LIMIT",
    "OS_RELEASE_PATHS",
    "PACKAGE_LIST_ARGV",
    "PACKAGE_LIST_CWD",
    "PACKAGE_LIST_ENV",
    "PACKAGE_LIST_LIMITS",
    "PACKAGE_LIST_RETURNS",
    "PACKAGE_LIST_STDIN",
    "PACKAGE_LIST_TOOL",
    "PACKAGE_LIST_TOOL_NAME",
    "PACKAGE_MANAGERS",
    "PACKAGE_MANAGER_ORDER",
    "PackageListRunner",
    "PackageManager",
    "detect_package_manager",
    "manager_from_os_release",
    "parse_installed_packages",
    "parse_os_release",
    "read_os_release_text",
]

#: Catalog tool name; the executor looks tools up by exact match (plan §7.1).
PACKAGE_LIST_TOOL_NAME: Final = "list_installed_packages"

#: Plan §6: ``limit`` is capped at 2000 packages per result.
MAX_PACKAGE_LIMIT: Final = 2000

#: Default number of packages emitted when the caller omits ``limit``.
DEFAULT_PACKAGE_LIMIT: Final = 2000

#: Fixed manager order for the visibility fallback. It is also the order used
#: when the distribution file names no known family.
PACKAGE_MANAGER_ORDER: Final[tuple[str, ...]] = ("dpkg", "rpm", "pacman")

#: Fixed child environment (plan §5.5): the sandbox PATH plus a deterministic
#: locale. No manager-specific variable is needed.
PACKAGE_LIST_ENV: Final[Mapping[str, str]] = MappingProxyType(
    {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
)

#: ``cwd="/"`` so no relative path can depend on the host's directory.
PACKAGE_LIST_CWD: Final = "/"

#: ``stdin`` is a devnull handle; the child can never consume a pipe.
PACKAGE_LIST_STDIN: Final = "devnull"

#: Per-tool limits may only lower ``limits_defaults`` (plan §5.4). The output
#: cap is the default cap; it bounds the child's stdout incrementally.
PACKAGE_LIST_LIMITS: Final[Mapping[str, int]] = MappingProxyType(
    {"max_output_bytes": 262144, "timeout_seconds": 15}
)

#: The fixed dpkg template, also used as the concrete shape of the catalog
#: entry. ``dpkg-query -W`` already prints ``${Package}\t${Version}\n`` by
#: default; spelling that format explicitly would introduce a ``${...}`` token
#: that the generic argv slot machinery would try to substitute. The runner
#: replaces this template with the selected manager's canonical one before
#: delegating, so ``manager: auto`` remains meaningful.
PACKAGE_LIST_ARGV: Final[tuple[str, ...]] = ("-W",)

#: Paths consulted for distribution identification, in order. On a
#: merged-``/usr`` host ``/etc/os-release`` is a symlink, so the second path is
#: the regular file with the same content.
OS_RELEASE_PATHS: Final[tuple[str, ...]] = ("/etc/os-release", "/usr/lib/os-release")

#: Detection reads only the first 64 KiB of an os-release file; the file is a
#: short ``KEY=value`` document and its first keys carry the answer.
MAX_OS_RELEASE_BYTES: Final = 65536

_OS_RELEASE_READ_CHUNK: Final = 8192


@dataclass(frozen=True, slots=True)
class PackageManager:
    """One fixed read-only package-manager command.

    ``key`` is the catalog enum value, ``binary`` is the bare allowlisted name
    resolved by the bounded runner, and ``argv`` is the complete template. The
    template contains no placeholder: the package-manager choice is made before
    the child starts, never by passing a caller value to the binary.
    """

    key: str
    binary: str
    argv: tuple[str, ...]


#: The closed manager set of plan §6. Each template contains one read verb and
#: no caller-controlled item.
PACKAGE_MANAGERS: Final[Mapping[str, PackageManager]] = MappingProxyType(
    {
        "dpkg": PackageManager(
            key="dpkg",
            binary="dpkg-query",
            argv=PACKAGE_LIST_ARGV,
        ),
        "rpm": PackageManager(
            key="rpm",
            binary="rpm",
            argv=("-qa",),
        ),
        "pacman": PackageManager(
            key="pacman",
            binary="pacman",
            argv=("-Q",),
        ),
    }
)

#: os-release ``ID``/``ID_LIKE`` tokens mapped to the manager that serves them.
#: ``ID_LIKE`` is why Linux Mint (``ID=linuxmint``) and EndeavourOS
#: (``ID=endeavouros``) still resolve correctly.
_MANAGER_TOKENS: Final[Mapping[str, str]] = MappingProxyType(
    {
        # dpkg family
        "debian": "dpkg",
        "ubuntu": "dpkg",
        "linuxmint": "dpkg",
        "pop": "dpkg",
        "elementary": "dpkg",
        "zorin": "dpkg",
        "kali": "dpkg",
        "raspbian": "dpkg",
        "neon": "dpkg",
        "mx": "dpkg",
        "deepin": "dpkg",
        # rpm family
        "fedora": "rpm",
        "rhel": "rpm",
        "centos": "rpm",
        "rocky": "rpm",
        "almalinux": "rpm",
        "ol": "rpm",
        "oracle": "rpm",
        "opensuse": "rpm",
        "opensuse-leap": "rpm",
        "opensuse-tumbleweed": "rpm",
        "suse": "rpm",
        "sled": "rpm",
        "amzn": "rpm",
        "mageia": "rpm",
        # pacman family
        "arch": "pacman",
        "archarm": "pacman",
        "manjaro": "pacman",
        "endeavouros": "pacman",
        "garuda": "pacman",
        "artix": "pacman",
        "cachyos": "pacman",
    }
)

#: One installed package. ``version`` is ``None`` only for managers whose fixed
#: output format does not expose a separate version (``rpm -qa``).
PACKAGE_RECORD_SCHEMA: Final[Mapping[str, Any]] = {
    "type": "object",
    "required": ["name", "version"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "minLength": 1},
        "version": {"type": ["string", "null"]},
    },
}

#: Declared ``returns`` schema for the catalog entry.
PACKAGE_LIST_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "Installed packages reported by one package manager.",
    "required": ["manager", "packages", "count", "truncated"],
    "additionalProperties": False,
    "properties": {
        "manager": {
            "type": "string",
            "enum": list(PACKAGE_MANAGER_ORDER),
            "description": "Package manager that answered the query.",
        },
        "packages": {
            "type": "array",
            "items": PACKAGE_RECORD_SCHEMA,
            "description": "Package records sorted by name.",
        },
        "count": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of records in packages.",
        },
        "truncated": {
            "type": "boolean",
            "description": "True when limit or the output cap stopped the listing.",
        },
    },
}

#: The catalog entry of plan §6. Row 26 assembles the shipped ``tools.json``;
#: keeping the canonical entry here means the parameters, env and limits have
#: exactly one definition.
PACKAGE_LIST_TOOL: Final[Mapping[str, Any]] = {
    "name": PACKAGE_LIST_TOOL_NAME,
    "title": "List installed packages",
    "category": "system_state",
    "read_only": True,
    "description": (
        "Lists installed packages using one fixed read-only package-manager "
        "command. manager=auto detects the distribution from os-release and "
        "never executes a probe."
    ),
    "exec": {
        "kind": "argv",
        "binary": PACKAGE_MANAGERS["dpkg"].binary,
        "argv": list(PACKAGE_MANAGERS["dpkg"].argv),
        "slots": {},
        "env": dict(PACKAGE_LIST_ENV),
        "cwd": PACKAGE_LIST_CWD,
        "stdin": PACKAGE_LIST_STDIN,
    },
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "manager": {
                "type": "string",
                "enum": ["auto", *PACKAGE_MANAGER_ORDER],
                "default": "auto",
                "x-validator": "enum-token",
                "description": (
                    "Package manager to use. auto reads os-release, then the "
                    "first allowlisted binary visible on the child PATH."
                ),
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_PACKAGE_LIMIT,
                "default": DEFAULT_PACKAGE_LIMIT,
                "x-validator": "bounded-int",
                "description": "Maximum number of package records to emit.",
            },
        },
    },
    "returns": dict(PACKAGE_LIST_RETURNS),
    "limits": dict(PACKAGE_LIST_LIMITS),
}


def parse_os_release(text: str) -> dict[str, str]:
    """Parse ``KEY=value`` os-release text into a dictionary.

    Comments and blank lines are ignored, a malformed line without a valid
    shell-style key is ignored, and a repeated key keeps its last value. A
    value surrounded by one matching pair of single or double quotes loses the
    quotes; no escape or variable expansion is performed, because this parser
    only needs ``ID`` and ``ID_LIKE``.

    The function is pure and deliberately small: os-release is data from a
    fixed path, not a shell script to evaluate.
    """
    if not isinstance(text, str):
        raise TypeError("os-release text must be a string")
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, separator, raw_value = line.partition("=")
        key = key.strip()
        if not separator or not key or not _is_os_release_key(key):
            continue
        values[key] = _unquote(raw_value.strip())
    return values


def detect_package_manager(
    policy: Policy,
    *,
    os_release_paths: Sequence[str] = OS_RELEASE_PATHS,
    binary_allowlist: Iterable[str] | None = None,
    available: Callable[[str, Policy], bool] | None = None,
) -> str:
    """Return the manager that should answer, without executing any binary.

    Resolution order is exactly the plan's:

    1. an ``ID``/``ID_LIKE`` token from os-release, if it names a known family;
    2. otherwise the first manager in :data:`PACKAGE_MANAGER_ORDER` whose binary
       is allowlisted and visible on the sandboxed child ``PATH``.

    ``available`` is a seam for callers/tests; the default reuses
    :func:`~read_tools.native.search.command_available`, which only performs
    ``lstat`` checks. An unrecognised distribution with no visible manager is
    ``E_UNSUPPORTED_PLATFORM`` (plan §7.3).
    """
    if not isinstance(policy, Policy):
        raise TypeError("policy must be a Policy")
    text = read_os_release_text(os_release_paths)
    manager = manager_from_os_release(parse_os_release(text))
    if manager is not None:
        return manager

    allowed = frozenset(binary_allowlist) if binary_allowlist is not None else None
    resolver = available if available is not None else _command_available_on_child_path
    for key in PACKAGE_MANAGER_ORDER:
        spec = PACKAGE_MANAGERS[key]
        if allowed is not None and spec.binary not in allowed:
            continue
        if resolver(spec.binary, policy):
            return key
    raise ExecutionError(
        ErrorCode.E_UNSUPPORTED_PLATFORM,
        reason="unknown_package_manager",
    )


def manager_from_os_release(values: Mapping[str, str]) -> str | None:
    """Return the manager named by ``ID``/``ID_LIKE`` tokens, or ``None``."""
    for field in ("ID", "ID_LIKE"):
        value = values.get(field)
        if not isinstance(value, str):
            continue
        for token in value.lower().split():
            manager = _MANAGER_TOKENS.get(token)
            if manager is not None:
                return manager
    return None


def read_os_release_text(paths: Sequence[str] = OS_RELEASE_PATHS) -> str:
    """Read the first regular, non-symlink os-release file within the cap.

    A missing path, a symlink (``/etc/os-release`` on the target host), a
    directory or an unreadable file is skipped and the next path is tried. The
    result is ``""`` when every candidate is unavailable, which lets the
    caller fall back to binary visibility without inventing a distribution.
    """
    for path in paths:
        try:
            text = _read_bounded_regular_file(path, MAX_OS_RELEASE_BYTES)
        except OSError:
            continue
        if text is not None:
            return text
    return ""


def parse_installed_packages(
    stdout: str,
    manager: str,
) -> tuple[list[dict[str, str | None]], int]:
    """Parse captured package-manager stdout into records and an error count.

    The returned list preserves the child's order; the runner sorts it before
    applying ``limit``. A blank line is ignored. A line the selected manager's
    documented format cannot describe is skipped and counted in the second
    return value, so malformed output is visible in ``meta.errors`` rather than
    becoming an empty or invented package field.
    """
    if not isinstance(stdout, str):
        raise TypeError("stdout must be a string")
    if manager not in PACKAGE_MANAGERS:
        raise ValueError(f"unknown package manager: {manager!r}")

    records: list[dict[str, str | None]] = []
    errors = 0
    for line in stdout.splitlines():
        if not line.strip():
            continue
        record = _parse_package_line(manager, line)
        if record is None:
            errors += 1
            continue
        records.append(record)
    return records, errors


class PackageListRunner:
    """``CommandRunner`` for ``list_installed_packages``.

    The runner chooses a manager, reconstructs that manager's canonical
    template on top of the catalog entry's safe spawn fields, delegates the
    child to :class:`~read_tools.executor.BoundedCommandRunner`, then parses,
    sorts and limits the captured rows. The default delegate is the bounded
    runner; tests and hosts may inject another ``CommandRunner``.
    """

    __slots__ = ("_allowlist", "_available", "_delegate", "_os_release_paths")

    def __init__(
        self,
        delegate: CommandRunner | None = None,
        *,
        os_release_paths: Sequence[str] = OS_RELEASE_PATHS,
        binary_allowlist: Iterable[str] | None = None,
        available: Callable[[str, Policy], bool] | None = None,
    ) -> None:
        """Bind the child runner and the detection seams."""
        if delegate is not None and not callable(getattr(delegate, "run", None)):
            raise TypeError("delegate must provide a callable run()")
        if available is not None and not callable(available):
            raise TypeError("available must be callable or None")
        self._delegate = delegate if delegate is not None else BoundedCommandRunner()
        self._os_release_paths = tuple(os_release_paths)
        self._allowlist = tuple(binary_allowlist) if binary_allowlist is not None else None
        self._available = available

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        """Resolve the manager, execute one fixed command, and shape the result."""
        _require_package_tool(tool)
        manager = _manager_argument(context.arguments)
        if manager == "auto":
            manager = detect_package_manager(
                context.policy,
                os_release_paths=self._os_release_paths,
                binary_allowlist=self._allowlist,
                available=self._available,
            )
        limit = _package_limit_argument(context.arguments)
        limit = min(limit, _max_entries_limit(context.limits))

        canonical = _canonical_tool(tool, manager)
        raw = self._delegate.run(canonical, context)
        result = _as_handler_result(raw)
        data = result.data
        if not isinstance(data, Mapping):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_result_not_mapping")
        stdout = data.get("stdout")
        if not isinstance(stdout, str):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_stdout_not_string")

        records, parse_errors = parse_installed_packages(stdout, manager)
        records.sort(key=lambda record: (record["name"] or "", record["version"] or ""))
        total = len(records)
        selected = records[:limit]
        truncated = result.truncated or total > limit
        payload: dict[str, object] = {
            "manager": manager,
            "packages": selected,
            "count": len(selected),
            "truncated": truncated,
        }
        return HandlerResult(
            data=payload,
            truncated=truncated,
            skipped=result.skipped,
            errors=result.errors + parse_errors,
            bytes_out=result.bytes_out,
            exit_code=result.exit_code,
        )


def _canonical_tool(tool: CatalogTool, manager: str) -> CatalogTool:
    """Return ``tool`` with the selected manager's fixed template installed.

    Rebuilding from :data:`PACKAGE_MANAGERS` and the module's constants means a
    catalog object mutated after load cannot change the binary, argv, env, cwd
    or stdin the child sees (the same defence used by ``service_status``).
    """
    spec = PACKAGE_MANAGERS[manager]
    return replace(
        tool,
        binary=spec.binary,
        # ``BoundedCommandRunner`` passes ``argv`` straight to ``Popen`` with
        # ``executable=`` resolved separately; argv[0] is still the program
        # name the child sees. Including the binary here is what makes the
        # first real argument ``-W`` (or ``-qa``/``-Q``) rather than argv[0].
        argv=(spec.binary, *spec.argv),
        slots={},
        env=dict(PACKAGE_LIST_ENV),
        cwd=PACKAGE_LIST_CWD,
        stdin=PACKAGE_LIST_STDIN,
    )


def _require_package_tool(tool: CatalogTool) -> None:
    """Refuse anything that is not the catalog's argv package-list tool."""
    if tool.name != PACKAGE_LIST_TOOL_NAME:
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="package_tool_name_mismatch",
            detail=tool.name,
        )
    if tool.exec_kind != "argv":
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="package_tool_not_argv",
            detail=tool.exec_kind,
        )


def _as_handler_result(raw: HandlerResult | Mapping[str, Any]) -> HandlerResult:
    """Normalise a delegate's raw mapping into a :class:`HandlerResult`."""
    if isinstance(raw, HandlerResult):
        return raw
    if isinstance(raw, Mapping):
        return HandlerResult(data=raw)
    raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_result_not_mapping")


def _manager_argument(arguments: Mapping[str, Any]) -> str:
    """Return ``auto`` or one of the closed manager enum values."""
    value = arguments.get("manager")
    if value is None:
        return "auto"
    if not isinstance(value, str) or value not in ("auto", *PACKAGE_MANAGER_ORDER):
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_in_enum",
            detail="manager",
        )
    return value


def _package_limit_argument(arguments: Mapping[str, Any]) -> int:
    """Return the caller's package limit within the plan's 1..2000 bounds."""
    value = arguments.get("limit")
    if value is None:
        return DEFAULT_PACKAGE_LIMIT
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_PACKAGE_LIMIT:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="integer_out_of_range",
            detail="limit",
        )
    return value


def _max_entries_limit(limits: Mapping[str, int]) -> int:
    """Return the merged ``max_entries`` cap, or the package limit maximum."""
    value = limits.get("max_entries")
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return min(value, MAX_PACKAGE_LIMIT)
    return MAX_PACKAGE_LIMIT


def _parse_package_line(manager: str, line: str) -> dict[str, str | None] | None:
    """Parse one manager-specific package row, or return ``None`` if malformed."""
    if manager == "dpkg":
        name, separator, version = line.partition("\t")
        if not separator or not name:
            return None
        return {"name": name, "version": version}
    if manager == "rpm":
        name = line.strip()
        if not name or any(char.isspace() for char in name):
            return None
        return {"name": name, "version": None}
    if manager == "pacman":
        parts = line.strip().split(maxsplit=1)
        if not parts:
            return None
        return {"name": parts[0], "version": parts[1] if len(parts) > 1 else None}
    return None


def _read_bounded_regular_file(path: str, max_bytes: int) -> str | None:
    """Read at most ``max_bytes`` from a regular, non-symlink file.

    Returns ``None`` when the path is not a regular file. ``O_NOFOLLOW`` makes
    a symlink ``ELOOP`` instead of a silently followed read, and the read loop
    never grows beyond the cap.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            chunk = os.read(fd, min(_OS_RELEASE_READ_CHUNK, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _unquote(value: str) -> str:
    """Remove one matching pair of quotes without interpreting escapes."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _is_os_release_key(key: str) -> bool:
    """Return whether ``key`` is a shell-style os-release variable name."""
    if not key or not (key[0].isalpha() or key[0] == "_"):
        return False
    return all(char.isalnum() or char == "_" for char in key)


def _command_available_on_child_path(binary: str, policy: Policy) -> bool:
    """Return whether ``command_available`` can see ``binary`` on the child PATH.

    This calls the same handler the model-facing tool uses, so detection obeys
    the sandbox's PATH, deny patterns and symlink-free-component rule. It does
    not execute the candidate. A policy without a child PATH cannot resolve
    anything here; the caller then reports ``E_UNSUPPORTED_PLATFORM``.
    """
    probe = DispatchContext(
        tool="command_available",
        arguments={"name": binary},
        limits={},
        policy=policy,
    )
    try:
        result = command_available(probe)
    except ExecutionError as exc:
        if exc.reason == "child_path_unavailable":
            return False
        raise
    data = result.data
    return isinstance(data, Mapping) and data.get("available") is True
