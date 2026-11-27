"""Child-process probe for the read-only proof (plan section 10.3, TODO row 28).

``tests/test_no_write.py`` runs this module in a fresh interpreter so the
``sys.addaudithook`` it installs can never leak into the pytest process (an
audit hook cannot be removed). The probe:

* installs an audit hook **before** importing ``read_tools``, so an import-time
  write would be caught as well as a dispatch-time one;
* dispatches every tool in the shipped catalog with the representative
  arguments the parent passes in as JSON;
* records write-capable ``open`` calls plus every file-mutating audit event,
  splitting them into violations and writes inside an explicit baseline
  directory (the parent's ``tmp_path``);
* records every ``subprocess.Popen`` event so the parent can assert the argv
  was a list, and every shell/exec event so the parent can assert none
  happened;
* appends the parent's generated-fixture directory (a git repository, a WAL
  SQLite database and a Markdown document under ``tmp_path``) to the loaded
  policy's allowed roots, so the 23-tool matrix actually reaches the handlers
  instead of being refused as outside the sandbox;
* optionally performs one deliberate write, which is how the parent proves the
  hook is live and the baseline filter fails closed.

The probe prints one JSON object on stdout and writes nothing else. A Python
audit hook cannot see writes performed by child processes, which is why the
argv tools are additionally exercised under ``bwrap`` by the parent
(finding M14).

Usage::

    python tests/no_write_probe.py '<json-spec>'

The JSON spec keys are ``src``, ``repo``, ``catalog``, ``generated_root``,
``calls``, ``baseline`` and ``selftest_write``.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import replace
from typing import Any, Final

#: Audit events that mutate filesystem metadata or content directly.
MUTATION_EVENTS: Final[frozenset[str]] = frozenset(
    {
        "os.chmod",
        "os.chown",
        "os.fchmod",
        "os.fchown",
        "os.lchmod",
        "os.link",
        "os.mkdir",
        "os.mkfifo",
        "os.mknod",
        "os.remove",
        "os.removexattr",
        "os.rename",
        "os.rmdir",
        "os.setxattr",
        "os.symlink",
        "os.truncate",
        "os.utime",
    }
)

#: ``shutil`` helpers that write; the module's read helpers emit no event.
SHUTIL_WRITE_EVENTS: Final[frozenset[str]] = frozenset(
    {
        "shutil.chown",
        "shutil.copyfile",
        "shutil.copymode",
        "shutil.copystat",
        "shutil.copytree",
        "shutil.make_archive",
        "shutil.move",
        "shutil.rmtree",
        "shutil.unpack_archive",
    }
)

#: Execution events that would mean a shell or a foreign program ran outside
#: the bounded argv runner.
FORBIDDEN_EXEC_EVENTS: Final[frozenset[str]] = frozenset(
    {
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.spawn",
        "os.system",
        "pty.spawn",
    }
)

#: ``subprocess.Popen`` is the one allowed spawn event; its argv is inspected.
SPAWN_EVENT: Final = "subprocess.Popen"

#: Open-for-write targets that cannot alter persistent state.
NON_PERSISTENT_TARGETS: Final[frozenset[str]] = frozenset({"/dev/null"})

_OPEN_EVENT: Final = "open"
_WRITE_MODE_CHARS: Final = frozenset("wax+")
_WRITE_FLAGS: Final = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def _decode(value: object) -> str:
    """Return a filesystem path as text without ever raising."""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return os.fsdecode(value)
    if isinstance(value, os.PathLike):
        return os.fsdecode(value)
    return repr(value)


def _mode_is_write(mode: object) -> bool:
    """Return whether an ``open`` mode string can write."""
    return isinstance(mode, str) and bool(_WRITE_MODE_CHARS.intersection(mode))


def _flags_are_write(flags: object) -> bool:
    """Return whether ``open`` flags can create, truncate or write."""
    if not isinstance(flags, int) or isinstance(flags, bool):
        return False
    return bool(flags & _WRITE_FLAGS)


def _paths(args: tuple[Any, ...]) -> list[str]:
    """Return every path-shaped argument of an audit event, decoded."""
    return [_decode(arg) for arg in args if isinstance(arg, (str, bytes, os.PathLike))]


def _under(path: str, baseline: str | None) -> bool:
    """Return whether ``path`` is ``baseline`` or one of its descendants."""
    if baseline is None:
        return False
    try:
        candidate = os.path.abspath(path)
        root = os.path.abspath(baseline)
        return os.path.commonpath([candidate, root]) == root
    except ValueError:
        return False


def _argv_of(args: tuple[Any, ...]) -> list[str] | None:
    """Extract the argv list of a ``subprocess.Popen`` audit event."""
    if len(args) < 2:
        return None
    argv = args[1]
    if not isinstance(argv, (list, tuple)):
        return None
    return [_decode(item) for item in argv]


def _run(spec: dict[str, Any]) -> dict[str, Any]:
    """Install the hook, dispatch every tool, and return the JSON-ready report."""
    baseline = spec.get("baseline")
    if baseline is not None and not isinstance(baseline, str):
        raise TypeError("baseline must be a string or None")

    write_events: list[dict[str, Any]] = []
    baseline_events: list[dict[str, Any]] = []
    non_persistent_events: list[dict[str, Any]] = []
    spawn_events: list[dict[str, Any]] = []
    forbidden_exec_events: list[dict[str, Any]] = []

    def hook(event: str, args: tuple[Any, ...]) -> None:
        if event == _OPEN_EVENT:
            mode, flags = (args[1], args[2]) if len(args) >= 3 else (None, None)
            if not (_mode_is_write(mode) or _flags_are_write(flags)):
                return
            paths = _paths(args[:1])
            record = {"event": event, "paths": paths, "mode": mode, "flags": flags}
            if paths and paths[0] in NON_PERSISTENT_TARGETS:
                non_persistent_events.append(record)
            elif paths and all(_under(path, baseline) for path in paths):
                baseline_events.append(record)
            else:
                write_events.append(record)
            return
        if event in MUTATION_EVENTS or event in SHUTIL_WRITE_EVENTS:
            paths = _paths(args)
            record = {"event": event, "paths": paths}
            if paths and all(_under(path, baseline) for path in paths):
                baseline_events.append(record)
            else:
                write_events.append(record)
            return
        if event == SPAWN_EVENT:
            spawn_events.append({"event": event, "argv": _argv_of(args)})
            return
        if event in FORBIDDEN_EXEC_EVENTS:
            forbidden_exec_events.append({"event": event, "args": [_decode(arg) for arg in args]})

    sys.dont_write_bytecode = True
    sys.addaudithook(hook)

    sys.path.insert(0, spec["src"])
    sys.path.insert(0, spec["repo"])

    from read_tools.catalog import load_catalog
    from read_tools.cli import build_executor

    catalog = load_catalog(spec["catalog"], cwd=spec["repo"])
    # The generated repository, database and document live under tmp_path,
    # which is deliberately outside the shipped allowed roots (plan §12.4).
    # Adding it here lets every tool in the matrix reach its handler, so a
    # refused call cannot make the proof vacuous.
    generated_root = spec.get("generated_root")
    if generated_root is not None:
        if not isinstance(generated_root, str):
            raise TypeError("generated_root must be a string or None")
        catalog = replace(
            catalog,
            policy=replace(
                catalog.policy,
                allowed_roots=(*catalog.policy.allowed_roots, generated_root),
            ),
        )
    executor = build_executor(catalog)
    calls: dict[str, dict[str, Any]] = {}
    for name, arguments in spec["calls"].items():
        envelope = executor.dispatch(name, arguments)
        if envelope.ok:
            calls[name] = {"ok": True, "code": None}
        else:
            assert envelope.error is not None  # guaranteed by Envelope
            calls[name] = {"ok": False, "code": str(envelope.error.code)}

    selftest_write = spec.get("selftest_write")
    if isinstance(selftest_write, str):
        with open(selftest_write, "w", encoding="utf-8") as handle:
            handle.write("selftest\n")

    return {
        "calls": calls,
        "write_events": write_events,
        "baseline_events": baseline_events,
        "non_persistent_events": non_persistent_events,
        "spawn_events": spawn_events,
        "forbidden_exec_events": forbidden_exec_events,
    }


def main() -> int:
    """Read the JSON spec from ``sys.argv[1]`` and print the report."""
    spec = json.loads(sys.argv[1])
    if not isinstance(spec, dict):
        raise TypeError("spec must be a JSON object")
    print(json.dumps(_run(spec), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
