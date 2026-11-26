#!/usr/bin/env python3
"""Lint a read_tools catalog for the rules JSON Schema cannot express.

Plan section 5.7. ``toolfile.schema.json`` owns everything structural: closed
key sets, ``exec.kind``, ``read_only``, forbidden parameter names, the declared
``x-validator`` names, and the kind-restricted limit key set. This module owns
the cross-object rules that have no JSON Schema equivalent: numeric comparison
against ``limits_defaults``, membership in ``policy.binary_allowlist``, argv
slot terminators, slot/parameter validator agreement, and allowed-root safety.

The linter emits one JSON object per violation, ``{code, path, message}``, on
stdout and exits 1 when anything is found. It is deliberately independent of
the schema so a caller can run it on a parsed document after (or without)
schema validation; structural damage is reported by the schema, not guessed at
here. Every rule is written to tolerate missing or wrongly typed input rather
than raise, because ``catalog.py`` runs this at load time.

Rule codes (plan section 5.7):

``L_LIMIT_EXCEEDS_DEFAULT``
    A per-tool limit is higher than the same key in ``limits_defaults``.
``L_LIMIT_KEY_UNKNOWN``
    A ``limits`` or ``limits_defaults`` key is outside the closed section 5.4
    set as extended by the v1.1 plan section 2.4 (``max_document_bytes``),
    belt-and-braces with the schema.
``L_BINARY_NOT_ALLOWLISTED``
    An argv tool names a binary absent from ``policy.binary_allowlist``.
``L_SLOT_WITHOUT_TERMINATOR``
    An argv slot placeholder appears before any ``--`` terminator.
``L_SLOT_VALIDATOR_MISMATCH``
    A slot's ``from`` is not a required parameter, or its validator differs
    from that parameter's ``x-validator``.
``L_CWD_SLOT_INVALID``
    An argv tool's ``cwd_slot`` is not a required ``sandboxed-path`` parameter,
    or the tool declares both ``cwd`` and ``cwd_slot`` (v1.1 section 3.1).
``L_FORBIDDEN_PARAM_NAME``
    A top-level parameter is named like a shell command, flag list, or options
    bag (belt-and-braces with the schema).
``L_ROOT_UNSAFE``
    An ``allowed_roots`` entry is not absolute after ``~``/``{cwd}``
    expansion, is ``/``, or contains a symlink component.
``L_TOOL_COUNT_MISMATCH``
    The catalog does not contain the expected number of tools (17 shipped).
``L_READ_ONLY_FALSE``
    A tool is missing ``read_only`` or declares it false.
``L_DUPLICATE_TOOL_NAME``
    Two tools share a name.

Usage::

    python tools/lint_catalog.py tools/tools.json
    python tools/lint_catalog.py fixture.json --expected-tools 1
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: The shipped catalog holds exactly the sixteen v1 tools of plan section 6
#: plus the v1.1 additions committed so far (v1.1 plan section 11).
EXPECTED_TOOL_COUNT = 17

#: The closed limit key set of plan section 5.4, extended by the v1.1 plan
#: section 2.4 with ``max_document_bytes``.
LIMIT_KEYS = frozenset(
    {
        "max_output_bytes",
        "max_input_bytes",
        "max_lines",
        "max_entries",
        "max_visited",
        "max_depth",
        "max_matches",
        "deadline_seconds",
        "timeout_seconds",
        "max_document_bytes",
    }
)

#: Same expression as the schema's ``forbiddenParameterName`` (plan 5.6).
FORBIDDEN_PARAMETER_NAME = re.compile(r"^(?:command|cmd|args|arguments|flags|options|extra.*)\Z")

#: ``{name}`` placeholders substituted by argv slot values.
SLOT_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_-]*)\}")


@dataclass(frozen=True)
class Violation:
    """One linter finding, in the stable machine-readable shape of plan 5.7."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        """Return the published ``{code, path, message}`` projection."""
        return {"code": self.code, "path": self.path, "message": self.message}


def lint_catalog(
    document: Mapping[str, Any],
    *,
    expected_tool_count: int = EXPECTED_TOOL_COUNT,
) -> list[Violation]:
    """Return every non-schema violation in ``document``, in document order.

    ``expected_tool_count`` exists so tests and non-v1 catalogs can pin their
    own tool count; the CLI and ``catalog.py`` use the shipped default of 17.
    """
    violations: list[Violation] = []
    tools = _items(document.get("tools"))
    violations.extend(_lint_tool_count(tools, expected_tool_count))

    defaults = _mapping(document.get("limits_defaults"))
    if defaults is not None:
        violations.extend(_lint_limit_keys(defaults, "$.limits_defaults"))

    policy = _mapping(document.get("policy"))
    if policy is not None:
        violations.extend(_lint_allowed_roots(policy.get("allowed_roots")))
        allowlist = _string_set(policy.get("binary_allowlist"))
    else:
        allowlist = set()

    seen_names: dict[str, int] = {}
    for index, raw_tool in enumerate(tools):
        tool = _mapping(raw_tool)
        if tool is None:
            continue
        violations.extend(_lint_tool(tool, index, defaults, allowlist, seen_names))
    return violations


def _lint_tool(
    tool: Mapping[str, Any],
    index: int,
    defaults: Mapping[str, Any] | None,
    allowlist: set[str],
    seen_names: dict[str, int],
) -> list[Violation]:
    """Apply every per-tool rule to one parsed tool object."""
    base = f"$.tools[{index}]"
    violations: list[Violation] = []

    if tool.get("read_only") is not True:
        violations.append(
            Violation(
                "L_READ_ONLY_FALSE",
                f"{base}.read_only",
                "read_only must be true; absent or false declares a write-capable tool",
            )
        )

    name = tool.get("name")
    if isinstance(name, str):
        first_index = seen_names.get(name)
        if first_index is None:
            seen_names[name] = index
        else:
            violations.append(
                Violation(
                    "L_DUPLICATE_TOOL_NAME",
                    f"{base}.name",
                    f"duplicate tool name {name!r}; first declared at $.tools[{first_index}].name",
                )
            )

    parameters = _mapping(tool.get("parameters"))
    properties = _mapping(parameters.get("properties")) if parameters is not None else None
    if properties is not None:
        for parameter_name in properties:
            if FORBIDDEN_PARAMETER_NAME.match(parameter_name):
                violations.append(
                    Violation(
                        "L_FORBIDDEN_PARAM_NAME",
                        f"{base}.parameters.properties.{parameter_name}",
                        f"parameter name {parameter_name!r} is forbidden: it suggests a "
                        "shell command, flag list, or options bag",
                    )
                )

    limits = _mapping(tool.get("limits"))
    if limits is not None:
        violations.extend(_lint_limit_keys(limits, f"{base}.limits"))
        violations.extend(_lint_limit_bounds(limits, defaults, f"{base}.limits"))

    execution = _mapping(tool.get("exec"))
    if execution is not None and execution.get("kind") == "argv":
        violations.extend(_lint_argv_execution(execution, parameters, allowlist, base))
    return violations


def _lint_tool_count(tools: Sequence[object], expected: int) -> list[Violation]:
    """Require exactly ``expected`` tools (v1 plan section 6 plus v1.1 so far)."""
    if len(tools) == expected:
        return []
    return [
        Violation(
            "L_TOOL_COUNT_MISMATCH",
            "$.tools",
            f"catalog declares {len(tools)} tools, expected {expected}",
        )
    ]


def _lint_limit_keys(limits: Mapping[str, Any], path: str) -> list[Violation]:
    """Reject limit keys outside the closed section 5.4 / v1.1 section 2.4 set."""
    return [
        Violation(
            "L_LIMIT_KEY_UNKNOWN",
            f"{path}.{key}",
            f"{key!r} is not one of the section 5.4 limit keys",
        )
        for key in limits
        if key not in LIMIT_KEYS
    ]


def _lint_limit_bounds(
    limits: Mapping[str, Any],
    defaults: Mapping[str, Any] | None,
    path: str,
) -> list[Violation]:
    """Reject a per-tool limit above the matching ``limits_defaults`` value."""
    if defaults is None:
        return []
    violations: list[Violation] = []
    for key, value in limits.items():
        if key not in LIMIT_KEYS:
            continue
        default = defaults.get(key)
        if _is_int(value) and _is_int(default) and value > default:
            violations.append(
                Violation(
                    "L_LIMIT_EXCEEDS_DEFAULT",
                    f"{path}.{key}",
                    f"{key}={value} exceeds limits_defaults.{key}={default}; "
                    "per-tool limits may only lower a default",
                )
            )
    return violations


def _lint_argv_execution(
    execution: Mapping[str, Any],
    parameters: Mapping[str, Any] | None,
    allowlist: set[str],
    base: str,
) -> list[Violation]:
    """Apply the binary, terminator, and slot rules to one argv tool."""
    violations: list[Violation] = []

    binary = execution.get("binary")
    if not isinstance(binary, str) or binary not in allowlist:
        violations.append(
            Violation(
                "L_BINARY_NOT_ALLOWLISTED",
                f"{base}.exec.binary",
                f"binary {binary!r} is not in policy.binary_allowlist",
            )
        )

    argv = execution.get("argv")
    if isinstance(argv, list):
        violations.extend(_lint_argv_terminators(argv, base))

    slots = _mapping(execution.get("slots"))
    if slots is not None:
        violations.extend(_lint_slots(slots, parameters, base))
    violations.extend(_lint_cwd_slot(execution, parameters, base))
    return violations


def _lint_argv_terminators(argv: Sequence[object], base: str) -> list[Violation]:
    """Require a ``--`` item before every argv item carrying a slot placeholder."""
    violations: list[Violation] = []
    for index, item in enumerate(argv):
        if not isinstance(item, str):
            continue
        placeholders = SLOT_PLACEHOLDER.findall(item)
        if not placeholders:
            continue
        if not any(previous == "--" for previous in argv[:index]):
            names = ", ".join(sorted(set(placeholders)))
            violations.append(
                Violation(
                    "L_SLOT_WITHOUT_TERMINATOR",
                    f"{base}.exec.argv[{index}]",
                    f"slot placeholder(s) {names} appear before any '--' terminator",
                )
            )
    return violations


def _lint_slots(
    slots: Mapping[str, Any],
    parameters: Mapping[str, Any] | None,
    base: str,
) -> list[Violation]:
    """Require every slot to agree with the parameter it fills."""
    required = parameters.get("required") if parameters is not None else None
    required_names = _string_set(required)
    properties = _mapping(parameters.get("properties")) if parameters is not None else None
    properties = properties if properties is not None else {}

    violations: list[Violation] = []
    for slot_name, raw_slot in slots.items():
        slot = _mapping(raw_slot)
        if slot is None:
            continue
        slot_path = f"{base}.exec.slots.{slot_name}"
        source = slot.get("from")
        if not isinstance(source, str):
            violations.append(
                Violation(
                    "L_SLOT_VALIDATOR_MISMATCH",
                    f"{slot_path}.from",
                    "slot must name the parameter it fills with 'from'",
                )
            )
            continue

        if source not in required_names:
            violations.append(
                Violation(
                    "L_SLOT_VALIDATOR_MISMATCH",
                    f"{slot_path}.from",
                    f"slot source {source!r} must name a required parameter",
                )
            )

        parameter = _mapping(properties.get(source))
        parameter_validator = parameter.get("x-validator") if parameter is not None else None
        slot_validator = slot.get("validator")
        if parameter_validator != slot_validator:
            violations.append(
                Violation(
                    "L_SLOT_VALIDATOR_MISMATCH",
                    f"{slot_path}.validator",
                    f"slot validator {slot_validator!r} does not match "
                    f"parameters.{source}.x-validator {parameter_validator!r}",
                )
            )
    return violations


def _lint_cwd_slot(
    execution: Mapping[str, Any],
    parameters: Mapping[str, Any] | None,
    base: str,
) -> list[Violation]:
    """Require ``cwd_slot`` to name a required ``sandboxed-path`` parameter."""
    slot = execution.get("cwd_slot")
    if slot is None:
        return []
    path = f"{base}.exec.cwd_slot"
    violations: list[Violation] = []

    if "cwd" in execution:
        violations.append(
            Violation(
                "L_CWD_SLOT_INVALID",
                path,
                "cwd and cwd_slot are mutually exclusive; the child directory must have "
                "exactly one source",
            )
        )

    if not isinstance(slot, str) or not slot:
        violations.append(
            Violation(
                "L_CWD_SLOT_INVALID",
                path,
                "cwd_slot must be a non-empty string naming a parameter",
            )
        )
        return violations

    required = parameters.get("required") if parameters is not None else None
    properties = _mapping(parameters.get("properties")) if parameters is not None else None
    parameter = _mapping(properties.get(slot)) if properties is not None else None
    validator = parameter.get("x-validator") if parameter is not None else None
    if slot not in _string_set(required) or validator != "sandboxed-path":
        violations.append(
            Violation(
                "L_CWD_SLOT_INVALID",
                path,
                f"cwd_slot {slot!r} must name a required parameter whose "
                "x-validator is 'sandboxed-path'",
            )
        )
    return violations


def _lint_allowed_roots(roots: object) -> list[Violation]:
    """Require every allowed root to be absolute, non-root, and symlink-free."""
    if not isinstance(roots, list):
        return []
    violations: list[Violation] = []
    for index, entry in enumerate(roots):
        path = f"$.policy.allowed_roots[{index}]"
        if not isinstance(entry, str) or not entry:
            violations.append(
                Violation(
                    "L_ROOT_UNSAFE",
                    path,
                    "allowed root must be a non-empty string",
                )
            )
            continue
        expanded = _expand_root(entry)
        problem = _root_problem(expanded)
        if problem is not None:
            violations.append(
                Violation(
                    "L_ROOT_UNSAFE",
                    path,
                    f"{entry!r} -> {expanded!r} {problem}",
                )
            )
    return violations


def _expand_root(entry: str) -> str:
    """Expand ``{cwd}`` and ``~`` exactly as the catalog loader does."""
    return os.path.expanduser(entry.replace("{cwd}", os.getcwd()))


def _root_problem(path: str) -> str | None:
    """Return why ``path`` is unsafe as an allowed root, or ``None`` if it is safe."""
    if not os.path.isabs(path):
        return "is not absolute after ~ and {cwd} expansion"

    normalized = os.path.normpath(path)
    if normalized == os.sep:
        return "is the filesystem root, which would allow every absolute path"

    current = os.sep
    for part in normalized.split(os.sep):
        if not part:
            continue
        current = os.path.join(current, part)
        try:
            mode = os.lstat(current).st_mode
        except OSError as exc:
            return f"cannot be inspected ({exc.strerror or exc})"
        if stat.S_ISLNK(mode):
            return "contains a symlink component"
    return None


def _mapping(value: object) -> Mapping[str, Any] | None:
    """Return ``value`` as a string-keyed mapping, or ``None`` for anything else."""
    if not isinstance(value, Mapping):
        return None
    return {key: item for key, item in value.items() if isinstance(key, str)}


def _items(value: object) -> list[object]:
    """Return a JSON array as a list; anything else is treated as empty."""
    return list(value) if isinstance(value, list) else []


def _string_set(value: object) -> set[str]:
    """Return the strings in a JSON array, ignoring every other member."""
    if not isinstance(value, list):
        return set()
    return {item for item in value if isinstance(item, str)}


def _is_int(value: object) -> bool:
    """True for JSON integers; ``bool`` is excluded despite subclassing ``int``."""
    return isinstance(value, int) and not isinstance(value, bool)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the linter on a catalog file and return a process exit status."""
    parser = argparse.ArgumentParser(
        prog="lint_catalog.py",
        description="Report the plan section 5.7 catalog rules JSON Schema cannot express.",
    )
    parser.add_argument("document", type=Path, help="path to a catalog JSON document")
    parser.add_argument(
        "--expected-tools",
        type=int,
        default=EXPECTED_TOOL_COUNT,
        help=f"required tool count (default: {EXPECTED_TOOL_COUNT})",
    )
    args = parser.parse_args(argv)

    try:
        raw = args.document.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"lint_catalog: cannot read {args.document}: {exc}", file=sys.stderr)
        return 2

    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"lint_catalog: {args.document} is not valid JSON: {exc}", file=sys.stderr)
        return 2

    if not isinstance(document, Mapping):
        print(f"lint_catalog: {args.document} must contain a JSON object", file=sys.stderr)
        return 2

    violations = lint_catalog(document, expected_tool_count=args.expected_tools)
    for violation in violations:
        print(json.dumps(violation.to_dict(), sort_keys=True))
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
