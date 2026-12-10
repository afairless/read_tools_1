"""Catalog loader: expansion, validation, version policy, model projections.

The catalog is a single versioned JSON document (plan section 5.1). This module
turns it into a :class:`Catalog` a host program can dispatch against, and it is
deliberately the *only* door the document comes through:

1. **Schema validation** against ``tools/toolfile.schema.json`` catches every
   structural rule the plan publishes in section 5.6 (closed key sets, ``exec``
   kind, ``read_only``, forbidden parameter names, the declared ``x-validator``
   names, kind-restricted limits).
2. **Placeholder expansion** resolves ``{cwd}`` and ``~`` in ``allowed_roots``
   and in path-parameter defaults, so the checked-in file stays
   machine-independent (plan section 5.3).
3. **Linter validation** via ``tools/lint_catalog.py`` adds the cross-object
   rules JSON Schema cannot express (plan section 5.7).
4. **Version policy**: same major loads (a minor mismatch warns), a different
   major is refused with ``E_INVALID_CATALOG`` (plan section 5.1).
5. **Host cross-checks** the data cannot express: every ``x-validator`` and
   slot validator must be implemented by this host, the binary allowlist must
   hold bare names, ``child_env.PATH`` must not contain ``/bin``, ``/sbin`` or
   ``/lib`` (merged-``/usr`` symlinks, plan section 5.3), an argv tool's
   ``cwd_slot`` must name a required ``sandboxed-path`` parameter and cannot
   coexist with a literal ``cwd`` (v1.1 plan section 3.1), and every parameter
   ``default`` must satisfy its own constraints (plan section 7.1 step 4).

Every refusal is a :class:`CatalogError` carrying the fixed
``E_INVALID_CATALOG`` code and a machine-readable reason. Messages never echo
the document's values; precise locations travel in ``violations`` for the
audit record and ``cli --explain`` (plan R12).

``to_openai_tools()`` and ``to_openai_tool()`` are compatibility aliases for
the Chat Completions adapter, so the catalog still drops into a
``tool.py``-style loop unchanged (plan section 9, Step 5). The six provider
adapters live in :mod:`read_tools.projections` and share one schema filter
(model projections plan section 7); every projected payload is ``x-``-clean.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from jsonschema import Draft202012Validator

from read_tools.envelope import ErrorCode, ErrorPayload
from read_tools.policy import Policy
from read_tools.validate import VALIDATOR_NAMES

__all__ = [
    "CWD_PLACEHOLDER",
    "DEFAULT_SCHEMA_PATH",
    "EXPECTED_TOOL_COUNT",
    "SUPPORTED_SCHEMA_VERSION",
    "Catalog",
    "CatalogError",
    "CatalogTool",
    "CatalogViolation",
    "expand_placeholders",
    "load_catalog",
]

_LOGGER = logging.getLogger(__name__)

#: The schema version this loader implements (plan section 5.1, SemVer).
#: v1.1 is additive (plan D2/D18), so ``SUPPORTED_MINOR`` moves with it.
SUPPORTED_SCHEMA_VERSION: Final = "1.1.0"
SUPPORTED_MAJOR: Final = 1
SUPPORTED_MINOR: Final = 1

#: The shipped catalog holds exactly the tools enumerated in the plans: the
#: sixteen v1 tools (v2 plan section 6) plus the v1.1 additions committed so
#: far, one step at a time (v1.1 plan section 11, TODO Notes). Kept local so
#: this module does not import the linter just for a constant.
EXPECTED_TOOL_COUNT: Final = 23

#: Placeholder the loader substitutes with the process working directory.
CWD_PLACEHOLDER: Final = "{cwd}"

#: The checked-in schema, found relative to this module inside the repository.
DEFAULT_SCHEMA_PATH: Final = Path(__file__).resolve().parents[2] / "tools" / "toolfile.schema.json"

_SEMVER_RE: Final = re.compile(r"^(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)\Z")

#: PATH directories that must never appear: on merged-``/usr`` systems they are
#: symlinks, so a binary found there is refused by the sandboxed-path policy
#: (plan section 5.3, T10).
_UNSAFE_PATH_DIRECTORIES: Final = frozenset({"/bin", "/sbin", "/lib", "/lib64"})

# Machine-readable :class:`CatalogError` reasons. They are data for the audit
# record and ``cli --explain``; the wire message stays the fixed
# ``E_INVALID_CATALOG`` literal.
REASON_READ = "read"
REASON_PARSE = "parse"
REASON_STRUCTURE = "structure"
REASON_SCHEMA = "schema"
REASON_SCHEMA_READ = "schema_read"
REASON_LINTER = "linter"
REASON_LINTER_UNAVAILABLE = "linter_unavailable"
REASON_VERSION = "version"
REASON_VALIDATOR = "validator"
REASON_CWD_SLOT = "cwd_slot"
REASON_POLICY = "policy"
REASON_ALLOWLIST = "allowlist"
REASON_DEFAULT = "default"
REASON_DUPLICATE = "duplicate"


@dataclass(frozen=True, slots=True)
class CatalogViolation:
    """One rejection at a precise JSON location, safe to audit.

    ``code`` is a linter code (``L_ROOT_UNSAFE``), ``SCHEMA`` for a JSON Schema
    failure, or one of the loader's own uppercase tags. ``path`` is a JSON
    pointer-shaped string rooted at ``$``.
    """

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        """Return the published ``{code, path, message}`` projection."""
        return {"code": self.code, "path": self.path, "message": self.message}


class CatalogError(ValueError):
    """The catalog document was refused; the only code is ``E_INVALID_CATALOG``.

    ``reason`` is a closed machine-readable tag, ``path`` names the offending
    location, and ``violations`` carries every finding for the schema and
    linter stages. ``str(exc)`` is short and never interpolates document
    values, so it is safe to log.
    """

    def __init__(
        self,
        reason: str,
        *,
        path: str = "$",
        violations: Iterable[CatalogViolation] = (),
        detail: str | None = None,
    ) -> None:
        self.reason = reason
        self.path = path
        self.violations = tuple(violations)
        self.detail = detail
        super().__init__(f"invalid catalog ({reason}) at {path}")

    @property
    def code(self) -> ErrorCode:
        """Return the fixed plan code for every catalog refusal."""
        return ErrorCode.E_INVALID_CATALOG

    def to_payload(self) -> ErrorPayload:
        """Return the fixed-message error payload an executor can emit."""
        details: dict[str, Any] = {"reason": self.reason, "path": self.path}
        if self.violations:
            details["violations"] = [violation.to_dict() for violation in self.violations]
        if self.detail is not None:
            details["detail"] = self.detail
        return ErrorPayload.for_code(self.code, details)


@dataclass(frozen=True, slots=True)
class CatalogTool:
    """One tool of the catalog, detached from the raw document.

    The fields mirror the plan's two exec forms (section 5.2): native tools
    carry a logical ``handler`` identifier; argv tools carry a fixed
    ``binary``, a static ``argv`` template, named ``slots``, and an explicit
    child environment. ``parameters`` and ``returns`` are kept as JSON-ready
    mappings because the executor validates against them verbatim.
    """

    name: str
    category: str
    description: str
    parameters: Mapping[str, Any]
    read_only: bool = True
    title: str | None = None
    returns: Mapping[str, Any] | None = None
    limits: Mapping[str, int] = field(default_factory=dict)
    exec_kind: str = "native"
    handler: str | None = None
    binary: str | None = None
    argv: tuple[str, ...] = ()
    slots: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    env: Mapping[str, str] = field(default_factory=dict)
    cwd: str | None = None
    cwd_slot: str | None = None
    stdin: str | None = None

    def __post_init__(self) -> None:
        """Detach mutable JSON objects so the catalog cannot be mutated later."""
        object.__setattr__(self, "parameters", copy.deepcopy(dict(self.parameters)))
        object.__setattr__(self, "limits", dict(self.limits))
        object.__setattr__(self, "argv", tuple(self.argv))
        object.__setattr__(self, "env", dict(self.env))
        object.__setattr__(
            self,
            "slots",
            {name: dict(slot) for name, slot in self.slots.items()},
        )
        if self.returns is not None:
            object.__setattr__(self, "returns", copy.deepcopy(dict(self.returns)))

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> CatalogTool:
        """Build a tool from one parsed ``tools[]`` element."""
        execution_raw = raw.get("exec")
        execution: Mapping[str, Any] = execution_raw if isinstance(execution_raw, Mapping) else {}
        kind = execution.get("kind")
        returns_raw = raw.get("returns")
        returns: Mapping[str, Any] | None = (
            returns_raw if isinstance(returns_raw, Mapping) else None
        )
        limits_raw = raw.get("limits")
        limits: Mapping[str, int] = limits_raw if isinstance(limits_raw, Mapping) else {}
        parameters_raw = raw.get("parameters")
        parameters: Mapping[str, Any] = (
            parameters_raw if isinstance(parameters_raw, Mapping) else {}
        )
        slots_raw = execution.get("slots")
        slots: Mapping[str, Mapping[str, str]] = slots_raw if isinstance(slots_raw, Mapping) else {}
        env_raw = execution.get("env")
        env: Mapping[str, str] = env_raw if isinstance(env_raw, Mapping) else {}
        title = raw.get("title")
        handler = execution.get("handler")
        binary = execution.get("binary")
        cwd = execution.get("cwd")
        cwd_slot = execution.get("cwd_slot")
        stdin = execution.get("stdin")
        argv_raw = execution.get("argv")
        argv = argv_raw if isinstance(argv_raw, (list, tuple)) else ()
        return cls(
            name=str(raw.get("name", "")),
            title=title if isinstance(title, str) else None,
            category=str(raw.get("category", "")),
            description=str(raw.get("description", "")),
            read_only=raw.get("read_only") is True,
            parameters=parameters,
            returns=returns,
            limits=limits,
            exec_kind=str(kind) if isinstance(kind, str) else "native",
            handler=handler if isinstance(handler, str) else None,
            binary=binary if isinstance(binary, str) else None,
            argv=tuple(item for item in argv if isinstance(item, str)),
            slots=slots,
            env=env,
            cwd=cwd if isinstance(cwd, str) else None,
            cwd_slot=cwd_slot if isinstance(cwd_slot, str) else None,
            stdin=stdin if isinstance(stdin, str) else None,
        )

    def to_openai_tool(self) -> dict[str, Any]:
        """Compatibility alias for ``projections.openai_chat.to_tool`` (D4).

        The adapter filters every ``x-*`` keyword out of the canonical schema,
        so the model payload no longer carries ``x-validator`` (model
        projections plan section 1.2). The import stays local: ``projections``
        imports the catalog types only under ``TYPE_CHECKING``, and a caller
        that never projects should not pay for the adapter (plan section 7).
        """
        from read_tools.projections.openai_chat import to_tool

        return to_tool(self)


@dataclass(frozen=True, slots=True)
class Catalog:
    """A validated, expanded catalog ready for dispatch or projection.

    ``policy`` is the constructed :class:`read_tools.policy.Policy`; the
    remaining policy members that only the executor needs (``child_env``,
    ``denied_env_patterns``, ``binary_allowlist``) are exposed directly so a
    host never re-reads the document mid-call (plan section 7.1).
    """

    schema_version: str
    metadata: Mapping[str, Any]
    policy: Policy
    limits_defaults: Mapping[str, int]
    tools: tuple[CatalogTool, ...]
    denied_env_patterns: tuple[str, ...] = ()
    child_env: Mapping[str, str] = field(default_factory=dict)
    binary_allowlist: tuple[str, ...] = ()
    deny_when_running_as_root: bool = True
    require_regular_file_for_read: bool = True
    output_sanitize: Mapping[str, bool] = field(default_factory=dict)
    _raw_document: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Detach the mutable members and freeze the sequence-shaped ones."""
        object.__setattr__(self, "metadata", copy.deepcopy(dict(self.metadata)))
        object.__setattr__(self, "limits_defaults", dict(self.limits_defaults))
        object.__setattr__(self, "tools", tuple(self.tools))
        object.__setattr__(self, "denied_env_patterns", tuple(self.denied_env_patterns))
        object.__setattr__(self, "child_env", dict(self.child_env))
        object.__setattr__(self, "binary_allowlist", tuple(self.binary_allowlist))
        object.__setattr__(self, "output_sanitize", dict(self.output_sanitize))
        object.__setattr__(self, "_raw_document", copy.deepcopy(dict(self._raw_document)))

    @property
    def document(self) -> dict[str, Any]:
        """Return a defensive deep copy of the expanded source document."""
        return copy.deepcopy(dict(self._raw_document))

    @property
    def tool_names(self) -> tuple[str, ...]:
        """Return every tool name in catalog order."""
        return tuple(tool.name for tool in self.tools)

    def tool(self, name: str) -> CatalogTool | None:
        """Return the tool with exactly ``name``, or ``None`` (plan step 2)."""
        for tool in self.tools:
            if tool.name == name:
                return tool
        return None

    def to_openai_tools(self) -> list[dict[str, Any]]:
        """Return the ``[{"type": "function", ...}]`` model payload (D4).

        One element per tool, in catalog order, each built by the chat
        completions adapter, so the private keywords are already gone.
        """
        return [tool.to_openai_tool() for tool in self.tools]

    @classmethod
    def from_document(
        cls,
        document: Mapping[str, Any],
        *,
        cwd: str | None = None,
        schema_path: str | Path | None = None,
        expected_tool_count: int = EXPECTED_TOOL_COUNT,
        implemented_validators: Iterable[str] = VALIDATOR_NAMES,
    ) -> Catalog:
        """Validate ``document`` and return the expanded :class:`Catalog`.

        ``cwd`` is the value substituted for ``{cwd}`` (default: the process
        working directory). ``schema_path`` defaults to the checked-in schema
        and exists so a host can pin its own copy. ``implemented_validators``
        lets a host declare a smaller validator set than the plan's seven; the
        loader then refuses the file rather than dispatching a parameter it
        cannot validate (plan section 5.2).
        """
        if not isinstance(document, Mapping):
            raise CatalogError(REASON_STRUCTURE, detail="document must be a JSON object")

        resolved_cwd = _resolve_cwd(cwd)
        schema = _load_schema(Path(schema_path) if schema_path is not None else DEFAULT_SCHEMA_PATH)
        _validate_schema(document, schema)

        expanded = _expand_document(document, resolved_cwd)
        _run_linter(expanded, expected_tool_count)
        version = _check_version(expanded.get("schema_version"))
        _check_implemented_validators(expanded, frozenset(implemented_validators))
        _check_allowlist_and_child_env(expanded)
        _check_cwd_slot(expanded)
        _check_defaults(expanded)

        policy_block = _mapping_or_empty(expanded.get("policy"))
        child_env = _string_mapping(policy_block.get("child_env"))
        denied_env_patterns = tuple(_strings(policy_block.get("denied_env_patterns")))
        try:
            policy = Policy(
                allowed_roots=tuple(_strings(policy_block.get("allowed_roots"))),
                denied_paths=tuple(_strings(policy_block.get("denied_paths"))),
                cwd=resolved_cwd,
                # ``command_available`` searches this PATH, never the host's:
                # the policy a handler receives must carry it (plan section 6).
                child_env=child_env,
                # The env-name tools filter with exactly these patterns; a
                # handler must not re-read the catalog mid-call.
                denied_env_patterns=denied_env_patterns,
            )
        except ValueError as exc:
            raise CatalogError(
                REASON_POLICY,
                path="$.policy",
                detail=type(exc).__name__,
            ) from exc

        raw_tools = expanded.get("tools")
        tools = tuple(
            CatalogTool.from_mapping(tool)
            for tool in (raw_tools if isinstance(raw_tools, list) else ())
            if isinstance(tool, Mapping)
        )
        _check_unique_names(tools)

        return cls(
            schema_version=version,
            metadata=_mapping_or_empty(expanded.get("catalog")),
            policy=policy,
            limits_defaults=_integer_mapping(expanded.get("limits_defaults")),
            tools=tools,
            denied_env_patterns=denied_env_patterns,
            child_env=child_env,
            binary_allowlist=tuple(_strings(policy_block.get("binary_allowlist"))),
            deny_when_running_as_root=policy_block.get("deny_when_running_as_root") is not False,
            require_regular_file_for_read=(
                policy_block.get("require_regular_file_for_read") is not False
            ),
            output_sanitize=_boolean_mapping(policy_block.get("output_sanitize")),
            _raw_document=expanded,
        )


def load_catalog(
    source: str | os.PathLike[str] | Mapping[str, Any],
    *,
    cwd: str | None = None,
    schema_path: str | Path | None = None,
    expected_tool_count: int = EXPECTED_TOOL_COUNT,
    implemented_validators: Iterable[str] = VALIDATOR_NAMES,
) -> Catalog:
    """Load and validate a catalog from a path or an already-parsed mapping.

    A path is read as UTF-8 and parsed as JSON; either failure becomes a
    :class:`CatalogError` rather than an ``OSError``/``JSONDecodeError`` escape,
    so a host has one exception type to handle.
    """
    if isinstance(source, Mapping):
        return Catalog.from_document(
            source,
            cwd=cwd,
            schema_path=schema_path,
            expected_tool_count=expected_tool_count,
            implemented_validators=implemented_validators,
        )

    path = Path(source)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CatalogError(REASON_READ, path=str(path), detail=type(exc).__name__) from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CatalogError(REASON_PARSE, path=str(path), detail=exc.msg) from exc
    return Catalog.from_document(
        document,
        cwd=cwd,
        schema_path=schema_path,
        expected_tool_count=expected_tool_count,
        implemented_validators=implemented_validators,
    )


def expand_placeholders(value: str, cwd: str) -> str:
    """Resolve ``{cwd}`` and a leading ``~`` in ``value`` (plan section 5.3)."""
    return os.path.expanduser(value.replace(CWD_PLACEHOLDER, cwd))


# ---------------------------------------------------------------------------
# Stage 1 -- schema
# ---------------------------------------------------------------------------


def _load_schema(path: Path) -> Mapping[str, Any]:
    """Read the JSON Schema document, converting failures to ``CatalogError``."""
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CatalogError(REASON_SCHEMA_READ, path=str(path), detail=type(exc).__name__) from exc
    except json.JSONDecodeError as exc:
        raise CatalogError(REASON_SCHEMA_READ, path=str(path), detail=exc.msg) from exc
    if not isinstance(schema, Mapping):
        raise CatalogError(REASON_SCHEMA_READ, path=str(path), detail="schema is not an object")
    return schema


def _validate_schema(document: Mapping[str, Any], schema: Mapping[str, Any]) -> None:
    """Raise ``CatalogError`` with every JSON Schema violation, deterministically ordered."""
    validator = Draft202012Validator(schema)
    errors = sorted(
        validator.iter_errors(document),
        key=lambda error: (tuple(str(part) for part in error.absolute_path), str(error.validator)),
    )
    if not errors:
        return
    violations = tuple(
        CatalogViolation(
            code="SCHEMA",
            path=_json_path(error.absolute_path),
            message=_truncate(str(error.message), 200),
        )
        for error in errors
    )
    raise CatalogError(REASON_SCHEMA, path=violations[0].path, violations=violations)


# ---------------------------------------------------------------------------
# Stage 2 -- placeholder expansion
# ---------------------------------------------------------------------------


def _expand_document(document: Mapping[str, Any], cwd: str) -> dict[str, Any]:
    """Return a deep copy with ``{cwd}``/``~`` resolved where the plan allows it.

    Only ``policy.allowed_roots`` and ``sandboxed-path`` parameter defaults may
    contain placeholders; a ``{cwd}`` inside a glob pattern or query default is
    left alone (plan section 15 forbids ``~`` expansion in a pattern).
    """
    expanded = copy.deepcopy(dict(document))

    policy = expanded.get("policy")
    if isinstance(policy, dict):
        roots = policy.get("allowed_roots")
        if isinstance(roots, list):
            policy["allowed_roots"] = [
                expand_placeholders(root, cwd) if isinstance(root, str) else root for root in roots
            ]

    tools = expanded.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            parameters = tool.get("parameters")
            if isinstance(parameters, dict):
                _expand_parameter_defaults(parameters, cwd)
    return expanded


def _expand_parameter_defaults(schema: dict[str, Any], cwd: str) -> None:
    """Resolve placeholders in ``sandboxed-path`` defaults, recursively."""
    if schema.get("x-validator") == "sandboxed-path" and isinstance(schema.get("default"), str):
        schema["default"] = expand_placeholders(schema["default"], cwd)
    for key in ("properties",):
        nested = schema.get(key)
        if isinstance(nested, dict):
            for subschema in nested.values():
                if isinstance(subschema, dict):
                    _expand_parameter_defaults(subschema, cwd)
    for key in ("items", "additionalProperties"):
        nested = schema.get(key)
        if isinstance(nested, dict):
            _expand_parameter_defaults(nested, cwd)


# ---------------------------------------------------------------------------
# Stage 3 -- linter
# ---------------------------------------------------------------------------


def _run_linter(document: Mapping[str, Any], expected_tool_count: int) -> None:
    """Run ``tools/lint_catalog.py`` over ``document`` and refuse any violation.

    Imported lazily: the linter lives beside the schema in the repository, not
    in the installed package, and a host that only projects an already-built
    :class:`Catalog` never needs it.
    """
    try:
        from tools.lint_catalog import lint_catalog
    except ImportError as exc:  # pragma: no cover - repository layout is fixed
        raise CatalogError(REASON_LINTER_UNAVAILABLE, detail=type(exc).__name__) from exc

    violations = tuple(
        CatalogViolation(code=violation.code, path=violation.path, message=violation.message)
        for violation in lint_catalog(document, expected_tool_count=expected_tool_count)
    )
    if violations:
        raise CatalogError(REASON_LINTER, path=violations[0].path, violations=violations)


# ---------------------------------------------------------------------------
# Stage 4 -- version policy
# ---------------------------------------------------------------------------


def _check_version(value: object) -> str:
    """Apply the SemVer loader rules of plan section 5.1 and return the version."""
    if not isinstance(value, str):
        raise CatalogError(REASON_VERSION, path="$.schema_version", detail="not a string")
    parsed = _SEMVER_RE.match(value)
    if parsed is None:
        raise CatalogError(REASON_VERSION, path="$.schema_version", detail="not SemVer")
    major = int(parsed["major"])
    minor = int(parsed["minor"])
    if major != SUPPORTED_MAJOR:
        raise CatalogError(
            REASON_VERSION,
            path="$.schema_version",
            detail=f"major {major} is not supported (loader implements {SUPPORTED_MAJOR})",
        )
    if minor != SUPPORTED_MINOR:
        _LOGGER.warning(
            "catalog schema_version %s differs from loader %s in minor version; loading anyway",
            value,
            SUPPORTED_SCHEMA_VERSION,
        )
    return value


# ---------------------------------------------------------------------------
# Stage 5 -- host cross-checks
# ---------------------------------------------------------------------------


def _check_implemented_validators(
    document: Mapping[str, Any],
    implemented: frozenset[str],
) -> None:
    """Refuse any parameter or slot naming a validator this host cannot run."""
    for index, tool in _tool_mappings(document):
        base = f"$.tools[{index}]"
        execution = tool.get("exec")
        slots = execution.get("slots") if isinstance(execution, Mapping) else None
        if isinstance(slots, Mapping):
            for slot_name, raw_slot in slots.items():
                if not isinstance(raw_slot, Mapping):
                    continue
                validator = raw_slot.get("validator")
                if isinstance(validator, str) and validator not in implemented:
                    raise _validator_error(f"{base}.exec.slots.{slot_name}.validator", validator)

        parameters = tool.get("parameters")
        properties = parameters.get("properties") if isinstance(parameters, Mapping) else None
        if not isinstance(properties, Mapping):
            continue
        for parameter_name, subschema in properties.items():
            if not isinstance(parameter_name, str):
                continue
            for path, schema in _walk_parameter_schemas(
                subschema, f"{base}.parameters.properties.{parameter_name}"
            ):
                validator = schema.get("x-validator")
                if isinstance(validator, str) and validator not in implemented:
                    raise _validator_error(f"{path}.x-validator", validator)


def _validator_error(path: str, validator: str) -> CatalogError:
    """Build the refusal for an ``x-validator`` this host does not implement."""
    return CatalogError(
        REASON_VALIDATOR,
        path=path,
        violations=(CatalogViolation(code="VALIDATOR", path=path, message=validator),),
        detail=validator,
    )


def _check_allowlist_and_child_env(document: Mapping[str, Any]) -> None:
    """Cross-check the binary allowlist and the child ``PATH`` (plan sections 5.3, T10)."""
    policy = _mapping_or_empty(document.get("policy"))
    allowlist = _strings(policy.get("binary_allowlist"))

    for index, binary in enumerate(allowlist):
        if not binary or "/" in binary:
            raise CatalogError(
                REASON_ALLOWLIST,
                path=f"$.policy.binary_allowlist[{index}]",
                violations=(
                    CatalogViolation(
                        code="ALLOWLIST",
                        path=f"$.policy.binary_allowlist[{index}]",
                        message="must be a bare program name, not a path",
                    ),
                ),
            )

    allowed = set(allowlist)
    for index, tool in _tool_mappings(document):
        execution = tool.get("exec")
        if not isinstance(execution, Mapping) or execution.get("kind") != "argv":
            continue
        binary = execution.get("binary")
        if not isinstance(binary, str) or binary not in allowed:
            raise CatalogError(
                REASON_ALLOWLIST,
                path=f"$.tools[{index}].exec.binary",
                violations=(
                    CatalogViolation(
                        code="ALLOWLIST",
                        path=f"$.tools[{index}].exec.binary",
                        message="binary is not in policy.binary_allowlist",
                    ),
                ),
            )

    child_env = _string_mapping(policy.get("child_env"))
    path_value = child_env.get("PATH")
    if path_value is None:
        return
    for index, entry in enumerate(path_value.split(":")):
        normalized = os.path.normpath(entry) if entry else entry
        if not entry or not os.path.isabs(entry) or normalized in _UNSAFE_PATH_DIRECTORIES:
            raise CatalogError(
                REASON_POLICY,
                path=f"$.policy.child_env.PATH[{index}]",
                violations=(
                    CatalogViolation(
                        code="PATH",
                        path=f"$.policy.child_env.PATH[{index}]",
                        message=(
                            "child PATH entries must be absolute and must not be "
                            "/bin, /sbin, /lib or /lib64 (symlinks on merged-/usr)"
                        ),
                    ),
                ),
            )


def _check_cwd_slot(document: Mapping[str, Any]) -> None:
    """Require ``cwd_slot`` to name a required path parameter (v1.1 section 3.1).

    The linter reports the same condition first when it runs; this cross-check
    is defence in depth, exactly like the binary-allowlist check, so a host
    with a pinned linter cannot load a tool whose child working directory is
    taken from a value the path policy never validated. ``cwd`` and
    ``cwd_slot`` are mutually exclusive: the literal directory would silently
    win or lose depending on the runner (finding F18).
    """
    for index, tool in _tool_mappings(document):
        execution = tool.get("exec")
        if not isinstance(execution, Mapping) or execution.get("kind") != "argv":
            continue
        raw_slot = execution.get("cwd_slot")
        if raw_slot is None:
            continue
        path = f"$.tools[{index}].exec.cwd_slot"

        if "cwd" in execution:
            raise _cwd_slot_error(path, "cwd and cwd_slot are mutually exclusive")
        if not isinstance(raw_slot, str) or not raw_slot:
            raise _cwd_slot_error(path, "cwd_slot must be a non-empty string")

        parameters = tool.get("parameters")
        parameter_block = parameters if isinstance(parameters, Mapping) else {}
        required = _strings(parameter_block.get("required"))
        properties = _mapping_or_empty(parameter_block.get("properties"))
        parameter = properties.get(raw_slot)
        validator = parameter.get("x-validator") if isinstance(parameter, Mapping) else None
        if raw_slot not in required or validator != "sandboxed-path":
            raise _cwd_slot_error(
                path,
                "cwd_slot must name a required parameter whose x-validator is sandboxed-path",
            )


def _cwd_slot_error(path: str, message: str) -> CatalogError:
    """Build the refusal for an invalid ``exec.cwd_slot`` declaration."""
    return CatalogError(
        REASON_CWD_SLOT,
        path=path,
        violations=(CatalogViolation(code="CWD_SLOT", path=path, message=message),),
    )


def _check_defaults(document: Mapping[str, Any]) -> None:
    """Assert every parameter default satisfies its own constraints (section 7.1)."""
    for index, tool in _tool_mappings(document):
        parameters = tool.get("parameters")
        properties = parameters.get("properties") if isinstance(parameters, Mapping) else None
        if not isinstance(properties, Mapping):
            continue
        for parameter_name, subschema in properties.items():
            if not isinstance(parameter_name, str):
                continue
            for path, schema in _walk_parameter_schemas(
                subschema, f"$.tools[{index}].parameters.properties.{parameter_name}"
            ):
                if "default" not in schema:
                    continue
                problem = _default_problem(schema, schema["default"])
                if problem is not None:
                    raise CatalogError(
                        REASON_DEFAULT,
                        path=f"{path}.default",
                        violations=(
                            CatalogViolation(
                                code="DEFAULT",
                                path=f"{path}.default",
                                message=problem,
                            ),
                        ),
                    )


def _default_problem(schema: Mapping[str, Any], value: object) -> str | None:
    """Return why ``value`` fails ``schema``'s own constraints, or ``None``."""
    declared = schema.get("type")
    types = [declared] if isinstance(declared, str) else _strings(declared)
    if types and not any(_matches_json_type(value, name) for name in types):
        return f"default does not match declared type {types}"

    if "const" in schema and not _json_equal(value, schema["const"]):
        return "default does not equal the declared const"
    enum = schema.get("enum")
    if isinstance(enum, list) and not any(_json_equal(value, member) for member in enum):
        return "default is not one of the declared enum members"

    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if isinstance(minimum, (int, float)) and value < minimum:
            return f"default is below minimum {minimum}"
        if isinstance(maximum, (int, float)) and value > maximum:
            return f"default is above maximum {maximum}"
        return None
    if isinstance(value, str):
        min_length = schema.get("minLength")
        max_length = schema.get("maxLength")
        if isinstance(min_length, int) and len(value) < min_length:
            return f"default is shorter than minLength {min_length}"
        if isinstance(max_length, int) and len(value) > max_length:
            return f"default is longer than maxLength {max_length}"
        pattern = schema.get("pattern")
        if isinstance(pattern, str):
            try:
                if re.search(pattern, value) is None:
                    return "default does not match the declared pattern"
            except re.error:
                return "declared pattern is not a valid regular expression"
        return None
    if isinstance(value, list):
        min_items = schema.get("minItems")
        max_items = schema.get("maxItems")
        if isinstance(min_items, int) and len(value) < min_items:
            return f"default has fewer than minItems {min_items}"
        if isinstance(max_items, int) and len(value) > max_items:
            return f"default has more than maxItems {max_items}"
    return None


def _check_unique_names(tools: Iterable[CatalogTool]) -> None:
    """Defensive duplicate check; the linter normally reports it first."""
    seen: set[str] = set()
    for tool in tools:
        if tool.name in seen:
            raise CatalogError(REASON_DUPLICATE, path=tool.name)
        seen.add(tool.name)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _resolve_cwd(cwd: str | None) -> str:
    """Return an absolute ``{cwd}`` value, defaulting to the process directory."""
    value = cwd if cwd is not None else os.getcwd()
    return os.path.abspath(value)


def _tool_mappings(document: Mapping[str, Any]) -> Iterator[tuple[int, Mapping[str, Any]]]:
    """Yield ``(index, tool)`` for every object in ``tools``."""
    tools = document.get("tools")
    if not isinstance(tools, list):
        return
    for index, tool in enumerate(tools):
        if isinstance(tool, Mapping):
            yield index, tool


def _walk_parameter_schemas(
    schema: object,
    path: str,
) -> Iterator[tuple[str, Mapping[str, Any]]]:
    """Yield ``(json_path, subschema)`` for a parameter schema and its children."""
    if not isinstance(schema, Mapping):
        return
    yield path, schema
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for name, subschema in properties.items():
            if isinstance(name, str):
                yield from _walk_parameter_schemas(subschema, f"{path}.properties.{name}")
    items = schema.get("items")
    if isinstance(items, Mapping):
        yield from _walk_parameter_schemas(items, f"{path}.items")
    additional = schema.get("additionalProperties")
    if isinstance(additional, Mapping):
        yield from _walk_parameter_schemas(additional, f"{path}.additionalProperties")


def _matches_json_type(value: object, name: str) -> bool:
    """Return whether ``value`` is the named JSON type (``bool`` is not an int)."""
    if name == "string":
        return isinstance(value, str)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "array":
        return isinstance(value, list)
    if name == "object":
        return isinstance(value, Mapping)
    if name == "null":
        return value is None
    return True


def _json_equal(left: object, right: object) -> bool:
    """Compare two JSON values without Python's ``True == 1`` collapse."""
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def _json_path(parts: Iterable[object]) -> str:
    """Render a jsonschema ``absolute_path`` as a ``$.a[0].b`` pointer string."""
    path = "$"
    for part in parts:
        if isinstance(part, int):
            path = f"{path}[{part}]"
        elif isinstance(part, str) and part.isidentifier():
            path = f"{path}.{part}"
        else:
            rendered = str(part).replace("'", "\\'")
            path = f"{path}['{rendered}']"
    return path


def _truncate(text: str, limit: int) -> str:
    """Truncate diagnostic text to ``limit`` characters."""
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def _mapping_or_empty(value: object) -> Mapping[str, Any]:
    """Return ``value`` as a string-keyed mapping, or an empty mapping."""
    if not isinstance(value, Mapping):
        return {}
    return {key: item for key, item in value.items() if isinstance(key, str)}


def _strings(value: object) -> list[str]:
    """Return the strings of a JSON array, ignoring every other member."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _string_mapping(value: object) -> dict[str, str]:
    """Return a mapping of string keys to string values, dropping the rest."""
    if not isinstance(value, Mapping):
        return {}
    return {
        key: item for key, item in value.items() if isinstance(key, str) and isinstance(item, str)
    }


def _integer_mapping(value: object) -> dict[str, int]:
    """Return a mapping of string keys to JSON integers, dropping the rest."""
    if not isinstance(value, Mapping):
        return {}
    return {
        key: item
        for key, item in value.items()
        if isinstance(key, str) and isinstance(item, int) and not isinstance(item, bool)
    }


def _boolean_mapping(value: object) -> dict[str, bool]:
    """Return a mapping of string keys to booleans, dropping the rest."""
    if not isinstance(value, Mapping):
        return {}
    return {
        key: item for key, item in value.items() if isinstance(key, str) and isinstance(item, bool)
    }
