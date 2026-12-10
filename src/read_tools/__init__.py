"""Read-only inspection tools for a local Linux system.

The package implements the reference executor for the language-neutral catalog
described by ``docs/research/read-only-tool-catalog-plan.md``. Two invariants
shape it:

* **Nothing is written** — not by a tool and not by the harness. Audit records
  live in a bounded in-memory ring buffer (plan R6, section 7.1 step 9).
* **Nothing is trusted** — every argument is re-validated by the executor
  before any syscall, so the JSON Schema constrains the model while the
  executor constrains reality (plan P5).

The response envelope, sandboxed path policy, §7.2 parameter validators, the
catalog loader (schema + linter validation, ``{cwd}``/``~`` expansion, and the
model projections), the dispatch pipeline with its in-memory audit trail, and
the sixteen native/argv handlers of the shipped catalog are implemented; the
public API is re-exported here so host programs import from one place:

    >>> from read_tools import Envelope, ErrorCode
    >>> Envelope.failure("read_file", ErrorCode.E_PATH_REFUSED).to_dict()["error"]["code"]
    'E_PATH_REFUSED'

The provider spec exporter (:mod:`read_tools.export`) is a build tool rather
than part of this runtime API: it is intentionally not re-exported here (export
plan E5), so a host that imports this package never inherits a
filesystem-writing function by accident. Generate or verify ``specs/`` with the
``export`` subcommand of :mod:`read_tools.cli` instead.
"""

from __future__ import annotations

from read_tools.catalog import (
    CWD_PLACEHOLDER,
    DEFAULT_SCHEMA_PATH,
    EXPECTED_TOOL_COUNT,
    SUPPORTED_SCHEMA_VERSION,
    Catalog,
    CatalogError,
    CatalogTool,
    CatalogViolation,
    expand_placeholders,
    load_catalog,
)
from read_tools.envelope import (
    ERRNO_TO_CODE,
    ERROR_MESSAGES,
    Envelope,
    ErrorCode,
    ErrorPayload,
    Meta,
    code_for_errno,
    code_for_os_error,
    error_from_os_error,
)
from read_tools.executor import (
    ARGV_CHUNK_BYTES,
    ARGV_KILL_GRACE_SECONDS,
    AUDIT_CAPACITY,
    AuditOutcome,
    AuditRecord,
    BoundedCommandRunner,
    CommandRunner,
    Deadline,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
    build_argv,
    merge_limits,
)
from read_tools.policy import (
    MAX_PATH_LENGTH,
    MAX_PATTERN_LENGTH,
    DenyMatch,
    InvalidPattern,
    PathRefused,
    Policy,
    RefusalReason,
    denies,
    first_deny,
    is_valid_pattern,
    match,
    validate_pattern,
)
from read_tools.registry import (
    Handler,
    HandlerNotFound,
    HandlerRegistry,
    RegistryError,
)
from read_tools.validate import (
    MAX_ENV_NAME_LENGTH,
    MAX_GIT_REVISION_LENGTH,
    MAX_QUERY_LENGTH,
    MAX_REPO_RELATIVE_PATH_LENGTH,
    MAX_SYSTEMD_UNIT_LENGTH,
    VALIDATOR_NAMES,
    ValidationError,
    ValidatorName,
    is_implemented_validator,
    validate_bounded_int,
    validate_enum_token,
    validate_env_name,
    validate_git_revision,
    validate_glob_pattern,
    validate_parameter,
    validate_query_string,
    validate_repo_relative_path,
    validate_sandboxed_path,
    validate_systemd_unit_name,
)

__all__ = [
    "ARGV_CHUNK_BYTES",
    "ARGV_KILL_GRACE_SECONDS",
    "AUDIT_CAPACITY",
    "CWD_PLACEHOLDER",
    "DEFAULT_SCHEMA_PATH",
    "ERRNO_TO_CODE",
    "ERROR_MESSAGES",
    "EXPECTED_TOOL_COUNT",
    "MAX_ENV_NAME_LENGTH",
    "MAX_GIT_REVISION_LENGTH",
    "MAX_PATH_LENGTH",
    "MAX_PATTERN_LENGTH",
    "MAX_QUERY_LENGTH",
    "MAX_REPO_RELATIVE_PATH_LENGTH",
    "MAX_SYSTEMD_UNIT_LENGTH",
    "SUPPORTED_SCHEMA_VERSION",
    "VALIDATOR_NAMES",
    "AuditOutcome",
    "AuditRecord",
    "BoundedCommandRunner",
    "Catalog",
    "CatalogError",
    "CatalogTool",
    "CatalogViolation",
    "CommandRunner",
    "Deadline",
    "DenyMatch",
    "DispatchContext",
    "Envelope",
    "ErrorCode",
    "ErrorPayload",
    "ExecutionError",
    "Executor",
    "Handler",
    "HandlerNotFound",
    "HandlerRegistry",
    "HandlerResult",
    "InvalidPattern",
    "Meta",
    "PathRefused",
    "Policy",
    "RefusalReason",
    "RegistryError",
    "ValidationError",
    "ValidatorName",
    "build_argv",
    "code_for_errno",
    "code_for_os_error",
    "denies",
    "error_from_os_error",
    "expand_placeholders",
    "first_deny",
    "is_implemented_validator",
    "is_valid_pattern",
    "load_catalog",
    "match",
    "merge_limits",
    "validate_bounded_int",
    "validate_enum_token",
    "validate_env_name",
    "validate_git_revision",
    "validate_glob_pattern",
    "validate_parameter",
    "validate_pattern",
    "validate_query_string",
    "validate_repo_relative_path",
    "validate_sandboxed_path",
    "validate_systemd_unit_name",
]
