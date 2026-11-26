"""Read-only inspection tools for a local Linux system.

The package implements the reference executor for the language-neutral catalog
described by ``docs/research/read-only-tool-catalog-plan.md``. Two invariants
shape it:

* **Nothing is written** — not by a tool and not by the harness. Audit records
  live in a bounded in-memory ring buffer (plan R6, section 7.1 step 9).
* **Nothing is trusted** — every argument is re-validated by the executor
  before any syscall, so the JSON Schema constrains the model while the
  executor constrains reality (plan P5).

Only the response envelope is implemented so far; the public API is re-exported
here so host programs import from one place:

    >>> from read_tools import Envelope, ErrorCode
    >>> Envelope.failure("read_file", ErrorCode.E_PATH_REFUSED).to_dict()["error"]["code"]
    'E_PATH_REFUSED'
"""

from __future__ import annotations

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

__all__ = [
    "ERRNO_TO_CODE",
    "ERROR_MESSAGES",
    "Envelope",
    "ErrorCode",
    "ErrorPayload",
    "Meta",
    "code_for_errno",
    "code_for_os_error",
    "error_from_os_error",
]
