"""The projection refusal type (plan v1 §4, D11, D13).

Every adapter refuses by raising exactly one type. It lives in its own private
module so ``projections/_schema.py`` can raise it without importing the package
that imports ``_schema`` (D13: no import cycle, either load order).

``ProjectionError`` is deliberately *not* an envelope code. A refusal here means
the host asked for a payload its target cannot express — a wiring error caught
at projection time, not a tool failure. It therefore never becomes an
``ErrorCode`` and never reaches a response envelope (plan v1 §1.1, D11).

The three attributes are the whole message channel: ``reason`` is a short tag
composed by our own code (at most a keyword or a property *name*, never a
schema *value*), plus the provider and tool identifiers. No default, no
description, no enum member and no ``default`` value can reach ``str()``, so the
message is safe to log — the same discipline ``CatalogError`` follows (v2 R12).
"""

from __future__ import annotations

__all__ = ["ProjectionError"]


class ProjectionError(ValueError):
    """A model-visible payload cannot be produced for the requested provider.

    ``provider`` and ``tool_name`` are ``None`` only for a context-free refusal
    raised by ``projections._schema.public_schema``, which receives neither; the
    calling adapter catches it and re-raises the same ``reason`` with both
    filled in (plan v1 §3.2, §4).

    The message is built by this class, never passed in, so a caller cannot
    append schema content to it.
    """

    def __init__(
        self,
        reason: str,
        *,
        provider: str | None = None,
        tool_name: str | None = None,
    ) -> None:
        self.reason = reason
        self.provider = provider
        self.tool_name = tool_name
        super().__init__(self._message())

    def _message(self) -> str:
        """Compose the log-safe message from the three identifiers only."""
        message = f"projection refused ({self.reason})"
        if self.provider is not None:
            message += f" for provider {self.provider!r}"
        if self.tool_name is not None:
            message += f", tool {self.tool_name!r}"
        return message
