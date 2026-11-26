"""Logical handler-id to callable registry (plan sections 5.1, 7.1, 8).

``tools[].exec.handler`` is a *logical* identifier such as
``filesystem.read_file`` — never an import path (plan section 5.1). That keeps
the catalog language-neutral but pushes resolution to each host. This module
is the reference Python host's resolution table:

    registry = HandlerRegistry()
    registry.register("filesystem.read_file", read_file)
    handler = registry.require("filesystem.read_file")

The registry is deliberately dumb and side-effect free. It performs no import,
no discovery, and no I/O: a handler exists only because the host called
:meth:`HandlerRegistry.register`. That mirrors the catalog's trust model — the
document names a capability, the host decides whether it exists.

Handler ids are validated lexically so an accidental import path
(``read_tools.native.files:read_file``), a filesystem path, or an empty string
fails at registration time instead of at dispatch time. A duplicate id is an
error rather than an overwrite: silently replacing a handler would let an
unrelated module change what a catalog name means.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from read_tools.executor import DispatchContext, HandlerResult

__all__ = [
    "Handler",
    "HandlerNotFound",
    "HandlerRegistry",
    "RegistryError",
]

#: What a registered native handler must accept and may return. ``Any`` is used
#: at runtime so this module stays import-free; :mod:`read_tools.executor`
#: documents the concrete return contract (``HandlerResult`` or a mapping).
Handler = Callable[["DispatchContext"], "HandlerResult | Mapping[str, Any]"]

#: A single dotted identifier; each segment starts with a letter. This accepts
#: ``filesystem.read_file`` and rejects ``read_tools.native.files:read_file``,
#: ``/tmp/handler``, ``filesystem/read_file`` and ``""``.
_HANDLER_ID_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*\Z")


class RegistryError(ValueError):
    """A handler could not be registered: bad id, duplicate, or bad callable."""


class HandlerNotFound(LookupError):
    """No handler is registered under the requested logical id.

    The executor turns this into ``E_INTERNAL``: the catalog is well formed but
    the host did not provide the capability, which is a wiring bug, not a tool
    failure. ``handler_id`` is auditable data, never part of the wire message.
    """

    def __init__(self, handler_id: str) -> None:
        self.handler_id = handler_id
        super().__init__(f"no handler registered for {handler_id!r}")


class HandlerRegistry:
    """A small, explicit mapping from logical handler id to callable.

    The class is mutable by design — a host wires its handlers once at startup
    — but every mutation is checked. Iteration yields ids in registration order
    so a diagnostic listing is deterministic for a given wiring order.
    """

    __slots__ = ("_handlers",)

    def __init__(self, handlers: Mapping[str, Handler] | None = None) -> None:
        """Create a registry, optionally populated from ``handlers``."""
        self._handlers: dict[str, Handler] = {}
        if handlers is not None:
            for handler_id, handler in handlers.items():
                self.register(handler_id, handler)

    def register(self, handler_id: str, handler: Handler) -> None:
        """Register ``handler`` under ``handler_id``.

        Raises :class:`RegistryError` for an invalid id, a non-callable, or an
        id that is already registered. The error messages never echo arbitrary
        handler source or runtime values.
        """
        if not isinstance(handler_id, str) or _HANDLER_ID_RE.fullmatch(handler_id) is None:
            raise RegistryError("handler id must be a dotted logical identifier")
        if not callable(handler):
            raise RegistryError(f"handler for {handler_id!r} is not callable")
        if handler_id in self._handlers:
            raise RegistryError(f"handler {handler_id!r} is already registered")
        self._handlers[handler_id] = handler

    def unregister(self, handler_id: str) -> bool:
        """Remove ``handler_id``; return whether it was present."""
        return self._handlers.pop(handler_id, None) is not None

    def get(self, handler_id: str) -> Handler | None:
        """Return the handler for ``handler_id``, or ``None``."""
        return self._handlers.get(handler_id)

    def require(self, handler_id: str) -> Handler:
        """Return the handler for ``handler_id`` or raise :class:`HandlerNotFound`."""
        handler = self._handlers.get(handler_id)
        if handler is None:
            raise HandlerNotFound(handler_id)
        return handler

    def copy(self) -> HandlerRegistry:
        """Return an independent registry with the same handlers."""
        return HandlerRegistry(self._handlers)

    @property
    def names(self) -> tuple[str, ...]:
        """Return registered handler ids in registration order."""
        return tuple(self._handlers)

    def __contains__(self, handler_id: object) -> bool:
        """Return whether ``handler_id`` is registered."""
        return handler_id in self._handlers

    def __len__(self) -> int:
        """Return the number of registered handlers."""
        return len(self._handlers)

    def __iter__(self) -> Iterator[str]:
        """Iterate over registered handler ids in registration order."""
        return iter(self._handlers)

    def __repr__(self) -> str:
        """Return a diagnostic representation that contains ids only."""
        return f"HandlerRegistry({list(self._handlers)!r})"
