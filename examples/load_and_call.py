"""Offline (optionally live) load-and-call example for the tool catalog.

This is the replacement for the ``while True`` model loop in
``docs/research/tool.py`` (plan section 2, Step 13, finding M16). It answers the
original prompt -- "How much free disk space do I have left?" -- end to end
without a network, a model server, or a shell:

1. load ``tools/tools.json`` through :func:`read_tools.catalog.load_catalog`, so
   the document is schema-validated, linter-clean and placeholder-expanded;
2. project it with ``Catalog.to_openai_tools()``, the payload a chat-completions
   request carries;
3. ask a *transport* for the next assistant message. Offline the transport is
   :class:`RecordedTransport`, which replays the recorded ``disk_usage`` tool
   call in ``examples/fixtures/disk_usage_tool_call.json``;
4. dispatch every tool call through
   :meth:`read_tools.executor.Executor.dispatch`, never through a shell;
5. append the envelope as a ``role: "tool"`` message and ask again, so the
   transport can produce the final answer;
6. print every envelope as JSON plus the assistant's answer.

Usage::

    uv run python examples/load_and_call.py
    uv run python examples/load_and_call.py --live \\
        --base-url http://127.0.0.1:8000/v1 --model local-model

``--live`` talks to a local OpenAI-compatible ``/chat/completions`` endpoint
using the standard library only; the default stays fully offline, so
acceptance criterion 7 does not require a server. The module never imports
``subprocess`` and never passes a string to a process call: the only execution
door is the executor's own bounded argv runner, and ``disk_usage`` is native.

Live mode reads ``READ_TOOLS_LLM_BASE_URL``, ``READ_TOOLS_LLM_MODEL`` and
``READ_TOOLS_LLM_API_KEY``; both modes honour ``READ_TOOLS_CATALOG`` and
``READ_TOOLS_CATALOG_PATH`` for the catalog path.

Exit status: ``0`` when every dispatch succeeded, ``1`` when a tool returned an
error envelope, ``2`` for a catalog, fixture or transport failure.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, TextIO

_REPO_ROOT: Final = Path(__file__).resolve().parents[1]
_SRC = _REPO_ROOT / "src"
for _entry in (str(_SRC), str(_REPO_ROOT)):
    # The package is not installed (``package = false``) and the catalog linter
    # lives at ``tools/lint_catalog.py``; a script run needs the same two paths
    # pytest and pyright already provide.
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from read_tools.catalog import (  # noqa: E402  (path bootstrap above)
    DEFAULT_SCHEMA_PATH,
    CatalogError,
    expand_placeholders,
    load_catalog,
)
from read_tools.cli import build_executor, catalog_path_from_env  # noqa: E402
from read_tools.envelope import Envelope  # noqa: E402
from read_tools.executor import Executor  # noqa: E402

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_FIXTURE_PATH",
    "DEFAULT_MODEL",
    "EXIT_CATALOG_ERROR",
    "EXIT_OK",
    "EXIT_TOOL_ERROR",
    "FOLLOW_UP_TEMPLATE",
    "MAX_ROUNDS",
    "PROMPT",
    "ConversationResult",
    "ExampleError",
    "HttpTransport",
    "RecordedTransport",
    "Transport",
    "build_parser",
    "build_transport",
    "load_recorded_fixture",
    "main",
    "run_conversation",
]

#: The prompt from ``docs/research/tool.py``, replayed verbatim.
PROMPT: Final = "How much free disk space do I have left?"

#: Recorded assistant turn used by :class:`RecordedTransport`.
DEFAULT_FIXTURE_PATH: Final = (
    Path(__file__).resolve().parent / "fixtures" / "disk_usage_tool_call.json"
)

#: Defaults for ``--live``: a local OpenAI-compatible server, never a cloud one.
DEFAULT_BASE_URL: Final = "http://127.0.0.1:8000/v1"
DEFAULT_MODEL: Final = "local-model"

ENV_BASE_URL: Final = "READ_TOOLS_LLM_BASE_URL"
ENV_MODEL: Final = "READ_TOOLS_LLM_MODEL"
ENV_API_KEY: Final = "READ_TOOLS_LLM_API_KEY"

#: Chat rounds before the example gives up on a transport that never answers.
MAX_ROUNDS: Final = 8

#: Sentence the offline stub composes from the tool envelope. The fixture holds
#: the recorded *call*; the follow-up text is deterministic and server-free.
FOLLOW_UP_TEMPLATE: Final = (
    "disk_usage reports {free_human} free of {total_human} on {path} "
    "({available_human} available to unprivileged users)."
)

EXIT_OK: Final = 0
EXIT_TOOL_ERROR: Final = 1
EXIT_CATALOG_ERROR: Final = 2

Message = dict[str, Any]


class ExampleError(RuntimeError):
    """A fixture, transport reply or endpoint failure the example can report.

    The message is written to stderr; it never carries file contents, and the
    catalog loader's own refusals travel as :class:`CatalogError`.
    """


class Transport:
    """Minimal chat-completion transport: messages in, one assistant message out.

    The protocol mirrors ``POST /chat/completions``: the reply is the
    ``message`` object of the first choice, including any ``tool_calls``.
    """

    def complete(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Mapping[str, Any]],
    ) -> Message:
        """Return the next assistant message for ``messages``."""
        raise NotImplementedError


class RecordedTransport(Transport):
    """Offline stub replaying one recorded tool-call message.

    The first request returns the recorded assistant turn; the second reads the
    ``role: "tool"`` message the conversation appended and renders a fixed
    sentence from the envelope. No network, no model, no child process.
    """

    __slots__ = ("_recorded_call", "_replayed")

    def __init__(self, fixture: Mapping[str, Any]) -> None:
        """Bind the recorded assistant turn from ``fixture``."""
        call = fixture.get("tool_call")
        if not isinstance(call, Mapping):
            raise ExampleError("recorded fixture has no tool_call object")
        self._recorded_call = copy.deepcopy(dict(call))
        self._replayed = False

    def complete(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Mapping[str, Any]],
    ) -> Message:
        """Return the recorded call once, then the stub's follow-up sentence."""
        del tools
        if not self._replayed:
            self._replayed = True
            return copy.deepcopy(self._recorded_call)
        return {"role": "assistant", "content": _follow_up_text(messages)}


class HttpTransport(Transport):
    """Talk to a local OpenAI-compatible ``/chat/completions`` endpoint.

    Standard library only, so ``--live`` adds no dependency. The opener is a
    seam: tests pass a fake and exercise request construction and reply parsing
    without a socket.
    """

    __slots__ = ("_api_key", "_base_url", "_model", "_open", "_timeout")

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout: float = 30.0,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        """Store the endpoint, model and the ``urlopen``-shaped opener."""
        if not base_url:
            raise ExampleError("--live needs a base URL")
        if not model:
            raise ExampleError("--live needs a model name")
        self._base_url = base_url
        self._api_key = api_key
        self._model = model
        self._timeout = timeout
        self._open = opener if opener is not None else urllib.request.urlopen

    @property
    def endpoint(self) -> str:
        """Return the full chat-completions URL."""
        return f"{self._base_url.rstrip('/')}/chat/completions"

    def complete(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Mapping[str, Any]],
    ) -> Message:
        """POST one completion request and return its assistant message."""
        payload = {
            "model": self._model,
            "messages": list(messages),
            "tools": list(tools),
            "tool_choice": "auto",
            "temperature": 0,
        }
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        request = urllib.request.Request(
            self.endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with self._open(request, timeout=self._timeout) as response:
                body = response.read()
        except (urllib.error.URLError, OSError) as exc:
            raise ExampleError(f"cannot reach {self.endpoint}: {type(exc).__name__}") from exc
        try:
            completion = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ExampleError("endpoint returned a non-JSON response") from exc
        return _first_message(completion)


@dataclass(frozen=True, slots=True)
class ConversationResult:
    """Everything one prompt produced: the transcript, envelopes and answer."""

    prompt: str
    messages: tuple[Message, ...]
    envelopes: tuple[Envelope, ...] = ()
    answer: str | None = None

    @property
    def ok(self) -> bool:
        """Return ``True`` when the conversation dispatched no failed call."""
        return all(envelope.ok for envelope in self.envelopes)


def load_recorded_fixture(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read the recorded assistant turn, converting failures to :class:`ExampleError`."""
    fixture_path = Path(path)
    try:
        raw = fixture_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ExampleError(f"cannot read fixture {fixture_path}: {type(exc).__name__}") from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ExampleError(f"fixture {fixture_path} is not JSON: {exc.msg}") from exc
    if not isinstance(document, dict):
        raise ExampleError(f"fixture {fixture_path} must be a JSON object")
    return document


def build_transport(
    *,
    live: bool,
    fixture: Mapping[str, Any],
    base_url: str,
    model: str,
    api_key: str | None = None,
    opener: Callable[..., Any] | None = None,
) -> Transport:
    """Return the offline stub or the live HTTP transport."""
    if live:
        return HttpTransport(base_url, model, api_key=api_key, opener=opener)
    return RecordedTransport(fixture)


def run_conversation(
    transport: Transport,
    executor: Executor,
    prompt: str,
    tools: Sequence[Mapping[str, Any]],
    *,
    cwd: str | None = None,
    max_rounds: int = MAX_ROUNDS,
) -> ConversationResult:
    """Drive one prompt until the transport answers without a tool call.

    Every ``tool_calls`` entry is dispatched through ``executor`` and its
    envelope is appended as a ``role: "tool"`` message, which is exactly the
    contract of an OpenAI-style function-calling loop. A reply the example
    cannot understand raises :class:`ExampleError` instead of being skipped.
    """
    working_directory = cwd if cwd is not None else os.getcwd()
    messages: list[Message] = [{"role": "user", "content": prompt}]
    envelopes: list[Envelope] = []

    for _ in range(max_rounds):
        reply = transport.complete(messages, tools)
        if not isinstance(reply, Mapping):
            raise ExampleError("transport returned a non-object assistant message")
        message = copy.deepcopy(dict(reply))
        message.setdefault("role", "assistant")
        messages.append(message)

        calls = _tool_calls(message)
        if not calls:
            content = message.get("content")
            return ConversationResult(
                prompt=prompt,
                messages=tuple(messages),
                envelopes=tuple(envelopes),
                answer=content if isinstance(content, str) and content else None,
            )

        for call in calls:
            name, arguments = _tool_call_parts(call, working_directory)
            envelope = executor.call(name, arguments)
            envelopes.append(envelope)
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.get("id"),
                    "name": name,
                    "content": json.dumps(envelope.to_dict(), ensure_ascii=False, default=str),
                }
            )

    raise ExampleError(f"transport did not finish within {max_rounds} rounds")


def build_parser() -> argparse.ArgumentParser:
    """Build the example's argument parser."""
    parser = argparse.ArgumentParser(
        prog="load_and_call.py",
        description=(
            "Load the read-only tool catalog and answer one prompt end to end (offline by default)."
        ),
    )
    parser.add_argument(
        "--catalog",
        metavar="PATH",
        default=None,
        help="catalog JSON document (default: $READ_TOOLS_CATALOG or tools/tools.json)",
    )
    parser.add_argument(
        "--fixture",
        metavar="PATH",
        default=None,
        help="recorded tool-call fixture used offline (default: examples/fixtures/…)",
    )
    parser.add_argument(
        "--prompt",
        metavar="TEXT",
        default=None,
        help="prompt to replay (default: the recorded fixture's prompt)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="talk to a local OpenAI-compatible endpoint instead of the stub",
    )
    parser.add_argument(
        "--base-url",
        metavar="URL",
        default=None,
        help=f"live endpoint base URL (default: ${ENV_BASE_URL} or {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--model",
        metavar="NAME",
        default=None,
        help=f"live model name (default: ${ENV_MODEL} or {DEFAULT_MODEL})",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    transport: Transport | None = None,
    opener: Callable[..., Any] | None = None,
) -> int:
    """Run the example and return its exit status.

    The seams (``environ``, streams, ``transport``, ``opener``) keep the module
    testable without a socket, a model server or a child process.
    """
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    environment = environ if environ is not None else os.environ

    try:
        fixture_path = args.fixture if args.fixture else str(DEFAULT_FIXTURE_PATH)
        fixture = load_recorded_fixture(fixture_path)
        catalog = load_catalog(
            catalog_path_from_env(args.catalog, environment),
            cwd=os.getcwd(),
            schema_path=DEFAULT_SCHEMA_PATH,
        )
        executor = build_executor(catalog)
        chosen = transport
        if chosen is None:
            chosen = build_transport(
                live=bool(args.live),
                fixture=fixture,
                base_url=args.base_url or environment.get(ENV_BASE_URL) or DEFAULT_BASE_URL,
                model=args.model or environment.get(ENV_MODEL) or DEFAULT_MODEL,
                api_key=environment.get(ENV_API_KEY),
                opener=opener,
            )
        prompt = args.prompt or _fixture_prompt(fixture)
        result = run_conversation(chosen, executor, prompt, catalog.to_openai_tools())
    except (ExampleError, CatalogError) as exc:
        err.write(f"load_and_call: {_describe(exc)}\n")
        return EXIT_CATALOG_ERROR

    for envelope in result.envelopes:
        out.write(json.dumps(envelope.to_dict(), ensure_ascii=False, indent=2, default=str))
        out.write("\n")
    if result.answer:
        out.write(f"\nassistant: {result.answer}\n")
    return EXIT_OK if result.ok else EXIT_TOOL_ERROR


def _fixture_prompt(fixture: Mapping[str, Any]) -> str:
    """Return the fixture's recorded prompt, preferring the plan's literal."""
    prompt = fixture.get("prompt")
    return prompt if isinstance(prompt, str) and prompt else PROMPT


def _tool_calls(message: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return the ``tool_calls`` entries of ``message``, validated as objects."""
    calls = message.get("tool_calls")
    if calls is None:
        return []
    if not isinstance(calls, list):
        raise ExampleError("transport returned a non-list tool_calls value")
    if not all(isinstance(call, Mapping) for call in calls):
        raise ExampleError("transport returned a non-object tool call")
    return [call for call in calls if isinstance(call, Mapping)]


def _tool_call_parts(call: Mapping[str, Any], cwd: str) -> tuple[str, dict[str, Any]]:
    """Return the tool name and expanded arguments of one recorded call."""
    function = call.get("function")
    if not isinstance(function, Mapping):
        raise ExampleError("tool call has no function object")
    name = function.get("name")
    if not isinstance(name, str) or not name:
        raise ExampleError("tool call has no function name")
    return name, _parse_arguments(function.get("arguments"), cwd)


def _parse_arguments(raw: object, cwd: str) -> dict[str, Any]:
    """Parse an OpenAI-style argument string and expand ``{cwd}``/``~`` values."""
    if raw is None or raw == "":
        parsed: object = {}
    elif isinstance(raw, Mapping):
        parsed = dict(raw)
    elif isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ExampleError(f"tool call arguments are not JSON: {exc.msg}") from exc
    else:
        raise ExampleError("tool call arguments must be a JSON object or string")
    if not isinstance(parsed, Mapping):
        raise ExampleError("tool call arguments must be a JSON object")
    arguments: dict[str, Any] = {}
    for key, value in parsed.items():
        if not isinstance(key, str):
            raise ExampleError("tool call argument names must be strings")
        arguments[key] = expand_placeholders(value, cwd) if isinstance(value, str) else value
    return arguments


def _first_message(completion: object) -> Message:
    """Extract ``choices[0].message`` from a chat-completions reply."""
    if not isinstance(completion, Mapping):
        raise ExampleError("endpoint returned a non-object completion")
    choices = completion.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ExampleError("completion has no choices")
    first = choices[0]
    if not isinstance(first, Mapping):
        raise ExampleError("completion choice is not an object")
    message = first.get("message")
    if not isinstance(message, Mapping):
        raise ExampleError("completion choice has no message")
    return copy.deepcopy(dict(message))


def _follow_up_text(messages: Sequence[Mapping[str, Any]]) -> str:
    """Compose the stub's sentence from the last ``role: "tool"`` message."""
    envelope = _last_tool_envelope(messages)
    if envelope is None:
        return "No tool result was appended to the conversation."
    if not envelope.get("ok"):
        error = envelope.get("error")
        code = error.get("code") if isinstance(error, Mapping) else None
        return f"The tool call was refused with {code if isinstance(code, str) else 'an error'}."
    data = envelope.get("data")
    if not isinstance(data, Mapping):
        return "The tool returned no data object."
    return FOLLOW_UP_TEMPLATE.format(
        free_human=_text(data.get("free_human")),
        total_human=_text(data.get("total_human")),
        available_human=_text(data.get("available_human")),
        path=_text(data.get("path")),
    )


def _last_tool_envelope(messages: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """Return the parsed envelope of the last ``role: "tool"`` message."""
    for message in reversed(messages):
        if message.get("role") != "tool":
            continue
        content = message.get("content")
        if not isinstance(content, str):
            return None
        try:
            envelope = json.loads(content)
        except json.JSONDecodeError:
            return None
        return envelope if isinstance(envelope, Mapping) else None
    return None


def _text(value: object) -> str:
    """Return ``value`` as text, or a placeholder when it is not a string."""
    return value if isinstance(value, str) and value else "an unknown amount"


def _describe(exc: BaseException) -> str:
    """Return a one-line message for ``exc`` without a traceback."""
    text = str(exc)
    return text if text else type(exc).__name__


if __name__ == "__main__":  # pragma: no cover - exercised as a script
    raise SystemExit(main())
