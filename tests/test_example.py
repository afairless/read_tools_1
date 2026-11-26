"""Integration tests for the offline load-and-call example (TODO row 27).

``examples/load_and_call.py`` is acceptance criterion 7: the original
``docs/research/tool.py`` prompt answered end to end with **no** model server.
These tests hold that claim at four seams:

* the recorded fixture names a real catalog tool, and the offline stub replays
  its tool call before composing the follow-up sentence;
* a full offline run prints a ``disk_usage`` envelope and an answer, using the
  ``{cwd}`` placeholder the recorder kept machine-independent;
* the live path constructs an OpenAI-compatible request and parses the reply,
  including a tool call, but is never reached without ``--live``;
* the example spawns no process at all -- asserted inside the child process by
  a fresh ``sys.addaudithook``, not by grepping the source.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
from collections.abc import Iterator, Mapping, Sequence
from io import StringIO
from pathlib import Path
from typing import Any

import pytest

from examples.load_and_call import (
    DEFAULT_FIXTURE_PATH,
    EXIT_CATALOG_ERROR,
    EXIT_OK,
    EXIT_TOOL_ERROR,
    FOLLOW_UP_TEMPLATE,
    PROMPT,
    ExampleError,
    HttpTransport,
    RecordedTransport,
    Transport,
    load_recorded_fixture,
    main,
    run_conversation,
)
from read_tools.catalog import load_catalog
from read_tools.cli import build_executor

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_PATH = REPO_ROOT / "examples" / "load_and_call.py"
CATALOG_PATH = REPO_ROOT / "tools" / "tools.json"

#: Replays the example inside a child process that has just installed an audit
#: hook. The hook cannot be removed, so it lives in the child only.
AUDIT_WRAPPER = """
import json
import runpy
import sys

WATCHED = frozenset(
    {
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.spawn",
        "os.startfile",
        "os.system",
        "pty.spawn",
        "subprocess.Popen",
    }
)
example, events_path = sys.argv[1], sys.argv[2]
events = []


def hook(event, args):
    if event in WATCHED:
        events.append(event)


sys.addaudithook(hook)
sys.argv = [example]
try:
    runpy.run_path(example, run_name="__main__")
except SystemExit as exc:
    status = exc.code
else:
    status = 0
with open(events_path, "w", encoding="utf-8") as handle:
    json.dump({"events": events, "exit": status}, handle)
"""


class _FakeResponse:
    """Minimal ``urlopen`` response: ``read`` plus the context-manager protocol."""

    def __init__(self, payload: object) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> bool:
        return False


def _recording_opener(
    captured: list[tuple[Any, float]],
    replies: Sequence[object],
) -> Any:
    """Return an opener that records each request and replays ``replies``."""
    queue = list(replies)

    def opener(request: Any, timeout: float) -> _FakeResponse:
        captured.append((request, timeout))
        if not queue:
            raise AssertionError("unexpected extra completion request")
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return _FakeResponse(reply)

    return opener


def _completion(message: Mapping[str, Any]) -> dict[str, Any]:
    """Wrap one assistant message in an OpenAI chat-completion shape."""
    return {"object": "chat.completion", "choices": [{"index": 0, "message": dict(message)}]}


def _run(
    argv: Sequence[str] = (),
    **kwargs: Any,
) -> tuple[int, str, str]:
    """Call ``main`` with captured streams and a fixed environment."""
    stdout, stderr = StringIO(), StringIO()
    kwargs.setdefault("environ", {})
    code = main(list(argv), stdout=stdout, stderr=stderr, **kwargs)
    return code, stdout.getvalue(), stderr.getvalue()


def _split_output(text: str) -> tuple[dict[str, Any], str | None]:
    """Split the example's output into its first envelope and the answer."""
    decoder = json.JSONDecoder()
    envelope, end = decoder.raw_decode(text)
    assert isinstance(envelope, dict)
    remainder = text[end:].strip()
    if not remainder:
        return envelope, None
    assert remainder.startswith("assistant:"), remainder
    return envelope, remainder.removeprefix("assistant:").strip()


def _offline_executor() -> Any:
    """Build the executor the example builds, from the shipped catalog."""
    catalog = load_catalog(CATALOG_PATH)
    return build_executor(catalog)


def _messages_with_tool_result(envelope: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return a conversation whose last turn carries one tool envelope."""
    return [
        {"role": "user", "content": PROMPT},
        {
            "role": "tool",
            "tool_call_id": "call_disk_usage_1",
            "name": "disk_usage",
            "content": json.dumps(dict(envelope)),
        },
    ]


class _ScriptedTransport(Transport):
    """Transport that replays scripted assistant messages in order."""

    def __init__(self, messages: Sequence[Mapping[str, Any]]) -> None:
        self._queue: Iterator[Mapping[str, Any]] = iter(messages)

    def complete(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        del messages, tools
        return dict(next(self._queue))


# ---------------------------------------------------------------------------
# The recorded fixture
# ---------------------------------------------------------------------------


def test_recorded_fixture_names_a_catalog_tool() -> None:
    fixture = load_recorded_fixture(DEFAULT_FIXTURE_PATH)
    catalog = load_catalog(CATALOG_PATH)

    call = fixture["tool_call"]["tool_calls"][0]
    name = call["function"]["name"]
    assert call["type"] == "function"
    assert call["id"]
    assert name == "disk_usage"
    assert catalog.tool(name) is not None
    assert json.loads(call["function"]["arguments"]) == {"path": "{cwd}"}
    assert fixture["prompt"] == PROMPT


def test_missing_fixture_is_reported(tmp_path: Path) -> None:
    code, stdout, stderr = _run(["--fixture", str(tmp_path / "absent.json")])

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert "cannot read fixture" in stderr
    assert "Traceback" not in stderr


def test_malformed_fixture_is_reported(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"tool_call": ', encoding="utf-8")

    code, stdout, stderr = _run(["--fixture", str(bad)])

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert "is not JSON" in stderr


@pytest.mark.parametrize("document", ["[]", '{"prompt": "p"}', '{"tool_call": []}'])
def test_fixture_needing_a_tool_call_is_refused(tmp_path: Path, document: str) -> None:
    path = tmp_path / "fixture.json"
    path.write_text(document, encoding="utf-8")

    with pytest.raises(ExampleError):
        fixture = load_recorded_fixture(path)
        RecordedTransport(fixture)


def test_stub_replays_call_then_summarises(tmp_path: Path) -> None:
    fixture = load_recorded_fixture(DEFAULT_FIXTURE_PATH)
    stub = RecordedTransport(fixture)

    first = stub.complete([{"role": "user", "content": PROMPT}], [])
    assert first["tool_calls"][0]["function"]["name"] == "disk_usage"

    executor = _offline_executor()
    envelope = executor.call("disk_usage", {"path": os.getcwd()})
    assert envelope.ok
    second = stub.complete(_messages_with_tool_result(envelope.to_dict()), [])
    assert second["role"] == "assistant"
    expected = FOLLOW_UP_TEMPLATE.format(
        free_human=envelope.data["free_human"],
        total_human=envelope.data["total_human"],
        available_human=envelope.data["available_human"],
        path=envelope.data["path"],
    )
    assert second["content"] == expected


def test_stub_reports_a_refused_call() -> None:
    fixture = load_recorded_fixture(DEFAULT_FIXTURE_PATH)
    stub = RecordedTransport(fixture)
    stub.complete([], [])

    refused = {
        "ok": False,
        "tool": "disk_usage",
        "error": {"code": "E_PATH_REFUSED", "message": "path refused"},
    }
    reply = stub.complete(_messages_with_tool_result(refused), [])

    assert reply["content"] == "The tool call was refused with E_PATH_REFUSED."


# ---------------------------------------------------------------------------
# Offline end-to-end
# ---------------------------------------------------------------------------


def test_offline_run_answers_the_original_prompt() -> None:
    code, stdout, stderr = _run()

    assert code == EXIT_OK
    assert stderr == ""
    envelope, answer = _split_output(stdout)
    assert envelope["ok"] is True
    assert envelope["tool"] == "disk_usage"
    data = envelope["data"]
    assert data["path"] == os.getcwd()
    assert data["free_bytes"] >= 0
    assert data["total_bytes"] >= data["used_bytes"]
    assert envelope["meta"]["skipped"] == 0
    assert answer is not None and answer.startswith("disk_usage reports ")


def test_offline_run_reads_the_sandbox_path_it_reports() -> None:
    code, stdout, _ = _run()
    envelope, _ = _split_output(stdout)

    assert code == EXIT_OK
    assert envelope["data"]["path"] == os.getcwd()
    assert envelope["data"]["total_bytes"] > 0


def test_offline_run_dispatches_the_fixture_tool_call() -> None:
    code, stdout, _ = _run()

    envelope, _ = _split_output(stdout)
    assert code == EXIT_OK
    assert envelope["data"]["path"] == os.getcwd()


def test_unknown_tool_call_returns_a_failed_envelope() -> None:
    transport = _ScriptedTransport(
        [
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": "call_x",
                        "type": "function",
                        "function": {"name": "not_a_catalog_tool", "arguments": "{}"},
                    }
                ],
            },
            {"role": "assistant", "content": "done"},
        ]
    )
    code, stdout, stderr = _run(transport=transport)

    assert code == EXIT_TOOL_ERROR
    assert stderr == ""
    envelope, answer = _split_output(stdout)
    assert envelope["ok"] is False
    assert envelope["error"]["code"] == "E_UNKNOWN_TOOL"
    assert answer == "done"


def test_malformed_tool_call_is_reported() -> None:
    transport = _ScriptedTransport(
        [{"role": "assistant", "tool_calls": [{"id": "call_x", "type": "function"}]}]
    )
    code, stdout, stderr = _run(transport=transport)

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert "no function object" in stderr


def test_transport_must_finish_with_a_plain_answer() -> None:
    loop = {
        "role": "assistant",
        "tool_calls": [
            {
                "id": "call_loop",
                "type": "function",
                "function": {"name": "disk_usage", "arguments": "{}"},
            }
        ],
    }
    transport = _ScriptedTransport([loop for _ in range(2)])

    with pytest.raises(ExampleError, match="within 2 rounds"):
        run_conversation(transport, _offline_executor(), PROMPT, [], max_rounds=2)


def test_conversation_records_tool_messages() -> None:
    transport = _ScriptedTransport(
        [
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": "call_disk_usage_1",
                        "type": "function",
                        "function": {"name": "disk_usage", "arguments": '{"path": "{cwd}"}'},
                    }
                ],
            },
            {"role": "assistant", "content": "all done"},
        ]
    )

    result = run_conversation(transport, _offline_executor(), PROMPT, [])

    assert result.ok
    assert result.answer == "all done"
    assert len(result.envelopes) == 1
    tool_messages = [message for message in result.messages if message.get("role") == "tool"]
    assert len(tool_messages) == 1
    assert tool_messages[0]["tool_call_id"] == "call_disk_usage_1"
    assert tool_messages[0]["name"] == "disk_usage"
    replay = json.loads(tool_messages[0]["content"])
    assert replay["ok"] is True
    assert replay["data"]["path"] == os.getcwd()


# ---------------------------------------------------------------------------
# Live path (HTTP transport seams, no socket)
# ---------------------------------------------------------------------------


def test_http_transport_posts_a_chat_completion() -> None:
    reply = _completion({"role": "assistant", "content": "hello"})
    captured: list[tuple[Any, float]] = []
    transport = HttpTransport(
        "http://127.0.0.1:9/v1/",
        "test-model",
        api_key="secret",
        opener=_recording_opener(captured, [reply]),
    )

    message = transport.complete(
        [{"role": "user", "content": "hi"}],
        [{"type": "function", "function": {"name": "disk_usage", "parameters": {}}}],
    )

    assert message == {"role": "assistant", "content": "hello"}
    assert transport.endpoint == "http://127.0.0.1:9/v1/chat/completions"
    request, timeout = captured[0]
    assert request.full_url == transport.endpoint
    assert request.get_method() == "POST"
    assert request.get_header("Content-type") == "application/json"
    assert request.get_header("Authorization") == "Bearer secret"
    assert timeout == 30.0
    payload = json.loads(request.data)
    assert payload["model"] == "test-model"
    assert payload["tool_choice"] == "auto"
    assert payload["temperature"] == 0
    assert payload["messages"] == [{"role": "user", "content": "hi"}]
    assert payload["tools"][0]["function"]["name"] == "disk_usage"


def test_live_mode_dispatches_the_recorded_call() -> None:
    tool_call = load_recorded_fixture(DEFAULT_FIXTURE_PATH)["tool_call"]
    captured: list[tuple[Any, float]] = []
    opener = _recording_opener(
        captured,
        [_completion(tool_call), _completion({"role": "assistant", "content": "Live answer."})],
    )

    code, stdout, stderr = _run(["--live", "--base-url", "http://127.0.0.1:9/v1"], opener=opener)

    assert code == EXIT_OK
    assert stderr == ""
    envelope, answer = _split_output(stdout)
    assert envelope["tool"] == "disk_usage"
    assert envelope["ok"] is True
    assert answer == "Live answer."
    assert len(captured) == 2
    assert json.loads(captured[1][0].data)["messages"][-1]["role"] == "tool"


def test_unreachable_endpoint_is_reported_not_raised() -> None:
    captured: list[tuple[Any, float]] = []
    opener = _recording_opener(
        captured,
        [urllib.error.URLError(ConnectionRefusedError(111, "refused"))],
    )

    code, stdout, stderr = _run(["--live", "--base-url", "http://127.0.0.1:9/v1"], opener=opener)

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert "cannot reach http://127.0.0.1:9/v1/chat/completions" in stderr
    assert "Traceback" not in stderr


@pytest.mark.parametrize(
    "reply",
    [
        {},
        {"choices": []},
        {"choices": [{"message": "not-an-object"}]},
    ],
)
def test_malformed_completion_is_reported(reply: object) -> None:
    captured: list[tuple[Any, float]] = []
    transport = HttpTransport(
        "http://127.0.0.1:9/v1",
        "test-model",
        opener=_recording_opener(captured, [reply]),
    )

    with pytest.raises(ExampleError):
        transport.complete([], [])


# ---------------------------------------------------------------------------
# Read-only claim: no shell door is ever used
# ---------------------------------------------------------------------------


def test_example_performs_no_shell_invocation(tmp_path: Path) -> None:
    wrapper = tmp_path / "audit_wrapper.py"
    wrapper.write_text(AUDIT_WRAPPER, encoding="utf-8")
    events_path = tmp_path / "events.json"

    completed = subprocess.run(
        [sys.executable, str(wrapper), str(EXAMPLE_PATH), str(events_path)],
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert completed.returncode == 0, completed.stderr
    record = json.loads(events_path.read_text(encoding="utf-8"))
    assert record["events"] == []
    assert record["exit"] == EXIT_OK
    envelope, answer = _split_output(completed.stdout)
    assert envelope["tool"] == "disk_usage"
    assert envelope["ok"] is True
    assert answer is not None
