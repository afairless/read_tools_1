"""Tests for the bounded argv runner and ``Deadline`` (plan §7.4-§7.5, row 10).

The security-relevant claims are asserted directly rather than inferred from a
helper's behaviour:

* the child is started with a list argv, ``shell=False``, ``stdin=DEVNULL``,
  ``cwd="/"``, the catalog's explicit env, a new session, and closed fds;
* ``argv`` is byte-identical to the template except for validated slot values,
  and an unfilled placeholder never reaches the child;
* output is read incrementally, truncated at exactly ``max_output_bytes``, and
  the child is killed when the cap or the timeout is hit;
* failures use the closed plan error codes (``E_BINARY_MISSING``,
  ``E_TIMEOUT``, ``E_UPSTREAM_FAILED``, ``E_INTERNAL``), never ``str(exc)``;
* a native handler receives a cooperative :class:`Deadline`, and the deadline
  cannot be reset or extended.

Real child processes are used for the pipe/kill tests; a recording ``Popen``
wrapper (which delegates to the real one) makes the exact spawn arguments
visible to an assertion.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, cast

import pytest

from read_tools.catalog import Catalog, CatalogTool
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    ARGV_CHUNK_BYTES,
    BoundedCommandRunner,
    Deadline,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
    build_argv,
)
from read_tools.policy import PathRefused, Policy, RefusalReason
from read_tools.registry import HandlerRegistry

HANDLER_ID = "filesystem.probe"
DEFAULT_LIMITS: dict[str, int] = {"max_output_bytes": 8192, "timeout_seconds": 5}
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "catalog"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def child(code: str) -> list[str]:
    """Return an argv that runs ``code`` with the current interpreter."""
    return [sys.executable, "-c", code]


def make_tool(
    argv: list[str] | tuple[str, ...],
    *,
    slots: dict[str, dict[str, str]] | None = None,
    env: dict[str, str] | None = None,
    binary: str | None = None,
    cwd_slot: str | None = None,
) -> CatalogTool:
    """Build one argv tool without going through catalog loading."""
    return CatalogTool(
        name="probe",
        category="system_state",
        description="argv runner probe",
        parameters={"type": "object", "additionalProperties": True},
        exec_kind="argv",
        binary=binary if binary is not None else sys.executable,
        argv=tuple(argv),
        slots=slots or {},
        env=env or {},
        stdin="devnull",
        cwd=None if cwd_slot is not None else "/",
        cwd_slot=cwd_slot,
    )


def make_context(
    arguments: dict[str, Any] | None = None,
    limits: dict[str, int] | None = None,
    *,
    allowed_roots: tuple[str, ...] = ("/tmp",),
) -> DispatchContext:
    """Build a validated-looking dispatch context for the runner."""
    return DispatchContext(
        tool="probe",
        arguments=arguments or {},
        limits=DEFAULT_LIMITS if limits is None else limits,
        policy=Policy(allowed_roots=allowed_roots),
    )


class RecordingPopen:
    """A ``Popen`` factory that records the spawn arguments and delegates."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.processes: list[subprocess.Popen[bytes]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        self.calls.append((args, kwargs))
        process = cast(subprocess.Popen[bytes], subprocess.Popen(*args, **kwargs))
        self.processes.append(process)
        return process


def run_probe(
    argv: list[str] | tuple[str, ...],
    *,
    slots: dict[str, dict[str, str]] | None = None,
    env: dict[str, str] | None = None,
    arguments: dict[str, Any] | None = None,
    limits: dict[str, int] | None = None,
    runner: BoundedCommandRunner | None = None,
) -> HandlerResult:
    """One runner call against a probe tool."""
    tool = make_tool(argv, slots=slots, env=env)
    return (runner or BoundedCommandRunner()).run(tool, make_context(arguments, limits))


# ---------------------------------------------------------------------------
# Deadline
# ---------------------------------------------------------------------------


class FakeClock:
    """A monotonic clock a test can move by hand."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_deadline_tracks_remaining_time_with_a_monotonic_clock() -> None:
    """``remaining`` falls as the clock advances and floors at zero."""
    clock = FakeClock(100.0)
    deadline = Deadline(5, clock=clock)

    assert deadline.started == 100.0
    assert deadline.seconds == 5.0
    assert deadline.unlimited is False
    assert deadline.expired is False
    assert deadline.remaining() == 5.0
    assert deadline.elapsed() == 0.0

    clock.now = 102.5
    assert deadline.remaining() == 2.5
    assert deadline.elapsed() == 2.5
    assert deadline.expired is False

    clock.now = 110.0
    assert deadline.remaining() == 0.0
    assert deadline.expired is True


def test_deadline_never_expires_without_a_budget() -> None:
    """``seconds is None`` means unlimited: handlers never need a None check."""
    clock = FakeClock(0.0)
    deadline = Deadline(None, clock=clock)

    clock.now = 10_000.0
    assert deadline.unlimited is True
    assert deadline.expired is False
    assert deadline.remaining() == float("inf")
    deadline.check()


def test_deadline_check_raises_the_plan_deadline_code() -> None:
    """An expired budget fails through the closed error enum and audit reason."""
    clock = FakeClock(0.0)
    deadline = Deadline(1, clock=clock)

    deadline.check()
    clock.now = 1.0

    with pytest.raises(ExecutionError) as caught:
        deadline.check()
    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED
    assert caught.value.reason == "deadline_exceeded"
    assert caught.value.detail is None


@pytest.mark.parametrize(
    ("limits", "expected"),
    [
        ({"deadline_seconds": 5}, 5.0),
        ({"deadline_seconds": 0}, 0.0),
        ({}, None),
        ({"timeout_seconds": 3}, None),
        ({"deadline_seconds": True}, None),
        ({"deadline_seconds": "5"}, None),
    ],
)
def test_deadline_from_limits_reads_only_the_native_budget(
    limits: dict[str, object],
    expected: float | None,
) -> None:
    """Only an integer ``deadline_seconds`` becomes a budget; argv limits do not."""
    deadline = Deadline.from_limits(limits)  # pyright: ignore[reportArgumentType]

    assert deadline.seconds == expected
    assert deadline.unlimited is (expected is None)


def test_deadline_from_limits_accepts_an_injected_clock() -> None:
    """The executor seam allows a deterministic clock in tests."""
    clock = FakeClock(7.0)
    deadline = Deadline.from_limits({"deadline_seconds": 2}, clock=clock)

    assert deadline.started == 7.0
    assert deadline.remaining() == 2.0


@pytest.mark.parametrize(
    ("seconds", "started", "exception"),
    [
        (-1, None, ValueError),
        (0.5, None, None),
        (True, None, TypeError),
        ("5", None, TypeError),
        (float("nan"), None, ValueError),
        (float("inf"), None, ValueError),
        (1, True, TypeError),
        (1, "0", TypeError),
    ],
)
def test_deadline_validates_its_inputs(
    seconds: object,
    started: object,
    exception: type[Exception] | None,
) -> None:
    """A malformed budget is a programming error, not a silent deadline."""
    if exception is None:
        Deadline(seconds, started=started)  # pyright: ignore[reportArgumentType]
        return
    with pytest.raises(exception):
        Deadline(seconds, started=started)  # pyright: ignore[reportArgumentType]


def test_deadline_rejects_a_non_callable_clock() -> None:
    """A clock that cannot be called may not be substituted."""
    with pytest.raises(TypeError):
        Deadline(1, clock="monotonic")  # pyright: ignore[reportArgumentType]


def test_deadline_never_reports_negative_elapsed_time() -> None:
    """A clock that steps backwards cannot extend or invert the budget."""
    clock = FakeClock(10.0)
    deadline = Deadline(2, clock=clock)

    clock.now = 4.0

    assert deadline.elapsed() == 0.0
    assert deadline.remaining() == 2.0


# ---------------------------------------------------------------------------
# argv rendering
# ---------------------------------------------------------------------------


def test_build_argv_substitutes_only_named_slots() -> None:
    """The rendered argv is byte-identical to the template except the slot."""
    tool = make_tool(
        [
            "show",
            "--no-pager",
            "--property=LoadState,ActiveState",
            "--",
            "{unit}",
        ],
        slots={"unit": {"from": "unit", "validator": "systemd-unit-name"}},
    )

    argv = build_argv(tool, {"unit": "dbus.service"})

    assert argv == [
        "show",
        "--no-pager",
        "--property=LoadState,ActiveState",
        "--",
        "dbus.service",
    ]


def test_build_argv_renders_integer_slots_as_strings() -> None:
    """A bounded integer slot becomes one argv token, never a separate flag."""
    tool = make_tool(["--lines", "{count}"], slots={"count": {"from": "count"}})

    assert build_argv(tool, {"count": 25}) == ["--lines", "25"]


@pytest.mark.parametrize(
    ("argv", "slots", "arguments", "reason"),
    [
        (["--", "{unit}"], {}, {"unit": "x"}, "argv_placeholder_unresolved"),
        (["--", "{unit}"], {"unit": {"from": "unit"}}, {}, "argv_slot_missing"),
        (
            ["--", "{unit}"],
            {"unit": {"validator": "systemd-unit-name"}},
            {"unit": "x"},
            "argv_slot_missing",
        ),
        (
            ["--", "{unit}"],
            {"unit": {"from": "unit"}},
            {"unit": ["x"]},
            "argv_slot_not_scalar",
        ),
        (
            ["--", "{unit}"],
            {"unit": {"from": "unit"}},
            {"unit": True},
            "argv_slot_not_scalar",
        ),
    ],
)
def test_build_argv_refuses_unrenderable_templates(
    argv: list[str],
    slots: dict[str, dict[str, str]],
    arguments: dict[str, Any],
    reason: str,
) -> None:
    """A wiring error is ``E_INTERNAL``; nothing is ever passed through raw."""
    tool = make_tool(argv, slots=slots)

    with pytest.raises(ExecutionError) as caught:
        build_argv(tool, arguments)
    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason


def test_build_argv_refuses_a_tool_without_a_template() -> None:
    """An argv tool missing its template cannot execute anything."""
    tool = make_tool([])

    with pytest.raises(ExecutionError) as caught:
        build_argv(tool, {})
    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == "argv_template_missing"


# ---------------------------------------------------------------------------
# Spawn contract (plan §7.5)
# ---------------------------------------------------------------------------


def test_the_spawn_uses_a_list_argv_and_the_safe_popen_surface() -> None:
    """No shell, devnull stdin, cwd ``/``, explicit env, new session, closed fds."""
    popen = RecordingPopen()
    env = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
    runner = BoundedCommandRunner(popen=popen)
    tool = make_tool(
        [*child("print('ok')"), "--", "{unit}"],
        slots={"unit": {"from": "unit"}},
        env=env,
    )

    result = runner.run(tool, make_context({"unit": "dbus.service"}))

    assert isinstance(result, HandlerResult)
    assert result.data == {"stdout": "ok\n", "stderr": ""}
    assert result.exit_code == 0
    assert result.truncated is False
    args, kwargs = popen.calls[0]
    argv = args[0]
    assert isinstance(argv, list)
    assert argv == [*child("print('ok')"), "--", "dbus.service"]
    assert "capture_output" not in kwargs
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["stdout"] is subprocess.PIPE
    assert kwargs["stderr"] is subprocess.PIPE
    assert kwargs["cwd"] == "/"
    assert kwargs["env"] == env
    assert kwargs["start_new_session"] is True
    assert kwargs["close_fds"] is True
    assert os.path.isabs(kwargs["executable"])
    assert kwargs["executable"] == sys.executable


def test_the_child_runs_with_devnull_stdin_and_cwd_root() -> None:
    """A child cannot consume a pipe and cannot see the host's directory."""
    code = (
        "import json, os, sys\n"
        "print(json.dumps({'cwd': os.getcwd(),"
        " 'stdin': sys.stdin.buffer.read().decode('utf-8')}))\n"
    )

    result = run_probe(child(code))

    payload = json.loads(str(result.data["stdout"]))
    assert payload == {"cwd": "/", "stdin": ""}


def test_the_child_environment_is_exactly_the_catalog_template() -> None:
    """The child inherits no ambient environment variable whatsoever."""
    env = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C", "SYSTEMD_PAGER": "cat"}
    code = "import json, os; print(json.dumps(dict(os.environ), sort_keys=True))"

    result = run_probe(child(code), env=env)

    assert json.loads(str(result.data["stdout"])) == env


# ---------------------------------------------------------------------------
# cwd_slot (v1.1 plan section 3.1)
# ---------------------------------------------------------------------------


def test_a_tool_without_a_cwd_slot_keeps_the_root_directory() -> None:
    """v1 behaviour is unchanged: the child still runs in ``/``."""
    popen = RecordingPopen()

    BoundedCommandRunner(popen=popen).run(make_tool([*child("print('ok')")]), make_context())

    assert popen.calls[0][1]["cwd"] == "/"


def test_cwd_slot_resolves_the_child_working_directory(tmp_path: Path) -> None:
    """The validated parameter value becomes ``Popen(cwd=...)`` and the child's cwd."""
    popen = RecordingPopen()
    code = "import os; print(os.getcwd())"
    tool = make_tool(child(code), cwd_slot="repo_path")
    context = make_context({"repo_path": str(tmp_path)}, allowed_roots=(str(tmp_path),))

    result = BoundedCommandRunner(popen=popen).run(tool, context)

    expected = str(tmp_path)
    assert popen.calls[0][1]["cwd"] == expected
    assert result.data["stdout"].strip() == expected


def test_cwd_slot_must_resolve_to_a_directory(tmp_path: Path) -> None:
    """A regular file is refused with the plan's not-a-directory code."""
    target = tmp_path / "file.txt"
    target.write_text("not a directory", encoding="utf-8")
    popen = RecordingPopen()
    tool = make_tool(child("print('never runs')"), cwd_slot="repo_path")

    with pytest.raises(ExecutionError) as caught:
        BoundedCommandRunner(popen=popen).run(
            tool,
            make_context({"repo_path": str(target)}, allowed_roots=(str(tmp_path),)),
        )

    assert caught.value.code is ErrorCode.E_NOT_A_DIRECTORY
    assert caught.value.reason == "cwd_not_directory"
    assert popen.calls == []


def test_cwd_slot_refuses_a_symlinked_directory(tmp_path: Path) -> None:
    """The path policy is re-walked in the runner, so a symlink is still refused."""
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    popen = RecordingPopen()
    tool = make_tool(child("print('never runs')"), cwd_slot="repo_path")

    with pytest.raises(PathRefused) as caught:
        BoundedCommandRunner(popen=popen).run(
            tool,
            make_context({"repo_path": str(link)}, allowed_roots=(str(tmp_path),)),
        )

    assert caught.value.reason is RefusalReason.SYMLINK_COMPONENT
    assert popen.calls == []


def test_cwd_slot_is_revalidated_against_the_policy(tmp_path: Path) -> None:
    """A context that bypassed dispatch cannot point the child outside a root."""
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    popen = RecordingPopen()
    tool = make_tool(child("print('never runs')"), cwd_slot="repo_path")

    with pytest.raises(PathRefused) as caught:
        BoundedCommandRunner(popen=popen).run(
            tool,
            make_context({"repo_path": str(outside)}, allowed_roots=(str(allowed),)),
        )

    assert caught.value.reason is RefusalReason.OUTSIDE_ALLOWED_ROOTS
    assert popen.calls == []


def test_a_missing_cwd_slot_value_is_a_wiring_error() -> None:
    """The loader requires the slot to name a required parameter; fail closed."""
    popen = RecordingPopen()
    tool = make_tool(child("print('never runs')"), cwd_slot="repo_path")

    with pytest.raises(ExecutionError) as caught:
        BoundedCommandRunner(popen=popen).run(tool, make_context({}))

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == "cwd_slot_missing"
    assert caught.value.detail == "repo_path"
    assert popen.calls == []


class RecordingAuditRunner:
    """An argv runner that returns a canned success without spawning anything."""

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        """Record nothing but prove dispatch reached the execute stage."""
        return HandlerResult(data={"unit": context.arguments["unit"]})


def test_cwd_slot_adds_no_audit_field(tmp_path: Path) -> None:
    """v1.1 A8: the child cwd is audited once, as ``paths["unit"]``."""
    document = json.loads((FIXTURE_DIR / "valid_argv.json").read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = [str(tmp_path)]
    execution = document["tools"][0]["exec"]
    del execution["cwd"]
    execution["cwd_slot"] = "unit"
    execution["slots"]["unit"]["validator"] = "sandboxed-path"
    document["tools"][0]["parameters"]["properties"]["unit"]["x-validator"] = "sandboxed-path"
    catalog = Catalog.from_document(document, expected_tool_count=1)
    executor = Executor(
        catalog,
        command_runner=RecordingAuditRunner(),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("service_status", {"unit": str(tmp_path)})

    assert envelope.ok is True
    record = executor.get_audit()[-1]
    assert record.paths == {"unit": str(tmp_path)}
    assert "cwd" not in record.to_dict()
    assert set(record.to_dict()) == {
        "call_id",
        "timestamp",
        "tool",
        "outcome",
        "stage",
        "error_code",
        "validator",
        "reason",
        "detail",
        "effective_limits",
        "duration_ms",
        "exit_code",
        "bytes_out",
        "skipped",
        "errors",
        "argument_names",
        "paths",
    }


# ---------------------------------------------------------------------------
# Bounded output
# ---------------------------------------------------------------------------


def test_output_is_decoded_lossily_and_control_characters_are_stripped() -> None:
    """Invalid UTF-8 is replaced and C0/C1 control characters are removed."""
    code = "import sys; sys.stdout.buffer.write(b'a\\x00b\\x1bc\\n\\td\\xffe')"

    result = run_probe(child(code))

    assert result.data["stdout"] == "abc\n\td\ufffde"


def test_stderr_is_captured_separately() -> None:
    """Both pipes are drained, so a chatty child can never block on a full one."""
    code = "import sys; sys.stdout.write('out'); sys.stderr.write('err')"

    result = run_probe(child(code))

    assert result.data == {"stdout": "out", "stderr": "err"}
    assert result.bytes_out == 6


@pytest.mark.parametrize(
    ("payload_size", "expected_truncated", "expected_length"),
    [
        (16, False, 16),
        (17, True, 16),
    ],
)
def test_output_is_truncated_at_exactly_max_output_bytes(
    payload_size: int,
    expected_truncated: bool,
    expected_length: int,
) -> None:
    """Exactly the cap is complete; one byte past the cap is truncated and killed."""
    code = f"import sys; sys.stdout.write('x' * {payload_size}); sys.stdout.flush()"

    result = run_probe(
        child(code),
        limits={"max_output_bytes": 16, "timeout_seconds": 5},
    )

    assert result.truncated is expected_truncated
    assert len(str(result.data["stdout"])) == expected_length
    assert result.bytes_out == expected_length


def test_the_cap_kills_a_child_that_ignores_sigterm() -> None:
    """Exceeding the cap terminates the child; an ignored SIGTERM escalates."""
    popen = RecordingPopen()
    runner = BoundedCommandRunner(popen=popen, kill_grace_seconds=0.05)
    code = (
        "import signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "sys.stdout.write('y' * 64)\n"
        "sys.stdout.flush()\n"
        "time.sleep(5)\n"
    )

    result = run_probe(
        child(code),
        limits={"max_output_bytes": 8, "timeout_seconds": 5},
        runner=runner,
    )

    assert result.truncated is True
    assert result.data["stdout"] == "y" * 8
    assert popen.processes[0].returncode is not None


# ---------------------------------------------------------------------------
# Time bounds
# ---------------------------------------------------------------------------


def test_timeout_kills_the_child_and_returns_e_timeout() -> None:
    """A child past ``timeout_seconds`` is killed and mapped to ``E_TIMEOUT``."""
    popen = RecordingPopen()
    runner = BoundedCommandRunner(popen=popen, kill_grace_seconds=0.05)
    code = "import time; time.sleep(30)"
    started = time.monotonic()

    with pytest.raises(ExecutionError) as caught:
        run_probe(
            child(code),
            limits={"max_output_bytes": 1024, "timeout_seconds": 1},
            runner=runner,
        )

    assert caught.value.code is ErrorCode.E_TIMEOUT
    assert caught.value.reason == "timeout"
    assert time.monotonic() - started < 10
    assert popen.processes[0].returncode is not None


def test_timeout_escalates_to_sigkill_when_sigterm_is_ignored() -> None:
    """The plan's SIGTERM-then-SIGKILL grace period is enforced."""
    popen = RecordingPopen()
    runner = BoundedCommandRunner(popen=popen, kill_grace_seconds=0.05)
    code = "import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(30)\n"

    with pytest.raises(ExecutionError):
        run_probe(
            child(code),
            limits={"max_output_bytes": 1024, "timeout_seconds": 1},
            runner=runner,
        )

    assert popen.processes[0].returncode == -9


# ---------------------------------------------------------------------------
# Failure mapping
# ---------------------------------------------------------------------------


def test_a_missing_binary_is_refused_before_spawning() -> None:
    """A program absent from the child PATH is ``E_BINARY_MISSING``, not ENOENT."""
    popen = RecordingPopen()
    runner = BoundedCommandRunner(popen=popen)
    tool = make_tool(["--version"], binary="definitely-not-a-real-program-xyz")

    with pytest.raises(ExecutionError) as caught:
        runner.run(tool, make_context())

    assert caught.value.code is ErrorCode.E_BINARY_MISSING
    assert caught.value.reason == "binary_not_found"
    assert caught.value.details == {"binary": "definitely-not-a-real-program-xyz"}
    assert popen.calls == []


def test_a_tool_without_a_binary_is_a_wiring_error() -> None:
    """An argv tool with no binary cannot be resolved."""
    tool = make_tool(["--version"], binary="")

    with pytest.raises(ExecutionError) as caught:
        BoundedCommandRunner().run(tool, make_context())
    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == "argv_binary_missing"


@pytest.mark.parametrize(
    ("error", "code", "reason"),
    [
        (FileNotFoundError(2, "gone"), ErrorCode.E_BINARY_MISSING, "binary_unavailable"),
        (
            PermissionError(13, "denied"),
            ErrorCode.E_PERMISSION_DENIED,
            "binary_not_executable",
        ),
    ],
)
def test_popen_failures_map_to_closed_plan_codes(
    error: OSError,
    code: ErrorCode,
    reason: str,
) -> None:
    """A spawn race cannot leak a raw errno or ``str(exc)`` into the envelope."""

    def failing_popen(*_args: Any, **_kwargs: Any) -> subprocess.Popen[bytes]:
        raise error

    runner = BoundedCommandRunner(popen=failing_popen)

    with pytest.raises(ExecutionError) as caught:
        run_probe(["--version"], runner=runner)

    assert caught.value.code is code
    assert caught.value.reason == reason


def test_a_nonzero_exit_is_e_upstream_failed_with_the_exit_code() -> None:
    """The child's status is audit data; the message stays the fixed literal."""
    with pytest.raises(ExecutionError) as caught:
        run_probe(child("import sys; sys.exit(3)"))

    assert caught.value.code is ErrorCode.E_UPSTREAM_FAILED
    assert caught.value.reason == "nonzero_exit"
    assert caught.value.details == {"exit_code": 3}


@pytest.mark.parametrize(
    ("limits", "limit_key"),
    [
        ({"max_output_bytes": 0, "timeout_seconds": 5}, "max_output_bytes"),
        ({"max_output_bytes": True, "timeout_seconds": 5}, "max_output_bytes"),
        ({"max_output_bytes": "8", "timeout_seconds": 5}, "max_output_bytes"),
        ({"max_output_bytes": 1024, "timeout_seconds": 0}, "timeout_seconds"),
        ({"max_output_bytes": 1024, "timeout_seconds": -1}, "timeout_seconds"),
        ({"max_output_bytes": 1024, "timeout_seconds": float("inf")}, "timeout_seconds"),
    ],
)
def test_impossible_limits_are_refused_before_spawning(
    limits: dict[str, object],
    limit_key: str,
) -> None:
    """A limit map mutated after validation cannot widen or disable a cap."""
    popen = RecordingPopen()
    runner = BoundedCommandRunner(popen=popen)

    with pytest.raises(ExecutionError) as caught:
        run_probe(child("print('never')"), limits=limits, runner=runner)  # pyright: ignore[reportArgumentType]

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == "invalid_limit"
    assert caught.value.detail == limit_key
    assert popen.calls == []


# ---------------------------------------------------------------------------
# Constructor validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "exception"),
    [
        ({"popen": "Popen"}, TypeError),
        ({"clock": 1}, TypeError),
        ({"which": "which"}, TypeError),
        ({"base_env": ["PATH"]}, TypeError),
        ({"chunk_size": 0}, ValueError),
        ({"chunk_size": True}, TypeError),
        ({"kill_grace_seconds": -0.1}, ValueError),
        ({"kill_grace_seconds": "0.1"}, TypeError),
        ({"default_max_output_bytes": 0}, ValueError),
        ({"default_timeout_seconds": 0}, ValueError),
        ({"default_timeout_seconds": True}, TypeError),
    ],
)
def test_runner_constructor_validates_its_collaborators(
    kwargs: dict[str, Any],
    exception: type[Exception],
) -> None:
    """A misconfigured runner fails at construction, not mid-call."""
    with pytest.raises(exception):
        BoundedCommandRunner(**kwargs)


def test_runner_accepts_the_plan_chunk_size_and_a_base_environment() -> None:
    """The base env is merged under the catalog's explicit values."""
    popen = RecordingPopen()
    runner = BoundedCommandRunner(
        popen=popen,
        chunk_size=ARGV_CHUNK_BYTES,
        base_env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"},
    )
    tool = make_tool(child("print('hi')"), env={"LC_ALL": "POSIX"})

    runner.run(tool, make_context())

    assert popen.calls[0][1]["env"] == {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "POSIX"}


# ---------------------------------------------------------------------------
# Executor integration: the Deadline reaches a native handler
# ---------------------------------------------------------------------------


def test_a_native_handler_receives_a_deadline_from_the_effective_limits(
    tmp_path: Path,
) -> None:
    """Plan §7.4: native execution is cooperative, budgeted, and immutable."""
    seen: list[DispatchContext] = []

    def handler(context: DispatchContext) -> Any:
        seen.append(context)
        assert context.deadline is not None
        return {"ok": True}

    tool = CatalogTool(
        name="probe",
        category="filesystem",
        description="deadline probe",
        parameters={"type": "object", "additionalProperties": False},
        handler=HANDLER_ID,
        limits={"deadline_seconds": 2},
    )
    catalog = Catalog(
        schema_version="1.0.0",
        metadata={},
        policy=Policy(allowed_roots=(str(tmp_path),)),
        limits_defaults={"deadline_seconds": 5},
        tools=(tool,),
    )
    executor = Executor(
        catalog,
        HandlerRegistry({HANDLER_ID: handler}),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("probe", {})

    assert envelope.ok
    deadline = seen[0].deadline
    assert isinstance(deadline, Deadline)
    assert deadline.seconds == 2.0
    assert deadline.unlimited is False


def test_an_argv_context_carries_no_cooperative_deadline(tmp_path: Path) -> None:
    """argv tools are bounded by the runner's wall-clock timeout instead."""
    seen: list[DispatchContext] = []

    class Runner:
        def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
            seen.append(context)
            return HandlerResult(data={"stdout": "", "stderr": ""}, exit_code=0)

    tool = CatalogTool(
        name="probe",
        category="system_state",
        description="argv probe",
        parameters={"type": "object", "additionalProperties": False},
        exec_kind="argv",
        binary="systemctl",
        argv=("show", "--"),
        limits={"timeout_seconds": 3},
    )
    catalog = Catalog(
        schema_version="1.0.0",
        metadata={},
        policy=Policy(allowed_roots=(str(tmp_path),)),
        limits_defaults={"timeout_seconds": 15},
        tools=(tool,),
    )
    executor = Executor(
        catalog,
        HandlerRegistry(),
        command_runner=Runner(),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("probe", {})

    assert envelope.ok
    assert seen[0].deadline is None
