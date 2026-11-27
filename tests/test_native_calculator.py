"""Unit and property-based tests for the ``calculator`` handler (plan §4.7, §7.5).

The security-relevant claims are asserted directly:

* the namespace is one frozen table: ``FUNCTION_NAMES`` is exactly the 32
  names ``FUNCTIONS`` implements, and a ``Name`` outside ``CONSTANTS`` (or a
  function used as a value) is ``unknown_name``;
* every other AST node type is unimplemented, so attribute, subscript,
  lambda, comparison, boolean, conditional, f-string and container syntaxes are
  refused rather than filtered — ``__import__`` and ``__class__`` cannot
  resolve;
* cost is bounded: a 256-character input cap, a 34-digit ``Decimal`` context
  and an integral ``**`` exponent with ``|e| <= 1000``;
* division by zero, non-finite results and parser errors are closed-enum
  refusals, never tracebacks;
* ``value`` is a decimal **string** and ``approximate`` says whether a
  transcendental function or an irrational constant contributed.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from jsonschema import Draft202012Validator

from read_tools.catalog import Catalog
from read_tools.cli import build_registry
from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError
from read_tools.native.compute import (
    CALCULATOR_HANDLER_ID,
    CALCULATOR_LIMITS,
    CALCULATOR_RETURNS,
    CALCULATOR_TOOL,
    CALCULATOR_TOOL_NAME,
    CONSTANTS,
    DECIMAL_PRECISION,
    FUNCTION_NAMES,
    FUNCTIONS,
    HANDLERS,
    MAX_EXPONENT,
    MAX_EXPRESSION_LENGTH,
    calculator,
    evaluate,
)
from read_tools.policy import Policy
from tools.lint_catalog import lint_catalog

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"

DEFAULT_LIMITS: dict[str, int] = {"deadline_seconds": 2}

#: The 16 names the plan names explicitly; all must be in the frozen table.
REQUIRED_FUNCTIONS = (
    "sqrt",
    "log",
    "exp",
    "sin",
    "cos",
    "tan",
    "asin",
    "acos",
    "atan",
    "log10",
    "fabs",
    "gamma",
    "lgamma",
    "erf",
    "erfc",
    "round",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped entry."""
    return {
        "schema_version": "1.1.0",
        "catalog": {
            "name": "read_tools",
            "description": "Test catalog for the calculator row.",
            "handler_registry": "read_tools",
            "platforms": ["linux"],
        },
        "policy": {
            "allowed_roots": ["~"],
            "denied_paths": ["/etc/shadow*"],
            "denied_env_patterns": ["*KEY*"],
            "symlink_policy": "deny-any-component",
            "require_regular_file_for_read": True,
            "deny_when_running_as_root": True,
            "child_env": {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"},
            "binary_allowlist": ["systemctl"],
        },
        "limits_defaults": dict(DEFAULT_LIMITS),
        "tools": [json.loads(json.dumps(CALCULATOR_TOOL))],
    }


def make_context(
    expression: object,
    *,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    return DispatchContext(
        tool=CALCULATOR_TOOL_NAME,
        arguments={"expression": expression},
        limits=dict(DEFAULT_LIMITS),
        policy=Policy(allowed_roots=("~",)),
        deadline=deadline,
    )


def refusal(expression: str) -> ExecutionError:
    """Evaluate ``expression`` and return the raised refusal."""
    with pytest.raises(ExecutionError) as caught:
        evaluate(expression)
    return caught.value


# ---------------------------------------------------------------------------
# Catalog entry and wiring
# ---------------------------------------------------------------------------


def test_the_entry_declares_the_fixed_handler_and_limits() -> None:
    """The entry is the §4.7 shape: native handler, 2-second deadline."""
    assert CALCULATOR_TOOL["name"] == CALCULATOR_TOOL_NAME == "calculator"
    assert CALCULATOR_TOOL["read_only"] is True
    assert CALCULATOR_TOOL["category"] == "compute"
    assert CALCULATOR_TOOL["exec"] == {
        "kind": "native",
        "handler": CALCULATOR_HANDLER_ID,
    }
    assert CALCULATOR_TOOL["limits"] == dict(CALCULATOR_LIMITS) == {"deadline_seconds": 2}


def test_the_expression_parameter_is_capped_at_256_characters() -> None:
    """The schema's cap and the evaluator's cap are the same constant."""
    properties = CALCULATOR_TOOL["parameters"]["properties"]

    assert CALCULATOR_TOOL["parameters"]["required"] == ["expression"]
    assert properties["expression"]["x-validator"] == "query-string"
    assert properties["expression"]["minLength"] == 1
    assert properties["expression"]["maxLength"] == MAX_EXPRESSION_LENGTH == 256


def test_the_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_loader_keeps_the_handler_id_verbatim() -> None:
    """Loading performs no rewrite of the handler id or the limits."""
    catalog = Catalog.from_document(make_document(), expected_tool_count=1)
    tool = catalog.tool(CALCULATOR_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "native"
    assert tool.handler == CALCULATOR_HANDLER_ID
    assert tool.limits == CALCULATOR_LIMITS


def test_the_default_registry_publishes_the_handler() -> None:
    """``build_registry`` registers exactly the mapping this module ships."""
    assert HANDLERS[CALCULATOR_HANDLER_ID] is calculator
    assert CALCULATOR_HANDLER_ID in build_registry().names


def test_the_returns_schema_requires_a_string_value() -> None:
    """``value`` is a string, never a JSON number (F: no float rounding)."""
    assert CALCULATOR_RETURNS["required"] == ["expression", "value", "approximate"]
    validator = Draft202012Validator(CALCULATOR_RETURNS)
    payload = {"expression": "1 + 1", "value": "2", "approximate": False}

    assert list(validator.iter_errors(payload)) == []
    numeric = {"expression": "1 + 1", "value": 2, "approximate": False}
    assert list(validator.iter_errors(numeric))


# ---------------------------------------------------------------------------
# The frozen namespace
# ---------------------------------------------------------------------------


def test_the_function_table_is_exactly_the_32_published_names() -> None:
    """One tuple is the whole callable namespace, with no second lookup path."""
    assert len(FUNCTION_NAMES) == 32
    assert len(set(FUNCTION_NAMES)) == 32
    assert set(FUNCTION_NAMES) == set(FUNCTIONS)
    assert set(REQUIRED_FUNCTIONS) <= set(FUNCTION_NAMES)


def test_the_constants_are_the_34_digit_values() -> None:
    """``pi`` and ``e`` are literals, not computed at import time."""
    assert CONSTANTS["pi"] == Decimal("3.141592653589793238462643383279503")
    assert CONSTANTS["e"] == Decimal("2.718281828459045235360287471352662")
    assert DECIMAL_PRECISION == 34


# ---------------------------------------------------------------------------
# Exact arithmetic
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("1+1", "2"),
        ("2*3+4", "10"),
        ("(1+2)*3", "9"),
        ("10-4", "6"),
        ("7//2", "3"),
        ("-7//2", "-3"),
        ("7%3", "1"),
        ("2**10", "1024"),
        ("2**0", "1"),
        ("-5 + 2", "-3"),
        ("+5", "5"),
        ("0.1 + 0.2", "0.3"),
        ("1.5 * 2", "3.0"),
    ],
)
def test_exact_arithmetic_returns_a_decimal_string(expression: str, expected: str) -> None:
    """The six operators plus unary signs are exact and marked non-approximate."""
    value, approximate = evaluate(expression)

    assert value == expected
    assert approximate is False


@given(
    st.integers(min_value=-(10**9), max_value=10**9),
    st.integers(min_value=-(10**9), max_value=10**9),
)
def test_property_add_sub_mul_round_trip_through_decimal(left: int, right: int) -> None:
    """Integer arithmetic is exact for every signed pair in range."""
    assert Decimal(evaluate(f"({left}) + ({right})")[0]) == Decimal(left) + Decimal(right)
    assert Decimal(evaluate(f"({left}) - ({right})")[0]) == Decimal(left) - Decimal(right)
    assert Decimal(evaluate(f"({left}) * ({right})")[0]) == Decimal(left) * Decimal(right)


@given(
    st.integers(min_value=0, max_value=10**6),
    st.integers(min_value=1, max_value=10**6),
)
def test_property_floor_division_and_modulo_round_trip(left: int, right: int) -> None:
    """For non-negative operands Decimal's // and % agree with Python's."""
    assert Decimal(evaluate(f"({left}) // ({right})")[0]) == Decimal(left // right)
    assert Decimal(evaluate(f"({left}) % ({right})")[0]) == Decimal(left % right)


@given(st.integers(min_value=0, max_value=10), st.integers(min_value=1, max_value=30))
def test_property_small_integer_exponents(base: int, exponent: int) -> None:
    """A bounded integer power below the 34-digit precision is exact.

    ``10**30`` is the largest case (31 digits), so the context never has to
    round and the comparison with Python's integer power is exact.
    """
    assert Decimal(evaluate(f"{base} ** {exponent}")[0]) == Decimal(base**exponent)


def test_division_keeps_the_34_digit_precision() -> None:
    """``1/3`` is rounded to exactly the context precision, not a float's 17."""
    value, approximate = evaluate("1/3")

    assert value == "0.3333333333333333333333333333333333"
    assert len(value.split(".")[1]) == DECIMAL_PRECISION
    assert approximate is False


def test_exact_helpers_are_not_approximate() -> None:
    """``fabs``, ``floor``, ``ceil``, ``trunc`` and ``round`` are exact."""
    assert evaluate("fabs(-3)") == ("3", False)
    assert evaluate("floor(2.7)") == ("2", False)
    assert evaluate("ceil(-2.7)") == ("-2", False)
    assert evaluate("trunc(-2.7)") == ("-2", False)
    assert evaluate("round(2.5)") == ("2", False)
    assert evaluate("round(3.5)") == ("4", False)
    assert evaluate("round(1.2345, 2)") == ("1.23", False)


# ---------------------------------------------------------------------------
# Irrational constants and transcendental functions
# ---------------------------------------------------------------------------


def test_pi_and_e_resolve_and_are_marked_approximate() -> None:
    """The two constants are the table's only ``Name`` values."""
    assert evaluate("pi") == (str(CONSTANTS["pi"]), True)
    assert evaluate("e") == (str(CONSTANTS["e"]), True)


def test_sqrt_two_is_the_plan_value() -> None:
    """``sqrt`` uses the 34-digit Decimal context (plan §4.7 example)."""
    value, approximate = evaluate("sqrt(2)")

    assert value == "1.414213562373095048801688724209698"
    assert approximate is True


def test_trigonometric_and_logarithmic_results_are_approximate() -> None:
    """Every math-backed function reports ``approximate`` rather than pretending."""
    for expression in ("sin(0)", "cos(0)", "log(1)", "log10(100)", "gamma(5)", "erf(1)"):
        value, approximate = evaluate(expression)
        assert isinstance(value, str)
        assert approximate is True, expression


def test_approximate_is_contagious_through_arithmetic() -> None:
    """A constant or function anywhere in the tree marks the whole result."""
    value, approximate = evaluate("2 * pi + 1")

    assert approximate is True
    assert Decimal(value) > 7


# ---------------------------------------------------------------------------
# Closed namespace and unimplemented syntaxes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "expression",
    [
        "__import__('os')",
        "__class__",
        "open('/etc/passwd')",
        "eval('1')",
        "exec('1')",
        "globals()",
        "getattr(1, 'x')",
        "foo(1)",
        "sqrt",
        "nan",
        "inf",
    ],
)
def test_a_name_outside_the_tables_is_unknown(expression: str) -> None:
    """No name resolves unless it is a constant or a callable table entry."""
    error = refusal(expression)

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == "unknown_name"


@pytest.mark.parametrize(
    "expression",
    [
        "",
        "   ",
        "1 +",
        "1; 2",
        "a = 1",
        "1 if 2 else 3",
        "1 < 2",
        "1 == 1",
        "lambda x: x",
        "[1, 2][0]",
        "{'a': 1}",
        "(1, 2)",
        "().__class__.__bases__",
        "1.0.bit_length()",
        "True",
        "'text'",
        "f'{1}'",
        "1 @ 2",
        "~1",
        "not 1",
        "sqrt(1, 2)",
        "sqrt(x=1)",
    ],
)
def test_unimplemented_syntax_is_a_closed_refusal(expression: str) -> None:
    """Anything outside the implemented subset is ``invalid_syntax``."""
    error = refusal(expression)

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason in {"invalid_syntax", "unknown_name"}
    assert "Traceback" not in str(error)


def test_leading_whitespace_is_stripped_once() -> None:
    """``mode='eval'`` treats a leading space as indentation; we strip first."""
    assert evaluate("   1 + 2 ")[0] == "3"
    assert evaluate("\t2**3\n")[0] == "8"


def test_an_ast_escape_cannot_reach_the_import_machinery() -> None:
    """Even a syntactically valid dunder walk never resolves a name."""
    for expression in (
        "__import__('os').system('id')",
        "().__class__.__bases__[0].__subclasses__()",
        "getattr(__builtins__, 'eval')('1')",
    ):
        assert refusal(expression).code is ErrorCode.E_INVALID_ARGUMENT


# ---------------------------------------------------------------------------
# Cost bounds and domain edges
# ---------------------------------------------------------------------------


def test_the_expression_length_cap_is_enforced_before_parsing() -> None:
    """257 characters is ``expression_too_long``; 256 still evaluates."""
    assert refusal("1" * (MAX_EXPRESSION_LENGTH + 1)).reason == "expression_too_long"
    assert evaluate("1" * MAX_EXPRESSION_LENGTH)[0].startswith("111")


@pytest.mark.parametrize(
    "expression",
    ["9**9**9**9", "2**1001", "2**-1001", "2**0.5", "2**(1/3)"],
)
def test_an_out_of_range_or_non_integral_exponent_is_refused(expression: str) -> None:
    """The exponent cap is checked before the power is computed."""
    assert refusal(expression).reason == "exponent_out_of_range"


def test_the_exponent_cap_boundary_is_inclusive() -> None:
    """``|e| <= 1000`` is the rule; 1000 is allowed, 1001 is not."""
    assert evaluate("2**1000")[0] != ""
    assert refusal("2**1001").reason == "exponent_out_of_range"


def test_zero_to_a_negative_power_is_division_by_zero() -> None:
    """``0**-1`` is refused before Decimal raises a domain edge."""
    assert refusal("0**-1").reason == "division_by_zero"


@pytest.mark.parametrize("expression", ["1/0", "1//0"])
def test_division_by_zero_is_a_closed_refusal(expression: str) -> None:
    """A trapped ``Decimal`` division never reaches the caller as a traceback."""
    assert refusal(expression).reason == "division_by_zero"


def test_domain_edges_are_invalid_operations_not_tracebacks() -> None:
    """``sqrt(-1)`` and ``log(-1)`` are invalid operations, contained."""
    assert refusal("sqrt(-1)").reason in {"invalid_operation", "non_finite_result"}
    assert refusal("log(-1)").reason in {"invalid_operation", "non_finite_result"}


def test_a_non_finite_literal_is_refused() -> None:
    """A float literal that parses to infinity (``1e999``) never becomes Inf."""
    assert refusal("1e999").reason == "non_finite_result"


def test_an_overflowing_function_is_a_non_finite_result() -> None:
    """``exp(10000000)`` exceeds the Decimal exponent range and is refused."""
    assert refusal("exp(10000000)").reason == "non_finite_result"


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


def test_the_handler_returns_the_declared_payload() -> None:
    """The payload is the expression, its decimal string and the flag."""
    result = calculator(make_context("2 + 3 * 4"))

    assert result.data == {"expression": "2 + 3 * 4", "value": "14", "approximate": False}
    assert result.bytes_out is not None
    assert result.bytes_out > 0
    assert result.truncated is False


def test_the_handler_is_deterministic() -> None:
    """The same expression twice yields the same value and flag."""
    first = calculator(make_context("sqrt(2)"))
    second = calculator(make_context("sqrt(2)"))

    assert first.data == second.data


def test_an_expired_deadline_stops_the_evaluation() -> None:
    """The cooperative budget is checked before the expression is evaluated."""
    with pytest.raises(ExecutionError) as caught:
        calculator(make_context("1 + 1", deadline=Deadline(seconds=0)))

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


@pytest.mark.parametrize("expression", [3, None, [], ""])
def test_a_non_string_expression_is_refused(expression: object) -> None:
    """The handler re-checks the argument type as a wiring guard."""
    context = make_context("1")
    object.__setattr__(context, "arguments", {"expression": expression})

    with pytest.raises(ExecutionError) as caught:
        calculator(context)

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "argument_not_a_string"


def test_the_max_exponent_constant_is_the_plan_value() -> None:
    """The cap is 1000, not an accident of the implementation."""
    assert MAX_EXPONENT == 1000
