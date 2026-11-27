"""Native bounded arithmetic: ``calculator`` (v1.1 plan §4.7, §7.5).

The tool evaluates one arithmetic expression over :class:`decimal.Decimal` and
returns a **decimal string**, never a JSON number, so a 34-digit result cannot
be silently rounded by a consumer's float parser.

The namespace is closed by construction (plan §7.5, D17):

* the expression is parsed with ``ast.parse(mode="eval")`` and walked by an
  interpreter that implements only ``Constant`` (int/float), ``BinOp``
  (``+ - * / // % **``), ``UnaryOp`` (``+ -``), parentheses, ``Call`` whose
  ``func`` is a ``Name``, and ``Name`` itself;
* ``Name`` resolves **only** through :data:`CONSTANTS` (``pi`` and ``e``) and
  :data:`FUNCTIONS` (the fixed 32 names of :data:`FUNCTION_NAMES`). An
  identifier outside those tables is ``unknown_name``; a function used as a
  value is not a value and is refused the same way;
* ``Attribute``, ``Subscript``, ``Lambda``, ``Compare``, ``BoolOp``,
  ``IfExp``, ``JoinedStr``, ``NamedExpr``, comprehensions, containers and every
  other node type remain **unimplemented**, so those syntaxes are unreachable
  rather than filtered (F5). ``__import__``, ``__class__`` and friends are not
  names in the table, so they cannot resolve.

Cost is bounded three ways: the 256-character input cap, the ``Decimal``
context ``prec=34``, and a rule that a ``**`` exponent must be an integer with
``|exponent| <= 1000`` (``exponent_out_of_range``). ``9**9**9**9`` is refused
before the outer exponent is computed (its inner value exceeds the cap).
Division by zero is a trapped ``division_by_zero``; a non-finite result — a
``NaN``/``Inf`` from a domain edge or an overflow — is ``non_finite_result``.
A parser error is ``invalid_syntax`` (the expression is stripped once first,
because ``mode="eval"`` treats a leading space as an indentation error, F14).

``approximate`` is ``true`` when the result came from a transcendental
function or one of the two irrational constants, and ``false`` for the exact
operators and the exact helpers (``fabs``, ``floor``, ``ceil``, ``trunc``,
``round``). ``sqrt`` is marked approximate because its result is rounded to the
34-digit context, even though it is algebraic.

Provenance: the AST-walk discipline and the fixed function table are written
against OpenJarvis 1.0.5.dev257+g556ddf3 (`tools/calculator.py`; Apache-2.0).
Its ``float``/``complex`` arithmetic and unguarded ``ast.Pow`` are replaced by
``Decimal`` and the exponent cap recorded above.
"""

from __future__ import annotations

import ast
import json
import math
from collections.abc import Callable, Mapping, Sequence
from decimal import (
    ROUND_CEILING,
    ROUND_DOWN,
    ROUND_FLOOR,
    ROUND_HALF_EVEN,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from typing import Any, Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.registry import Handler

__all__ = [
    "CALCULATOR_HANDLER_ID",
    "CALCULATOR_LIMITS",
    "CALCULATOR_RETURNS",
    "CALCULATOR_TOOL",
    "CALCULATOR_TOOL_NAME",
    "CONSTANTS",
    "DECIMAL_PRECISION",
    "FUNCTIONS",
    "FUNCTION_NAMES",
    "HANDLERS",
    "MAX_EXPONENT",
    "MAX_EXPRESSION_LENGTH",
    "calculator",
    "evaluate",
]

#: Logical handler id of the catalog's ``calculator`` tool (plan §4.7).
CALCULATOR_HANDLER_ID: Final = "compute.calculator"

#: Catalog tool name; the executor looks tools up by exact match.
CALCULATOR_TOOL_NAME: Final = "calculator"

#: ``Decimal`` precision and the exponent magnitude cap (plan §7.5).
DECIMAL_PRECISION: Final = 34
MAX_EXPONENT: Final = 1000

#: The expression cap; also the schema's ``maxLength`` (plan §4.7).
MAX_EXPRESSION_LENGTH: Final = 256

#: ``pi`` and ``e`` to 34 significant digits.
CONSTANTS: Final[Mapping[str, Decimal]] = {
    "pi": Decimal("3.141592653589793238462643383279503"),
    "e": Decimal("2.718281828459045235360287471352662"),
}

#: The exact 32 names :data:`FUNCTIONS` exposes. This tuple is the whole
#: callable namespace; there is no second lookup path.
FUNCTION_NAMES: Final[tuple[str, ...]] = (
    "sqrt",
    "exp",
    "ln",
    "log",
    "log10",
    "log2",
    "log1p",
    "expm1",
    "sin",
    "cos",
    "tan",
    "asin",
    "acos",
    "atan",
    "atan2",
    "sinh",
    "cosh",
    "tanh",
    "asinh",
    "acosh",
    "atanh",
    "gamma",
    "lgamma",
    "erf",
    "erfc",
    "fabs",
    "floor",
    "ceil",
    "trunc",
    "hypot",
    "copysign",
    "round",
)

#: Functions whose result is exact for a Decimal argument; every other function
#: (and the constants) makes the result ``approximate``.
_EXACT_FUNCTIONS: Final[frozenset[str]] = frozenset({"fabs", "floor", "ceil", "trunc", "round"})

#: Declared ``returns`` schema for the catalog entry.
CALCULATOR_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "Exact decimal result of one arithmetic expression.",
    "required": ["expression", "value", "approximate"],
    "additionalProperties": False,
    "properties": {
        "expression": {
            "type": "string",
            "description": "The caller's expression, unchanged.",
        },
        "value": {
            "type": "string",
            "description": (
                "Decimal string of the result. Never a JSON number, so a "
                "34-digit value cannot be rounded by a float parser."
            ),
        },
        "approximate": {
            "type": "boolean",
            "description": (
                "True when a transcendental function or an irrational constant "
                "contributed; false for exact arithmetic and exact helpers."
            ),
        },
    },
}

#: Per-tool limits (plan §4.7).
CALCULATOR_LIMITS: Final[Mapping[str, int]] = {"deadline_seconds": 2}

#: The catalog entry of plan §4.7, kept beside the handler that implements it.
CALCULATOR_TOOL: Final[Mapping[str, Any]] = {
    "name": CALCULATOR_TOOL_NAME,
    "title": "Arithmetic calculator",
    "category": "compute",
    "read_only": True,
    "description": (
        "Evaluates one arithmetic expression over 34-digit decimals: + - * / // % **, "
        "unary signs, pi, e and a fixed 32-name function table. No names, attributes, "
        "subscripts, lambdas or comparisons exist, and exponents are bounded."
    ),
    "exec": {"kind": "native", "handler": CALCULATOR_HANDLER_ID},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["expression"],
        "properties": {
            "expression": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_EXPRESSION_LENGTH,
                "x-validator": "query-string",
                "description": (
                    "Arithmetic expression, e.g. '2 + 3 * 4' or 'sqrt(2)'. At most 256 characters."
                ),
            },
        },
    },
    "returns": dict(CALCULATOR_RETURNS),
    "limits": dict(CALCULATOR_LIMITS),
}


def evaluate(expression: str) -> tuple[str, bool]:
    """Evaluate ``expression`` under the closed decimal namespace.

    Returns ``(decimal_string, approximate)``. Every refusal is an
    :class:`ExecutionError` with ``E_INVALID_ARGUMENT`` and one of the plan's
    reasons: ``invalid_syntax``, ``unknown_name``, ``exponent_out_of_range``,
    ``division_by_zero``, ``invalid_operation``, ``non_finite_result`` or
    ``expression_too_long``.
    """
    if not isinstance(expression, str):
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_a_string",
            detail="expression",
        )
    if len(expression) > MAX_EXPRESSION_LENGTH:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="expression_too_long",
            detail="expression",
        )
    text = expression.strip()
    if not text:
        raise _refusal("invalid_syntax")
    try:
        tree = ast.parse(text, mode="eval")
    except (SyntaxError, ValueError) as exc:
        raise _refusal("invalid_syntax") from exc

    try:
        with localcontext() as context:
            context.prec = DECIMAL_PRECISION
            value, approximate = _evaluate_node(tree.body)
    except DivisionByZero as exc:
        raise _refusal("division_by_zero") from exc
    except InvalidOperation as exc:
        raise _refusal("invalid_operation") from exc
    except Overflow as exc:
        raise _refusal("non_finite_result") from exc
    if not value.is_finite():
        raise _refusal("non_finite_result")
    return str(value), approximate


def calculator(context: DispatchContext) -> HandlerResult:
    """Evaluate one expression and return the declared payload (plan §4.7)."""
    _check_deadline(context.deadline)
    expression = _string_argument(context.arguments, "expression")
    value, approximate = evaluate(expression)
    _check_deadline(context.deadline)
    payload: dict[str, object] = {
        "expression": expression,
        "value": value,
        "approximate": approximate,
    }
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return HandlerResult(data=payload, bytes_out=len(encoded))


def _evaluate_node(node: ast.AST) -> tuple[Decimal, bool]:
    """Walk one AST node and return ``(value, approximate)``."""
    if isinstance(node, ast.Constant):
        return _constant(node.value)
    if isinstance(node, ast.Name):
        return _name(node.id)
    if isinstance(node, ast.BinOp):
        return _binary(node)
    if isinstance(node, ast.UnaryOp):
        return _unary(node)
    if isinstance(node, ast.Call):
        return _call(node)
    raise _refusal("invalid_syntax", detail=type(node).__name__)


def _constant(value: object) -> tuple[Decimal, bool]:
    """Accept int and float literals; refuse bool, strings and everything else."""
    if isinstance(value, bool):
        raise _refusal("invalid_syntax", detail="bool_constant")
    if isinstance(value, int):
        return Decimal(value), False
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _refusal("non_finite_result")
        return Decimal(str(value)), False
    raise _refusal("invalid_syntax", detail=type(value).__name__)


def _name(identifier: str) -> tuple[Decimal, bool]:
    """Resolve a bare name through the constant table only."""
    constant = CONSTANTS.get(identifier)
    if constant is None:
        raise _refusal("unknown_name", detail=identifier)
    return constant, True


def _binary(node: ast.BinOp) -> tuple[Decimal, bool]:
    """Apply one of the six arithmetic operators, with a bounded exponent."""
    left, left_approximate = _evaluate_node(node.left)
    right, right_approximate = _evaluate_node(node.right)
    approximate = left_approximate or right_approximate
    operator = node.op

    if isinstance(operator, ast.Pow):
        exponent = _checked_exponent(right)
        if left == 0 and exponent < 0:
            raise _refusal("division_by_zero")
        return left**exponent, approximate
    if isinstance(operator, ast.Add):
        return left + right, approximate
    if isinstance(operator, ast.Sub):
        return left - right, approximate
    if isinstance(operator, ast.Mult):
        return left * right, approximate
    if isinstance(operator, ast.Div):
        return left / right, approximate
    if isinstance(operator, ast.FloorDiv):
        return left // right, approximate
    if isinstance(operator, ast.Mod):
        return left % right, approximate
    raise _refusal("invalid_syntax", detail=type(operator).__name__)


def _unary(node: ast.UnaryOp) -> tuple[Decimal, bool]:
    """Apply unary ``+`` or ``-``; ``not`` and ``~`` are not implemented."""
    operand, approximate = _evaluate_node(node.operand)
    if isinstance(node.op, ast.UAdd):
        return +operand, approximate
    if isinstance(node.op, ast.USub):
        return -operand, approximate
    raise _refusal("invalid_syntax", detail=type(node.op).__name__)


def _call(node: ast.Call) -> tuple[Decimal, bool]:
    """Call one name from the frozen function table with positional arguments."""
    if not isinstance(node.func, ast.Name):
        raise _refusal("invalid_syntax", detail="call_target")
    if node.keywords:
        raise _refusal("invalid_syntax", detail="keyword_argument")
    function = FUNCTIONS.get(node.func.id)
    if function is None:
        raise _refusal("unknown_name", detail=node.func.id)
    arguments: list[Decimal] = []
    approximate = node.func.id not in _EXACT_FUNCTIONS
    for argument in node.args:
        value, argument_approximate = _evaluate_node(argument)
        arguments.append(value)
        approximate = approximate or argument_approximate
    return function(arguments), approximate


def _checked_exponent(value: Decimal) -> int:
    """Require an integral exponent within ``|e| <= MAX_EXPONENT``."""
    if value != value.to_integral_value():
        raise _refusal("exponent_out_of_range")
    exponent = int(value)
    if abs(exponent) > MAX_EXPONENT:
        raise _refusal("exponent_out_of_range")
    return exponent


def _check_deadline(deadline: Deadline | None) -> None:
    """Raise the plan's deadline error when the cooperative budget is spent."""
    if deadline is not None:
        deadline.check()


def _refusal(reason: str, detail: str | None = None) -> ExecutionError:
    """Build the closed-enum refusal used by the evaluator."""
    return ExecutionError(ErrorCode.E_INVALID_ARGUMENT, reason=reason, detail=detail)


def _string_argument(arguments: Mapping[str, Any], name: str) -> str:
    """Return a string argument or fail through the closed error enum."""
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_a_string",
            detail=name,
        )
    return value


# ---------------------------------------------------------------------------
# The fixed 32-name function table
# ---------------------------------------------------------------------------


def _require_arity(arguments: Sequence[Decimal], count: int) -> None:
    """Refuse an arity the table entry does not implement."""
    if len(arguments) != count:
        raise _refusal("invalid_syntax", detail="arity")


def _decimal_unary(
    operation: Callable[[Decimal], Decimal],
) -> Callable[[Sequence[Decimal]], Decimal]:
    """Wrap a one-argument Decimal operation from the table."""

    def call(arguments: Sequence[Decimal]) -> Decimal:
        _require_arity(arguments, 1)
        return operation(arguments[0])

    return call


def _math_unary(function: Callable[[float], float]) -> Callable[[Sequence[Decimal]], Decimal]:
    """Wrap a one-argument ``math`` function, converting through ``float``."""

    def call(arguments: Sequence[Decimal]) -> Decimal:
        _require_arity(arguments, 1)
        try:
            return _from_float(function(_to_float(arguments[0])))
        except ValueError as exc:
            raise _refusal("invalid_operation") from exc
        except OverflowError as exc:
            raise _refusal("non_finite_result") from exc

    return call


def _math_binary(
    function: Callable[[float, float], float],
) -> Callable[[Sequence[Decimal]], Decimal]:
    """Wrap a two-argument ``math`` function, converting through ``float``."""

    def call(arguments: Sequence[Decimal]) -> Decimal:
        _require_arity(arguments, 2)
        try:
            return _from_float(function(_to_float(arguments[0]), _to_float(arguments[1])))
        except ValueError as exc:
            raise _refusal("invalid_operation") from exc
        except OverflowError as exc:
            raise _refusal("non_finite_result") from exc

    return call


def _to_float(value: Decimal) -> float:
    """Convert to ``float``; a non-finite conversion is refused."""
    result = float(value)
    if not math.isfinite(result):
        raise _refusal("non_finite_result")
    return result


def _from_float(value: float) -> Decimal:
    """Convert a ``math`` result back through its shortest decimal spelling."""
    if not math.isfinite(value):
        raise _refusal("non_finite_result")
    return Decimal(str(value))


def _floor(arguments: Sequence[Decimal]) -> Decimal:
    """Largest integer not greater than the argument, exact."""
    _require_arity(arguments, 1)
    return arguments[0].to_integral_value(rounding=ROUND_FLOOR)


def _ceil(arguments: Sequence[Decimal]) -> Decimal:
    """Smallest integer not less than the argument, exact."""
    _require_arity(arguments, 1)
    return arguments[0].to_integral_value(rounding=ROUND_CEILING)


def _trunc(arguments: Sequence[Decimal]) -> Decimal:
    """Integer part toward zero, exact."""
    _require_arity(arguments, 1)
    return arguments[0].to_integral_value(rounding=ROUND_DOWN)


def _round(arguments: Sequence[Decimal]) -> Decimal:
    """Round to an integer, or to ``n`` decimal places, half-to-even."""
    if len(arguments) == 1:
        return arguments[0].to_integral_value(rounding=ROUND_HALF_EVEN)
    if len(arguments) == 2:
        places = arguments[1]
        if places != places.to_integral_value():
            raise _refusal("invalid_syntax", detail="round_places")
        quantum = Decimal(1).scaleb(-int(places))
        return arguments[0].quantize(quantum, rounding=ROUND_HALF_EVEN)
    raise _refusal("invalid_syntax", detail="arity")


#: The whole callable namespace. Every name in :data:`FUNCTION_NAMES` resolves
#: to exactly one entry here and there is no other lookup path.
FUNCTIONS: Final[Mapping[str, Callable[[Sequence[Decimal]], Decimal]]] = {
    "sqrt": _decimal_unary(Decimal.sqrt),
    "exp": _decimal_unary(Decimal.exp),
    "ln": _decimal_unary(Decimal.ln),
    "log": _decimal_unary(Decimal.ln),
    "log10": _decimal_unary(Decimal.log10),
    "log2": _decimal_unary(lambda value: value.ln() / Decimal(2).ln()),
    "log1p": _math_unary(math.log1p),
    "expm1": _math_unary(math.expm1),
    "sin": _math_unary(math.sin),
    "cos": _math_unary(math.cos),
    "tan": _math_unary(math.tan),
    "asin": _math_unary(math.asin),
    "acos": _math_unary(math.acos),
    "atan": _math_unary(math.atan),
    "atan2": _math_binary(math.atan2),
    "sinh": _math_unary(math.sinh),
    "cosh": _math_unary(math.cosh),
    "tanh": _math_unary(math.tanh),
    "asinh": _math_unary(math.asinh),
    "acosh": _math_unary(math.acosh),
    "atanh": _math_unary(math.atanh),
    "gamma": _math_unary(math.gamma),
    "lgamma": _math_unary(math.lgamma),
    "erf": _math_unary(math.erf),
    "erfc": _math_unary(math.erfc),
    "fabs": _decimal_unary(abs),
    "floor": _floor,
    "ceil": _ceil,
    "trunc": _trunc,
    "hypot": _math_binary(math.hypot),
    "copysign": _math_binary(math.copysign),
    "round": _round,
}

#: Handlers this module contributes, keyed by logical catalog id.
HANDLERS: Final[Mapping[str, Handler]] = {
    CALCULATOR_HANDLER_ID: calculator,
}
