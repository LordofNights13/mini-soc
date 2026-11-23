"""Field matching for rule selections.

A *selection* is a mapping of field name to expected value. All entries must
match (logical AND). An entry's expected value can be:

* a scalar              -> case-insensitive equality
* a list                -> "value is one of"
* a mapping             -> explicit operators (``contains``, ``re``, ``gt`` ...)

The special key ``any_of`` takes a list of nested selections and matches when
at least one of them matches (logical OR).

String comparison is case-insensitive on purpose: the same account shows up as
``Administrator``, ``administrator`` and ``ADMINISTRATOR`` across Windows logs,
and a rule that misses because of casing is worse than useless in a SOC.
"""

from __future__ import annotations

import re
from typing import Any

OPERATORS = (
    "equals",
    "not_equals",
    "contains",
    "not_contains",
    "contains_any",
    "startswith",
    "endswith",
    "re",
    "in",
    "not_in",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
)


class SelectionError(ValueError):
    """Raised when a selection block cannot be understood."""


def _norm(value: Any) -> Any:
    return value.casefold() if isinstance(value, str) else value


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def _to_number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _compare_number(actual: Any, expected: Any, op: str) -> bool:
    left, right = _to_number(actual), _to_number(expected)
    if left is None or right is None:
        return False
    if op == "gt":
        return left > right
    if op == "gte":
        return left >= right
    if op == "lt":
        return left < right
    return left <= right


def match_field(actual: Any, expected: Any) -> bool:
    """Match one field value against one expected specification."""
    if isinstance(expected, dict):
        if not expected:
            raise SelectionError("empty operator mapping")
        return all(_match_operator(actual, op, arg) for op, arg in expected.items())
    if isinstance(expected, (list, tuple, set)):
        return any(match_field(actual, item) for item in expected)
    return _norm(actual) == _norm(expected)


def _match_operator(actual: Any, op: str, arg: Any) -> bool:
    if op not in OPERATORS:
        raise SelectionError(f"unknown operator {op!r}; supported: {', '.join(OPERATORS)}")

    if op == "exists":
        return (actual is not None) is bool(arg)
    if op == "equals":
        return match_field(actual, arg)
    if op == "not_equals":
        return not match_field(actual, arg)
    if op in ("in", "not_in"):
        hit = any(_norm(actual) == _norm(item) for item in _as_list(arg))
        return hit if op == "in" else not hit
    if op in ("gt", "gte", "lt", "lte"):
        return _compare_number(actual, arg, op)

    # Remaining operators are substring/regex tests and need a string.
    if actual is None:
        return op in ("not_contains",)
    text = str(actual).casefold()

    if op == "contains":
        return all(str(item).casefold() in text for item in _as_list(arg))
    if op == "contains_any":
        return any(str(item).casefold() in text for item in _as_list(arg))
    if op == "not_contains":
        return not any(str(item).casefold() in text for item in _as_list(arg))
    if op == "startswith":
        return any(text.startswith(str(item).casefold()) for item in _as_list(arg))
    if op == "endswith":
        return any(text.endswith(str(item).casefold()) for item in _as_list(arg))
    if op == "re":
        return any(re.search(str(item), str(actual), re.IGNORECASE) for item in _as_list(arg))
    raise SelectionError(f"operator {op!r} is listed but not implemented")


def match_selection(event: Any, selection: dict[str, Any] | None) -> bool:
    """Match an event against a selection block (all entries AND-ed)."""
    if not selection:
        return True
    for key, expected in selection.items():
        if key == "any_of":
            if not isinstance(expected, (list, tuple)):
                raise SelectionError("'any_of' expects a list of selections")
            if not any(match_selection(event, sub) for sub in expected):
                return False
            continue
        if key == "all_of":
            if not isinstance(expected, (list, tuple)):
                raise SelectionError("'all_of' expects a list of selections")
            if not all(match_selection(event, sub) for sub in expected):
                return False
            continue
        if not match_field(event.get(key), expected):
            return False
    return True
