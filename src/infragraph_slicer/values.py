"""Static evaluation of simple Terraform expressions for value resolution."""

from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from infragraph_slicer import unresolved as unresolved_vocab
from infragraph_slicer.refs import extract_refs
from infragraph_slicer.store import NodeRecord


class _Invalid:
    pass


INVALID = _Invalid()

MAX_CHOICES = 64


@dataclass(frozen=True)
class AccountIdHole:
    source: str
    inferred: str = ""  # account the stack's path convention names; shown, never used to decide anything


@dataclass(frozen=True)
class AccountArn:
    prefix: str
    suffix: str
    source: str

    def display(self) -> str:
        return f"{self.prefix}${{{self.source}}}{self.suffix}"


class Unknown:
    """An unknown leaf inside a resolved list or map.

    Keys and lengths of a container stay known when only a leaf is unknown-after-apply.
    A bare Unknown is never a Resolution value: `resolved()` turns it into UNRESOLVED.
    Two Unknowns compare equal only so identical shapes de-duplicate; ==/!= on data holding
    one is never decided (see `_apply_binary`).
    """

    __slots__ = ("reason",)

    def __init__(self, reason: str = "unknown value") -> None:
        self.reason = reason or "unknown value"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Unknown)

    def __hash__(self) -> int:
        return 0

    def __repr__(self) -> str:
        return f"Unknown({self.reason})"


class DepRef(Unknown):
    """An unknown leaf that is a reference to a sibling stack's module output.

    `expr` is the Terraform expression (`module.<stack>.<output>...`) the leaf stands for; it is
    empty for a bare `dependency.x.outputs`. A DepRef behaves as Unknown everywhere (functions and
    operators treat it as unknown), and keeps its identity only when passed through unchanged.
    """

    __slots__ = ("module", "expr")

    def __init__(self, module: str, expr: str = "") -> None:
        super().__init__("dependency output")
        self.module = module
        self.expr = expr

    def __eq__(self, other: object) -> bool:
        return isinstance(other, DepRef) and (self.module, self.expr) == (other.module, other.expr)

    def __hash__(self) -> int:
        return hash((self.module, self.expr))

    def step(self, kind: str, raw: Any) -> "DepRef":
        if not self.expr:
            return DepRef(self.module, f"module.{self.module}.{raw}") if kind == "attr" else DepRef(self.module, "")
        if kind == "attr":
            return DepRef(self.module, f"{self.expr}.{raw}")
        if isinstance(raw, int) and not isinstance(raw, bool):
            return DepRef(self.module, f"{self.expr}[{raw}]")
        return DepRef(self.module, f"{self.expr}[{json.dumps(str(raw))}]")


def _dep_of(result: "Resolution") -> DepRef | None:
    if result.unresolved and len(result.values) == 1 and isinstance(result.values[0], DepRef):
        return result.values[0]
    return None


def has_unknown(value: Any) -> bool:
    if isinstance(value, Unknown):
        return True
    if isinstance(value, dict):
        return any(has_unknown(item) for item in value.values())
    if isinstance(value, list):
        return any(has_unknown(item) for item in value)
    return False


def _first_unknown(value: Any) -> Unknown | None:
    if isinstance(value, Unknown):
        return value
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    for item in items:
        found = _first_unknown(item)
        if found is not None:
            return found
    return None


@dataclass(frozen=True)
class ManagedRef:
    node_id: str
    attr: str


@dataclass(frozen=True)
class Resolution:
    values: tuple[Any, ...] = ()
    reason: str = ""
    kind: str = ""  # unresolved.py vocabulary: what failed; "" when the resolver could not tell
    ref: str = ""  # source text of the reference that failed (var.x, module.m.out, ...)

    def describe(self, raw: Any = None) -> str:
        """Specific reason text naming the unresolved expression, for a possible finding."""
        return unresolved_vocab.describe(self.kind, self.ref, raw, self.reason)

    @property
    def unresolved(self) -> bool:
        return bool(self.reason)

    def __repr__(self) -> str:
        if self.unresolved:
            return f"UNRESOLVED({self.reason})"
        return f"RESOLVED{self.values!r}"


def _var_failure(name: str, reason: str) -> tuple[str, str]:
    """(kind, ref) for a variable that did not resolve, from the reason the Terragrunt/Terraform layers gave."""
    ref = f"var.{name}"
    if "get_env(" in reason:
        return unresolved_vocab.TG_PREFIX + "get_env", ref
    if "get_aws_account_id" in reason:
        return unresolved_vocab.TG_PREFIX + "get_aws_account_id", ref
    if reason == "dependency output":
        return unresolved_vocab.TG_PREFIX + "dependency-output", ref
    return unresolved_vocab.VAR_NO_VALUE, ref


def _same_value(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    try:
        return bool(left == right)
    except Exception:
        return left is right


def _without_managed(result: Resolution) -> Resolution:
    if result.unresolved and result.values:
        return failed(result.reason)
    return result


def resolved(*items: Any) -> Resolution:
    if not items:
        return failed("no value")
    for item in items:
        if isinstance(item, Unknown):
            return failed(item.reason)
    unique: list[Any] = []
    for item in items:
        if not any(_same_value(item, seen) for seen in unique):
            unique.append(item)
    if len(unique) > MAX_CHOICES:
        return failed("choice budget")
    return Resolution(tuple(unique))


def failed(reason: str, kind: str = "", ref: str = "") -> Resolution:
    return Resolution((), reason or "unknown value", kind, ref)


def _product(items: list[list[Any]]) -> list[list[Any]] | None:
    size = 1
    for item in items:
        if not item:
            return None
        size *= len(item)
        if size > MAX_CHOICES:
            return None
    combos: list[list[Any]] = [[]]
    for item in items:
        combos = [combo + [option] for combo in combos for option in item]
    return combos


TRAVERSAL_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)"
    r"((?:\.(?:[A-Za-z_][A-Za-z0-9_-]*|\d+)|\[[^\]]*\])*)$"
)
CHAIN_RE = re.compile(r"\.([A-Za-z_][A-Za-z0-9_-]*|\d+)|\[([^\]]*)\]")
INT_RE = re.compile(r"^-?\d+$")
FLOAT_RE = re.compile(r"^-?\d+\.\d+$")
CALL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_:]*)\(")
MISSING_ATTRIBUTE = "missing attribute"
NO_INSTANCES = "no instances"
MAX_DEPTH = 32
MAX_RESOLVED_LEN = 4096
MAX_STEPS = 10000
MAX_RANGE_LEN = 4096


class _LimitExceeded(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _cap_text(text: str) -> str:
    if len(text) > MAX_RESOLVED_LEN:
        raise _LimitExceeded("length cap")
    return text


def join_id(prefix: str, ident: str) -> str:
    return f"{prefix}.{ident}" if prefix else ident


def qualified_ref(ref: str, module_path: str) -> str:
    if not ref.startswith("module."):
        return join_id(module_path, ref)
    parts = ref.split(".")
    if len(parts) < 3:
        return join_id(module_path, ref)
    return join_id(module_path, f"module.{parts[1]}.output.{parts[2]}")


@lru_cache(maxsize=1 << 17)
def _template_end(text: str, start: int) -> int:
    depth = 1
    in_quote = False
    index = start + 2
    while index < len(text):
        char = text[index]
        if char == "\\" and in_quote:
            index += 2
            continue
        if char == '"':
            in_quote = not in_quote
            index += 1
            continue
        if not in_quote:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return index
        index += 1
    return len(text)


def whole_template_body(text: str) -> str | None:
    """The body of `text` when it is exactly one `${...}` (the first `${` closes at the final `}`), else None."""
    if text.startswith("${") and _template_end(text, 0) == len(text) - 1:
        return text[2:-1]
    return None


def _strip_outer_parens(text: str) -> str:
    if not (text.startswith("(") and text.endswith(")")):
        return text
    if _closes_at_end(text):
        return text[1:-1].strip()
    return text


def _closes_at_end(text: str) -> bool:
    depth = 0
    in_quote = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and in_quote:
            index += 2
            continue
        if char == '"':
            in_quote = not in_quote
        elif not in_quote and char == "(":
            depth += 1
        elif not in_quote and char == ")":
            depth -= 1
            if depth == 0:
                return index == len(text) - 1
        index += 1
    return False


def _matching_close(text: str, open_index: int, opener: str, closer: str) -> int:
    depth = 0
    in_quote = False
    index = open_index
    while index < len(text):
        char = text[index]
        if char == "\\" and in_quote:
            index += 2
            continue
        if char == '"' and _unescaped(text, index):
            in_quote = not in_quote
        elif not in_quote:
            if char == opener:
                depth += 1
            elif char == closer:
                depth -= 1
                if depth == 0:
                    return index
        index += 1
    return -1


def _split_primary_chain(text: str) -> tuple[str, str] | None:
    if text.startswith("("):
        end = _matching_close(text, 0, "(", ")")
    elif text[:1] in ("[", "{"):
        end = _matching_close(text, 0, text[0], "]" if text[0] == "[" else "}")
    else:
        call = CALL_RE.match(text)
        if call is None:
            return None
        end = _matching_close(text, call.end() - 1, "(", ")")
    if end < 0 or end >= len(text) - 1:
        return None
    suffix = text[end + 1 :]
    if suffix[0] not in ".[":
        return None
    return text[: end + 1], suffix


def _split_top_level(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_quote = False
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and in_quote:
            index += 2
            continue
        if char == '"':
            in_quote = not in_quote
        elif not in_quote:
            depth, start, index = _split_step(
                text, index, char, depth, start, parts
            )
        index += 1
    tail = text[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _split_step(
    text: str,
    index: int,
    char: str,
    depth: int,
    start: int,
    parts: list[str],
) -> tuple[int, int, int]:
    if char in "([{":
        return depth + 1, start, index
    if char in ")]}":
        return depth - 1, start, index
    if char == "," and depth == 0:
        parts.append(text[start:index].strip())
        return depth, index + 1, index
    return depth, start, index


def _unquote_hcl(text: str) -> str:
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, str):
        return parsed
    return text[1:-1] if len(text) >= 2 else text


def _merge_outcomes(outcomes: list[Resolution]) -> Resolution:
    items: list[Any] = []
    for outcome in outcomes:
        if outcome.unresolved:
            return _without_managed(outcome)
        items.extend(outcome.values)
    return resolved(*items)


def _leaf_options(item: Resolution) -> list[Any]:
    """Options for a list element or map value; an unresolved one is an unknown leaf."""
    dep = _dep_of(item)
    if dep is not None:
        return [dep]
    return [Unknown(item.reason)] if item.unresolved else list(item.values)


def _combine_resolution_lists(items: list[Resolution]) -> Resolution:
    combos = _product([_leaf_options(item) for item in items])
    if combos is None:
        return failed("choice budget")
    return resolved(*[list(combo) for combo in combos])


TFVARS_UNREADABLE = "\x00tfvars_unreadable"  # root_tfvars marker: a tfvars file could not be read


class ValueResolver:
    def __init__(
        self,
        by_id: dict[str, NodeRecord],
        root_tfvars: dict[str, Any] | None = None,
        functions: dict[str, Callable[[list[Resolution]], Resolution]] | None = None,
    ) -> None:
        self.by_id = by_id
        self.root_tfvars = root_tfvars or {}
        self.functions = functions or {}
        self.base_env: dict[str, Any] = {}  # roots visible everywhere, e.g. Terragrunt's `include`
        self._steps = 0
        self._limit_reason = ""
        self._note: tuple[str, str] | None = None  # first (kind, ref) that failed in the current top-level resolve
        self._local_cache: dict[tuple[str, str], Resolution] = {}
        self._var_cache: dict[tuple[str, str], Resolution] = {}
        self._output_cache: dict[tuple[str, str], Resolution] = {}
        self._module_env_stack: list[tuple[str, dict[str, Any]]] = []
        self._root_reads: set[str] | None = None
        self._memo_off = 0
        self._truncation_cache: dict[str, str] = {}
        self._stack_possible: Any = None
        # module path -> (account, inferred, path prefix) of the stack it lives in, when one is established; set by the
        # graph that can read provider blocks. A decided account resolves caller_identity / get_aws_account_id();
        # an inferred (path-only) one never does.
        self.stack_account: Callable[[str], tuple[str, bool, str, tuple[str, ...]] | None] | None = None
        self._binding = False

    def resolve(self, node: NodeRecord, value: Any, env: dict[str, Any] | None = None) -> Resolution:
        """Fully-known values only: anything holding an unknown leaf is UNRESOLVED."""
        result = self.resolve_partial(node, value, env)
        if result.unresolved:
            return result
        for item in result.values:
            found = _first_unknown(item)
            if found is not None:
                return self._with_note(failed(found.reason))
        return result

    def _note_first(self, kind: str, ref: str) -> None:
        if self._note is None:
            self._note = (kind, ref)

    def _with_note(self, result: Resolution) -> Resolution:
        if result.unresolved and not result.kind and self._note is not None:
            return Resolution(result.values, result.reason, self._note[0], self._note[1])
        return result

    def resolve_partial(self, node: NodeRecord, value: Any, env: dict[str, Any] | None = None) -> Resolution:
        """Like `resolve`, but lists and maps may carry `Unknown` leaves (keys and lengths stay known)."""
        self._steps, self._limit_reason, self._note = 0, "", None
        try:
            result = self._resolve_value(node, value, env or {}, 0)
        except _LimitExceeded as exc:
            return failed(exc.reason)
        except RecursionError:
            return failed("depth limit")
        return failed(self._limit_reason) if self._limit_reason else self._with_note(result)

    def _consume_step(self) -> bool:
        self._steps += 1
        if self._steps <= MAX_STEPS:
            return True
        if not self._limit_reason:
            self._limit_reason = "step budget"
        return False

    def _store_memo(self, cache: dict[tuple[str, str], Resolution], key: tuple[str, str], result: Resolution) -> Resolution:
        if not result.unresolved and not self._module_env_stack and not self._memo_off:
            cache[key] = result
        return result

    def _memo_get(self, cache: dict[tuple[str, str], Resolution], key: tuple[str, str]) -> Resolution | None:
        # Values seen under a module instance env depend on the whole env stack; never share them.
        return None if self._module_env_stack or self._memo_off else cache.get(key)

    def _resolve_value(self, node: NodeRecord, value: Any, env: dict[str, Any], depth: int) -> Resolution:
        if not self._consume_step():
            return failed(self._limit_reason or "step budget")
        if depth > MAX_DEPTH:
            return failed("depth limit")
        if isinstance(value, Resolution):
            return value
        if isinstance(value, (AccountIdHole, AccountArn, ManagedRef)):
            return resolved(value)
        if isinstance(value, str):
            return self._resolve_string(node, value, env, depth)
        if isinstance(value, list):
            return self._resolve_list(node, value, env, depth)
        if isinstance(value, dict):
            return self._resolve_map(node, value, env, depth)
        return resolved(value)

    def _resolve_list(self, node: NodeRecord, value: list[Any], env: dict[str, Any], depth: int) -> Resolution:
        return _combine_resolution_lists([
            self._resolve_value(node, item, env, depth + 1) for item in value
        ])

    def _resolve_map(self, node: NodeRecord, value: dict[str, Any], env: dict[str, Any], depth: int) -> Resolution:
        keys: list[str] = []
        for raw_key in value:
            key = self._resolve_key(node, raw_key, env, depth + 1)
            if isinstance(key, Resolution):
                return key
            keys.append(key)
        items = [self._resolve_value(node, item, env, depth + 1) for item in value.values()]
        combos = _product([_leaf_options(item) for item in items])
        if combos is None:
            return failed("choice budget")
        built = [{key: combo[index] for index, key in enumerate(keys)} for combo in combos]
        return resolved(*built)

    def _resolve_key(self, node: NodeRecord, raw_key: Any, env: dict[str, Any], depth: int) -> str | Resolution:
        """A map key written as an interpolation must resolve to one string, else the keys are unknown."""
        if not isinstance(raw_key, str) or "${" not in raw_key:
            return raw_key
        result = self._resolve_string(node, raw_key, env, depth)
        if result.unresolved:
            return _without_managed(result)
        if len(result.values) != 1 or not isinstance(result.values[0], (str, int, float)):
            return failed("unknown value")
        return str(result.values[0])

    def _resolve_string(self, node: NodeRecord, value: str, env: dict[str, Any], depth: int) -> Resolution:
        if value.startswith("<redacted>"):
            return failed("redacted value")  # the real value was never persisted
        if "${" not in value:
            return resolved(value)
        segments: list[tuple[str, Any]] = []
        cursor = index = 0
        while index < len(value):
            start = value.find("${", index)
            if start < 0:
                break
            if start > 0 and value[start - 1] == "$":  # `$${` is a literal `${`
                segments.append(("lit", value[cursor : start - 1] + "${"))
                cursor = index = start + 2
                continue
            end = _template_end(value, start)
            if end >= len(value):
                return failed("unterminated template")
            if start > cursor:
                segments.append(("lit", value[cursor:start]))
            expr = value[start + 2 : end]
            segments.append(("expr", self._eval_expr(node, expr, env, depth + 1)))
            cursor = index = end + 1
        if cursor < len(value):
            segments.append(("lit", value[cursor:]))
        if len(segments) == 1 and segments[0][0] == "expr":
            return segments[0][1]
        return _render_template(segments)

    def _eval_expr(self, node: NodeRecord, expr: str, env: dict[str, Any], depth: int) -> Resolution:
        if not self._consume_step():
            return failed(self._limit_reason or "step budget")
        if depth > MAX_DEPTH:
            return failed("depth limit")
        text = _strip_outer_parens(expr.strip())
        if not text:
            return failed("unknown value")
        literal = _literal_value(text)
        if literal is not INVALID:
            return resolved(literal)
        if _is_single_string(text):
            return self._resolve_string(node, text[1:-1], env, depth + 1)
        conditional = _split_ternary(text)
        if conditional is not None:
            return self._eval_conditional(node, conditional, env, depth + 1)
        binary = self._eval_binary(node, text, env, depth + 1)
        if binary is not None:
            return binary
        return self._eval_compound(node, text, env, depth)

    def _eval_conditional(self, node: NodeRecord, parts: tuple[str, str, str], env: dict[str, Any], depth: int) -> Resolution:
        condition_expr, true_expr, false_expr = parts
        condition = self._eval_expr(node, condition_expr, env, depth)
        outcomes: list[Any] = []
        for truth in _conditional_truths(condition):
            for expr in _conditional_branches(truth, true_expr, false_expr):
                result = self._eval_expr(node, expr, env, depth + 1)
                if result.unresolved:
                    return failed("conditional branch unresolved")
                outcomes.extend(result.values)
        return resolved(*outcomes)

    def _eval_binary(self, node: NodeRecord, text: str, env: dict[str, Any], depth: int) -> Resolution | None:
        operands = _split_operator_chain(text)
        if operands is None:
            if text.startswith("!") and not text.startswith("!="):
                return _negate_resolution(self._eval_expr(node, text[1:], env, depth + 1))
            return None
        exprs, operators = operands
        if not all(exprs):
            return failed("unknown value")
        # A same-precedence chain folds left in a loop, so a long `a || b || ...` costs one depth level.
        result = self._eval_expr(node, exprs[0], env, depth + 1)
        for operator, expr in zip(operators, exprs[1:]):
            right = self._eval_expr(node, expr, env, depth + 1)
            result = _apply_binary_resolution(operator, result, right)
        return result

    def _eval_compound(self, node: NodeRecord, text: str, env: dict[str, Any], depth: int) -> Resolution:
        if text.startswith("[") and _matching_close(text, 0, "[", "]") == len(text) - 1:
            return self._eval_list(node, text[1:-1], env, depth)
        if text.startswith("{") and _matching_close(text, 0, "{", "}") == len(text) - 1:
            return self._eval_map(node, text[1:-1], env, depth)
        chained = _split_primary_chain(text)
        if chained is not None:
            base_text, chain_text = chained
            value = self._eval_expr(node, base_text, env, depth + 1)
            return self._apply_chain(value, self._chain_steps(chain_text), node, env, depth)
        call = CALL_RE.match(text)
        if call is not None and text.endswith(")"):
            inner = text[call.end() : -1]
            return self._eval_call(call.group(1), _split_top_level(inner), node, env, depth)
        traversal = TRAVERSAL_RE.match(text)
        if traversal is None:
            return failed("unsupported expression")
        return self._eval_traversal(node, traversal.group(1), traversal.group(2), env, depth)

    def _eval_list(self, node: NodeRecord, inner: str, env: dict[str, Any], depth: int) -> Resolution:
        for_kind = _parse_for(inner, is_map=False)
        if for_kind is not None:
            return self._eval_for(node, for_kind, env, depth)
        items = [self._eval_expr(node, part, env, depth + 1) for part in _split_top_level(inner)]
        return _combine_resolution_lists(items)

    def _eval_map(self, node: NodeRecord, inner: str, env: dict[str, Any], depth: int) -> Resolution:
        for_kind = _parse_for(inner, is_map=True)
        if for_kind is not None:
            return self._eval_for(node, for_kind, env, depth)
        entries: list[tuple[Resolution, Resolution]] = []
        for entry in _split_top_level(inner):
            parsed = _split_map_entry(entry)
            if parsed is None:
                return failed("unknown value")
            raw_key, raw_value = parsed
            entries.append((
                self._map_key_value(raw_key, node, env, depth + 1),
                self._eval_expr(node, raw_value, env, depth + 1),
            ))
        return _combine_map_entries(entries)

    def _map_key_value(self, raw_key: str, node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        text = raw_key.strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", text):
            return resolved(text)
        return self._eval_expr(node, text, env, depth)

    def _eval_for(self, node: NodeRecord, parsed: _ForSpec, env: dict[str, Any], depth: int) -> Resolution:
        collection = self._eval_expr(node, parsed.collection, env, depth + 1)
        if collection.unresolved:
            return _without_managed(collection)
        outcomes: list[Any] = []
        for candidate in collection.values:
            result = self._eval_for_collection(node, parsed, candidate, env, depth)
            if result.unresolved:
                return _without_managed(result)
            outcomes.extend(result.values)
        return resolved(*outcomes) if outcomes else resolved({} if parsed.is_map else [])

    def _eval_for_collection(self, node: NodeRecord, parsed: _ForSpec, collection: Any, env: dict[str, Any], depth: int) -> Resolution:
        pairs = _for_pairs(collection, len(parsed.names))
        if pairs is None:
            return failed("unknown value")
        if parsed.is_map:
            return self._eval_for_map(node, parsed, pairs, env, depth)
        return self._eval_for_list(node, parsed, pairs, env, depth)

    def _eval_for_list(self, node: NodeRecord, parsed: _ForSpec, pairs: list[tuple[Any, Any]], env: dict[str, Any], depth: int) -> Resolution:
        items: list[Resolution] = []
        for key, value in pairs:
            iter_env = _for_env(env, parsed.names, key, value)
            match = self._for_condition(node, parsed, iter_env, depth)
            if match is None:
                return failed("for condition unresolved")
            if not match:
                continue
            items.append(self._eval_expr(node, parsed.result, iter_env, depth + 1))
        return _combine_resolution_lists(items)

    def _for_condition(self, node: NodeRecord, parsed: _ForSpec, env: dict[str, Any], depth: int) -> bool | None:
        if parsed.condition is None:
            return True
        result = self._eval_expr(node, parsed.condition, env, depth + 1)
        if result.unresolved:
            return None
        truths = {_truthy(value) for value in result.values}
        if None in truths or len(truths) > 1:
            return None
        return next(iter(truths))

    def _eval_for_map(self, node: NodeRecord, parsed: _ForSpec, pairs: list[tuple[Any, Any]], env: dict[str, Any], depth: int) -> Resolution:
        split = _split_arrow(parsed.result)
        if split is None:
            return failed("unknown value")
        key_expr, value_expr = split
        entries: list[tuple[Resolution, Resolution]] = []
        for key, value in pairs:
            iter_env = _for_env(env, parsed.names, key, value)
            match = self._for_condition(node, parsed, iter_env, depth)
            if match is None:
                return failed("for condition unresolved")
            if not match:
                continue
            entries.append((
                self._eval_expr(node, key_expr, iter_env, depth + 1),
                self._eval_expr(node, value_expr, iter_env, depth + 1),
            ))
        return _combine_map_entries(entries)

    def _eval_call(self, name: str, raw_args: list[str], node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        lower = name.lower()
        if lower == "tg_unresolved":
            reason = _unquote_hcl(raw_args[0].strip()) if raw_args else ""
            return failed(reason or "unknown value")
        custom = self.functions.get(lower)
        if custom is not None:
            return custom([self._eval_expr(node, arg, env, depth + 1) for arg in raw_args])
        if lower in ("coalesce", "coalescelist"):
            return self._eval_coalesce(lower, raw_args, node, env, depth)
        if lower == "lookup":
            return self._eval_lookup(raw_args, node, env, depth)
        if lower == "try":
            return self._eval_try(raw_args, node, env, depth)
        if raw_args and raw_args[-1].rstrip().endswith("..."):
            return self._eval_spread_call(lower, raw_args, node, env, depth)
        args = [self._eval_expr(node, arg, env, depth + 1) for arg in raw_args]
        return _call_with_resolutions(lower, args)

    def _eval_spread_call(self, name: str, raw_args: list[str], node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        """f(a, list...): the final list expands into the call's arguments."""
        fixed = [self._eval_expr(node, arg, env, depth + 1) for arg in raw_args[:-1]]
        spread = self._eval_expr(node, raw_args[-1].rstrip()[:-3], env, depth + 1)
        for arg in fixed:
            if arg.unresolved:
                return _without_managed(arg)
        if spread.unresolved:
            return _without_managed(spread)
        outcomes: list[Resolution] = []
        for candidate in spread.values:
            if not isinstance(candidate, list):
                return failed("unknown value")
            items = [resolved(item) if not isinstance(item, Unknown) else Resolution((), item.reason) for item in candidate]
            outcomes.append(_call_with_resolutions(name, [*fixed, *items]))
        return _merge_outcomes(outcomes)

    def _eval_coalesce(self, name: str, raw_args: list[str], node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        for raw in raw_args:
            result = self._eval_expr(node, raw, env, depth + 1)
            if result.unresolved:
                return _without_managed(result)
            usable = [option for option in result.values if _coalesce_usable(name, option)]
            if len(usable) == len(result.values):
                return result
            if usable:
                return failed("unknown value")
        return failed("unknown value")

    def _eval_try(self, raw_args: list[str], node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        # try(a, b) falls through only when `a` provably errors (absent attribute on a known object).
        # An unresolved `a` may or may not have errored, so the fallback cannot be assumed.
        if not raw_args:
            return failed("unknown value")
        for raw in raw_args:
            result = self._eval_expr(node, raw, env, depth + 1)
            if not result.unresolved:
                return result
            if result.reason != MISSING_ATTRIBUTE:
                return failed("unknown value")
        return failed("unknown value")

    def _eval_lookup(self, raw_args: list[str], node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        if len(raw_args) not in (2, 3):
            return failed("unknown value")
        mappings = self._eval_expr(node, raw_args[0], env, depth + 1)
        key = self._eval_expr(node, raw_args[1], env, depth + 1)
        default = self._eval_expr(node, raw_args[2], env, depth + 1) if len(raw_args) == 3 else None
        return _lookup_resolution(mappings, key, default)

    def _chain_steps(self, chain_text: str) -> list[tuple[str, str]]:
        steps: list[tuple[str, str]] = []
        for match in CHAIN_RE.finditer(chain_text):
            if match.group(1) is not None:
                steps.append(("attr", match.group(1)))
            else:
                steps.append(("index", match.group(2) or ""))
        return steps

    def _eval_traversal(self, node: NodeRecord, base: str, chain_text: str, env: dict[str, Any], depth: int) -> Resolution:
        steps = self._chain_steps(chain_text)
        if base in env or base in self.base_env:
            raw = env[base] if base in env else self.base_env[base]
            current = raw if isinstance(raw, Resolution) else resolved(raw)
            return self._apply_chain(current, steps, node, env, depth)
        if base not in ("data", "module", "var", "local"):
            managed = self._managed_ref(node, base, steps, env, depth)
            if managed is not None:
                return Resolution((managed,), "unknown value")
        return self._eval_named_root(node, base, steps, env, depth)

    def _managed_ref(
        self, node: NodeRecord, base: str, steps: list[tuple[str, str]],
        env: dict[str, Any], depth: int,
    ) -> ManagedRef | None:
        if len(steps) < 2 or steps[0][0] != "attr" or steps[-1] != ("attr", "arn"):
            return None
        for kind, raw in steps[1:-1]:
            if kind != "index":
                return None
            if self._eval_expr(node, raw, env, depth + 1).unresolved:
                return None
        target = self.by_id.get(join_id(node.module_path, f"{base}.{steps[0][1]}"))
        if target is None or target.kind != "resource":
            return None
        return ManagedRef(target.id, "arn")

    def _eval_named_root(self, node: NodeRecord, base: str, steps: list[tuple[str, str]], env: dict[str, Any], depth: int) -> Resolution:
        if base == "data":
            return self._eval_data(node, steps)
        if base == "module":
            return _without_managed(self._eval_module_output(node, steps, env, depth))
        lookup = {"var": self._lookup_var, "local": self._lookup_local}.get(base)
        if lookup is None or not steps or steps[0][0] != "attr":
            return failed("unknown value")
        value = _without_managed(lookup(node, steps[0][1], depth + 1))
        return self._apply_chain(value, steps[1:], node, env, depth)

    def _eval_data(self, node: NodeRecord, steps: list[tuple[str, str]]) -> Resolution:
        if len(steps) != 3 or any(kind != "attr" for kind, _ in steps):
            names = ".".join(raw for _, raw in steps[:3])
            self._note_first(unresolved_vocab.DATA_SOURCE, f"data.{names}")
            return failed("unknown value")
        data_type, data_name, attr = (raw for _, raw in steps)
        if data_type != "aws_caller_identity" or attr != "account_id":
            self._note_first(unresolved_vocab.DATA_SOURCE, f"data.{data_type}.{data_name}.{attr}")
            return failed("unknown value")
        ident = join_id(node.module_path, f"data.aws_caller_identity.{data_name}")
        target = self.by_id.get(ident)
        if target is not None:
            bound = target.attrs.get("account_id")
            if isinstance(bound, str) and re.fullmatch(r"\d{12}", bound):
                return resolved(bound)
        source = f"data.aws_caller_identity.{data_name}.account_id"
        if target is not None and str(target.attrs.get("provider") or "").strip("${} ") not in ("", "aws"):
            # read through a non-default provider: the stack's default-provider account says nothing about it
            return resolved(AccountIdHole(source, ""))
        bound = self._bound_account(node.module_path)
        if bound is not None and not bound[1]:
            return resolved(bound[0])
        return resolved(AccountIdHole(source, bound[0] if bound is not None else ""))

    def _eval_module_output(self, node: NodeRecord, steps: list[tuple[str, str]], env: dict[str, Any], depth: int) -> Resolution:
        if len(steps) < 2 or steps[0][0] != "attr": return failed("unknown value")
        plan = self._module_index_plan(node, steps, env, depth + 1)
        if isinstance(plan, Resolution): return plan
        extra_env, index = plan
        if index >= len(steps) or steps[index][0] != "attr": return failed("unknown value")
        value = self._module_output_value(node, steps[0][1], steps[index][1], extra_env, depth + 1)
        if value.unresolved:
            self._note_first(unresolved_vocab.MODULE_OUTPUT, f"module.{steps[0][1]}.{steps[index][1]}")
        return self._apply_chain(value, steps[index + 1:], node, env, depth)

    def _module_index_plan(self, node: NodeRecord, steps: list[tuple[str, str]], env: dict[str, Any], depth: int) -> tuple[dict[str, Any] | None, int] | Resolution:
        if steps[1][0] != "index": return None, 1
        raw_index = steps[1][1]
        result = self._eval_expr(node, raw_index, env, depth) if raw_index else failed("unknown value")
        if result.unresolved: return failed(result.reason)
        if len(result.values) != 1: return failed("unknown module instance")
        module_id = join_id(node.module_path, f"module.{steps[0][1]}")
        extra_env, reason = self._select_module_env(self.by_id.get(module_id), str(result.values[0]), depth)
        return failed(reason) if reason else (extra_env, 2)

    def _module_output_value(self, node: NodeRecord, module_name: str, output_name: str, extra_env: dict[str, Any] | None, depth: int) -> Resolution:
        if extra_env is None: return self._lookup_output(node, module_name, output_name, depth)
        module_id = join_id(node.module_path, f"module.{module_name}")
        self._module_env_stack.append((module_id, extra_env))
        try: return self._lookup_output_instance(node, module_name, output_name, depth)
        finally: self._module_env_stack.pop()

    def _select_module_env(self, module: NodeRecord | None, label: str, depth: int) -> tuple[dict[str, Any], str]:
        if module is None: return {}, "unknown module instance"
        if module.attrs.get("for_each") is None and module.attrs.get("count") is None: return {}, ""
        envs, reason, _total = self._module_envs_full(module, depth + 1)
        if reason: return {}, reason
        for candidate in envs:
            if self._env_label(candidate) == label: return candidate, ""
        return {}, "unknown module instance"

    @contextmanager
    def module_envs(self, stack: tuple[tuple[str, dict[str, Any]], ...]) -> Iterator[None]:
        saved, self._module_env_stack = self._module_env_stack, list(stack)
        try:
            yield
        finally:
            self._module_env_stack = saved

    def module_instances(self, module_path: str) -> list[tuple[str, tuple[tuple[str, dict[str, Any]], ...], str]]:
        """Expand the module call chain of `module_path` into (address prefix, env stack, possible-reason) combos."""
        combos: list[tuple[str, tuple[tuple[str, dict[str, Any]], ...], str]] = [("", (), "")]
        parts, mid = module_path.split(".") if module_path else [], ""
        for name in parts[1::2]:
            mid = join_id(mid, f"module.{name}")
            module, seg, nxt = self.by_id.get(mid), f"module.{name}", []
            kind = "for_each" if module and "for_each" in module.attrs else "count" if module and "count" in module.attrs else ""
            for prefix, stack, why in combos:
                head = f"{prefix}." if prefix else ""
                if module is None or not kind:
                    nxt.append((head + seg, stack, why))
                    continue
                with self.module_envs(stack):
                    envs, reason, total = self._module_envs_full(module, 0)
                    if reason == NO_INSTANCES and self.zero_is_literal(module, module.attrs[kind]):
                        continue
                if reason:
                    nxt.append((head + seg, stack + ((mid, unknown_iter_env(kind, reason)),), why or f"{seg} instances unresolved: {reason}"))
                    continue
                cut = f"{seg} instances truncated: {len(envs)} of {total} expanded" if total > len(envs) else ""
                for env in envs:
                    label = self._env_label(env) or ""
                    key = f"[{label}]" if kind == "count" else "[" + json.dumps(label, ensure_ascii=False) + "]"
                    nxt.append((head + seg + key, stack + ((mid, env),), why or cut))
            combos = nxt
        return combos

    def _env_label(self, env: dict[str, Any]) -> str | None:
        each, count = env.get("each"), env.get("count")
        if isinstance(each, dict) and "key" in each: return str(each["key"])
        return str(count["index"]) if isinstance(count, dict) and "index" in count else None

    def _active_module_env(self, module_path: str) -> dict[str, Any] | None:
        return next((env for module_id, env in reversed(self._module_env_stack) if module_id == module_path), None)

    def _apply_chain(self, value: Resolution, steps: list[tuple[str, str]], node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        current = value
        for kind, raw in steps:
            if not self._consume_step():
                return failed(self._limit_reason or "step budget")
            if current.unresolved:
                dep = _dep_of(current)
                if dep is None:
                    return _without_managed(current)
                current = self._dep_step(dep, kind, raw, node, env, depth)
                continue
            current = self._chain_step(current, kind, raw, node, env, depth)
        return current

    def _dep_step(self, dep: DepRef, kind: str, raw: str, node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        key: Any = raw
        if kind == "index":
            index = self._eval_expr(node, raw, env, depth + 1)
            if index.unresolved or len(index.values) != 1 or not isinstance(index.values[0], (str, int)):
                return failed("dependency output")
            key = index.values[0]
        elif raw.isdigit():
            kind, key = "index", int(raw)
        return Resolution((dep.step(kind, key),), "dependency output")

    def _chain_step(self, current: Resolution, kind: str, raw: str, node: NodeRecord, env: dict[str, Any], depth: int) -> Resolution:
        if kind != "index":
            return self._attribute_step(current, raw)
        index = self._eval_expr(node, raw, env, depth + 1)
        if index.unresolved:
            return _without_managed(index)
        combos = _product([list(current.values), list(index.values)])
        if combos is None:
            return failed("choice budget")
        outcomes: list[Any] = []
        for base, key in combos:
            if isinstance(base, Resolution):
                return base
            value = _index_value(base, key)
            if isinstance(value, Resolution):
                if value.unresolved:
                    return value
                outcomes.extend(value.values)
                continue
            if value is INVALID:
                certain = isinstance(base, dict) and len(combos) == 1
                return failed(MISSING_ATTRIBUTE if certain else "unknown value")
            outcomes.append(value)
        return resolved(*outcomes)

    def _attribute_step(self, current: Resolution, raw: str) -> Resolution:
        key: Any = int(raw) if raw.isdigit() else raw
        outcomes: list[Any] = []
        for base in current.values:
            if isinstance(base, Resolution):
                if base.unresolved:
                    return base
                outcomes.extend(base.values)
                continue
            value = _index_value(base, key)
            if value is INVALID:
                value = _attr_value(base, raw)
            if isinstance(value, Resolution):
                if value.unresolved:
                    return value
                outcomes.extend(value.values)
                continue
            if value is INVALID:
                certain = isinstance(base, dict) and len(current.values) == 1
                return failed(MISSING_ATTRIBUTE if certain else "unknown value")
            outcomes.append(value)
        return resolved(*outcomes)

    def _lookup_var(self, node: NodeRecord, name: str, depth: int) -> Resolution:
        target = self.by_id.get(join_id(node.module_path, f"var.{name}"))
        if target is None or target.kind != "variable": return failed("unknown value")
        if self._root_reads is not None and not target.module_path: self._root_reads.add(name)
        raw = self._without_null(target, self._lookup_var_raw(target, name, depth), depth)
        result = self._with_type_defaults(target, raw, depth)
        if result.unresolved:
            self._note_first(*_var_failure(name, result.reason))
            if "get_aws_account_id" in result.reason:
                bound = self._bound_account(target.module_path)
                # get_aws_account_id() is the runtime credentials' account: only allowed_account_ids pins it, an
                # assume_role only moves the provider into another account
                if bound is not None and not bound[1] and bound[3] == ("allowed_account_ids",):
                    return resolved(bound[0])
        return result

    def _bound_account(self, module_path: str) -> tuple[str, bool, str, tuple[str, ...]] | None:
        """(account, inferred, path prefix, via) of the stack `module_path` lives in; None when none or while it is being decided."""
        if self.stack_account is None or self._binding:
            return None
        self._binding = True
        try:
            return self.stack_account(module_path)
        finally:
            self._binding = False

    def _without_null(self, target: NodeRecord, result: Resolution, depth: int) -> Resolution:
        """A `nullable = false` variable takes its default when the caller passes null."""
        if result.unresolved or None not in result.values or str(target.attrs.get("nullable")).lower() != "false":
            return result
        if "default" not in target.attrs:
            return result
        default = self._variable_default(target, depth + 1)
        if default.unresolved:
            return default
        return resolved(*[item for value in result.values for item in (default.values if value is None else (value,))])

    def _lookup_var_raw(self, target: NodeRecord, name: str, depth: int) -> Resolution:
        active_env = self._active_module_env(target.module_path) if target.module_path else None
        if active_env is not None: return self._module_input_var(target, name, active_env, depth + 1)
        key = (target.module_path, name)
        cached = self._memo_get(self._var_cache, key)
        if cached is not None: return cached
        return self._store_memo(self._var_cache, key, self._resolve_var_target(target, name, depth + 1))

    def _with_type_defaults(self, target: NodeRecord, result: Resolution, depth: int) -> Resolution:
        """Fill `optional(T, default)` attributes the caller left out, as Terraform does."""
        type_text = target.attrs.get("type")
        if result.unresolved or not isinstance(type_text, str) or "optional(" not in type_text:
            return result
        shape = _parse_type(type_text)
        if shape is None:
            return result
        return resolved(*[self._apply_type(target, shape, item, depth + 1) for item in result.values])

    def _apply_type(self, target: NodeRecord, shape: _TypeShape, value: Any, depth: int) -> Any:
        if isinstance(value, Unknown) or depth > MAX_DEPTH:
            return value
        if shape.element is not None:
            if isinstance(value, dict):
                return {key: self._apply_type(target, shape.element, item, depth + 1) for key, item in value.items()}
            if isinstance(value, list):
                return [self._apply_type(target, shape.element, item, depth + 1) for item in value]
            return value
        if shape.fields is None or not isinstance(value, dict):
            return value
        out = dict(value)
        for name, field in shape.fields.items():
            if name in out and not (out[name] is None and field.optional):
                out[name] = self._apply_type(target, field.shape, out[name], depth + 1)
            elif field.optional:
                out[name] = self._apply_type(target, field.shape, self._optional_default(target, field, depth + 1), depth + 1)
        return out

    def _optional_default(self, target: NodeRecord, field: _TypeField, depth: int) -> Any:
        if field.default is None:
            return None
        result = self._eval_expr(target, field.default, {}, depth)
        if result.unresolved or len(result.values) != 1:
            return Unknown(result.reason or "unknown value")
        return result.values[0]

    def _sensitive_variable(self, target: NodeRecord, name: str) -> bool:
        """A variable declared `sensitive = true` never yields a concrete value: it is UNRESOLVED."""
        declared = self.by_id.get(join_id(target.module_path, f"var.{name}"))
        return declared is not None and declared.kind == "variable" and declared.attrs.get("sensitive") is True

    def _module_input_var(self, target: NodeRecord, name: str, env: dict[str, Any], depth: int) -> Resolution:
        if self._sensitive_variable(target, name): return failed("sensitive variable")
        module = self.by_id.get(target.module_path)
        if module is None or name not in module.attrs: return self._variable_default(target, depth + 1)
        return self._resolve_value(module, module.attrs[name], env, depth + 1)

    def _resolve_var_target(self, target: NodeRecord, name: str, depth: int) -> Resolution:
        if self._sensitive_variable(target, name): return failed("sensitive variable")
        module = self.by_id.get(target.module_path) if target.module_path else None
        if module is not None and name in module.attrs: return self._module_variable(module, name, depth)
        if not target.module_path and self.root_tfvars.get(TFVARS_UNREADABLE):
            return failed("a tfvars file could not be parsed")
        if not target.module_path and name in self.root_tfvars:
            return self._resolve_value(target, self.root_tfvars[name], {}, depth + 1)
        return self._variable_default(target, depth + 1)

    def _module_variable(self, module: NodeRecord, name: str, depth: int) -> Resolution:
        envs, reason = self._module_envs(module, depth + 1)
        if reason:
            return failed(reason)
        outcomes: list[Any] = []
        for env in envs:
            result = self._resolve_value(module, module.attrs[name], env, depth + 1)
            if result.unresolved:
                return result
            outcomes.extend(result.values)
        return resolved(*outcomes)

    def _module_envs(self, module: NodeRecord, depth: int) -> tuple[list[dict[str, Any]], str]:
        """Complete set of module instance envs, or a reason: a truncated expansion is UNRESOLVED."""
        envs, reason, total = self._module_envs_full(module, depth)
        if not reason and total > len(envs):
            return [], f"module instances truncated ({len(envs)} of {total})"
        return envs, reason

    def _module_envs_full(self, module: NodeRecord, depth: int) -> tuple[list[dict[str, Any]], str, int]:
        """(envs, reason, total): envs may be a capped prefix of `total` instances."""
        each = module.attrs.get("for_each")
        if each is not None:
            return self._expansion_envs(module, each, _each_envs, depth, "unknown for_each")
        count = module.attrs.get("count")
        if count is not None:
            return self._expansion_envs(module, count, _count_envs, depth, "unknown count")
        return [{}], "", 1

    def stack_possible(self, node: NodeRecord) -> str:
        """Why a node under a Terragrunt stack can only be `possible` (substitute checkout, generate block); "" if not."""
        if self._stack_possible is None:
            from infragraph_slicer import terragrunt  # lazy: terragrunt imports this module

            self._stack_possible = terragrunt.PossibleIndex(self.by_id)
        return self._stack_possible.reason(node)

    def module_truncation(self, module_path: str) -> str:
        """Non-empty note when a module in the call chain of `module_path` has more instances than are expanded."""
        cached = self._truncation_cache.get(module_path)
        if cached is not None:
            return cached
        note, mid = "", ""
        parts = module_path.split(".") if module_path else []
        for name in parts[1::2]:
            mid = join_id(mid, f"module.{name}")
            module = self.by_id.get(mid)
            if module is None or ("for_each" not in module.attrs and "count" not in module.attrs):
                continue
            envs, reason, total = self._module_envs_full(module, 0)
            if not reason and total > len(envs):
                note = f"module.{name} instances truncated: {len(envs)} of {total} expanded"
                break
        self._truncation_cache[module_path] = note
        return note

    def _expansion_envs(self, module: NodeRecord, raw: Any, builder: Callable[[Any], list[dict[str, Any]]], depth: int, fallback: str) -> tuple[list[dict[str, Any]], str, int]:
        result = self._resolve_value(
            module, raw, self._active_module_env(module.module_path) or {}, depth + 1
        )
        if result.unresolved:
            return [], result.reason, 0
        if builder is _each_envs and any(_has_unknown_key(c) for c in result.values):
            return [], "unknown for_each key", 0
        envs: list[dict[str, Any]] = []
        total = 0
        for candidate in result.values:
            envs.extend(builder(candidate))
            total += _iteration_size(candidate, builder is _count_envs)
        if envs:
            return envs, "", total
        kind = "count" if builder is _count_envs else "for_each"
        if result.values and all(_iteration_zero(kind, c) for c in result.values):
            return [], NO_INSTANCES, 0
        return [], fallback, 0

    def _variable_default(self, target: NodeRecord, depth: int) -> Resolution:
        if "default" not in target.attrs:
            return failed("unknown value")
        default = target.attrs["default"]
        if isinstance(default, str) and default == "<redacted>":
            return failed("redacted variable")
        return self._resolve_value(target, default, {}, depth)

    def _lookup_local(self, node: NodeRecord, name: str, depth: int) -> Resolution:
        target = self.by_id.get(join_id(node.module_path, f"local.{name}"))
        if target is None or target.kind != "local" or "value" not in target.attrs: return failed("unknown local")
        active_env = self._active_module_env(target.module_path) if target.module_path else None
        key = (target.module_path, name)
        cached = self._memo_get(self._local_cache, key)
        if cached is not None: return cached
        result = self._resolve_value(target, target.attrs["value"], active_env or {}, depth + 1)
        return result if active_env is not None else self._store_memo(self._local_cache, key, result)

    def _lookup_output(self, node: NodeRecord, module_name: str, output_name: str, depth: int) -> Resolution:
        ident = f"module.{module_name}.output.{output_name}"
        target = self.by_id.get(join_id(node.module_path, ident))
        if target is None or target.kind != "output" or "value" not in target.attrs:
            return failed("unknown output")
        key = (target.module_path, ident)
        cached = self._memo_get(self._output_cache, key)
        if cached is not None:
            return cached
        result = self._resolve_value(target, target.attrs["value"], {}, depth + 1)
        return self._store_memo(self._output_cache, key, result)

    def _lookup_output_instance(self, node: NodeRecord, module_name: str, output_name: str, depth: int) -> Resolution:
        ident = f"module.{module_name}.output.{output_name}"
        target = self.by_id.get(join_id(node.module_path, ident))
        if target is None or target.kind != "output" or "value" not in target.attrs: return failed("unknown output")
        return self._resolve_value(target, target.attrs["value"], self._active_module_env(target.module_path) or {}, depth + 1)

    def zero_is_literal(self, node: NodeRecord, raw: Any) -> bool:
        """True when a zero count/for_each is fixed by the configuration text itself.

        The expression is re-resolved without memoisation while noting which root-module
        variables it reads. Locals, literals and variables of called modules (set by the call or
        defaulted in the module) are fixed; a root-module variable can be overridden at plan time,
        so a zero that depends on one stays a possibility.
        """
        saved_reads, self._root_reads = self._root_reads, set()
        self._memo_off += 1
        try:
            result = self.resolve_partial(node, raw)
            return not result.unresolved and not self._root_reads
        finally:
            self._memo_off -= 1
            self._root_reads = saved_reads


MAX_STATIC_INSTANCES = 512
INSTANCE_LABELS_CAP = 32


@dataclass(frozen=True)
class InstanceExpansion:
    kind: str = ""
    labels: tuple[str, ...] = ()
    envs: tuple[tuple[str, dict[str, Any]], ...] = ()
    total: int = 0
    unresolved: bool = False
    possible: str = ""
    zero: bool = False
    truncated: bool = False
    opaque: bool = False  # the keys derive from a secret: shown as one stable opaque label


OPAQUE_LABEL = "<redacted:1>"
_SECRET_REASONS = frozenset({"redacted value", "redacted variable", "sensitive variable"})


def _instance_kind(node: NodeRecord) -> str:
    if "for_each" in node.attrs:
        return "for_each"
    return "count" if "count" in node.attrs else ""


def has_static_repeat(node: NodeRecord) -> bool:
    return "dynamic" in node.attrs or bool(_instance_kind(node))


def for_each_items(value: Any) -> list[tuple[Any, Any]]:
    if isinstance(value, dict):
        return list(value.items())
    if isinstance(value, list):
        return [(item, item) for item in value]
    return []


def unknown_iter_env(kind: str, reason: str) -> dict[str, Any]:
    marker = failed(reason)
    if kind == "for_each":
        return {"each": {"key": marker, "value": marker}}
    return {"count": {"index": marker}}


def _static_count_envs(value: Any) -> list[tuple[str, dict[str, Any]]]:
    if not isinstance(value, int) or isinstance(value, bool):
        return []
    return [
        (str(index), {"count": {"index": index}})
        for index in range(min(max(value, 0), MAX_STATIC_INSTANCES))
    ]


def _static_for_each_envs(value: Any) -> list[tuple[str, dict[str, Any]]]:
    return [
        (str(key), {"each": {"key": key, "value": item}})
        for key, item in for_each_items(value)
    ]


def _iteration_zero(kind: str, candidate: Any) -> bool:
    if kind == "count":
        return (
            isinstance(candidate, int)
            and not isinstance(candidate, bool)
            and candidate <= 0
        )
    return isinstance(candidate, (dict, list)) and not for_each_items(candidate)


def _has_unknown_key(candidate: Any) -> bool:
    """A for_each list/set is keyed by its elements, so an unknown element leaves the keys unknown."""
    return isinstance(candidate, list) and any(has_unknown(item) for item in candidate)


def _zero_expansion(
    node: NodeRecord, raw: Any, result: Resolution, kind: str, resolver: ValueResolver
) -> InstanceExpansion | None:
    if not result.values or not all(_iteration_zero(kind, c) for c in result.values): return None
    if resolver.zero_is_literal(node, raw): return InstanceExpansion(kind=kind, zero=True)
    env = unknown_iter_env(kind, "value depends on a variable")
    return InstanceExpansion(kind=kind, envs=(("", env),), unresolved=True, possible="value depends on a variable")


def _normalise_count(result: Resolution) -> Resolution:
    """A numeric string count converts to a number; a negative count is a Terraform error, not zero."""
    counts = [int(c) if isinstance(c, str) and re.fullmatch(r"-?\d+", c.strip()) else c for c in result.values]
    if any(isinstance(c, int) and not isinstance(c, bool) and c < 0 for c in counts):
        return failed("negative count")
    return resolved(*counts)


def expand_instances(
    node: NodeRecord, resolver: ValueResolver
) -> InstanceExpansion:
    kind = _instance_kind(node)
    if not kind:
        return InstanceExpansion(envs=(("", {}),))
    raw = node.attrs.get(kind)
    result = resolver.resolve_partial(node, raw)
    if not result.unresolved and kind == "for_each" and any(_has_unknown_key(c) for c in result.values):
        result = failed("unknown for_each key")
    if kind == "count" and not result.unresolved:
        result = _normalise_count(result)
    if result.unresolved and kind == "for_each" and result.reason in _SECRET_REASONS:
        # keys derived from a secret never appear: one stable opaque label, the set itself unknown
        return InstanceExpansion(
            kind=kind, labels=(OPAQUE_LABEL,), envs=((OPAQUE_LABEL, unknown_iter_env(kind, result.reason)),),
            unresolved=True, possible="instance keys derive from a sensitive value", opaque=True,
        )
    if result.unresolved:
        env = unknown_iter_env(kind, result.reason)
        return InstanceExpansion(
            kind=kind, envs=(("", env),), unresolved=True,
            possible=f"{kind} {result.describe(raw)}",
        )
    zero = _zero_expansion(node, raw, result, kind, resolver)
    if zero is not None:
        return zero
    envs: list[tuple[str, dict[str, Any]]] = []
    labels: list[str] = []
    total = 0
    for candidate in result.values:
        if kind == "count":
            envs.extend(_static_count_envs(candidate))
            if isinstance(candidate, int) and not isinstance(candidate, bool):
                size = max(candidate, 0)
                total += size
                labels.extend(map(str, range(min(size, MAX_STATIC_INSTANCES))))
        else:
            envs.extend(_static_for_each_envs(candidate))
            items = for_each_items(candidate)
            total += len(items)
            labels.extend(str(key) for key, _ in items)
    truncated = total > len(envs)
    possible = "multiple candidates" if len(result.values) > 1 else ""
    if truncated:
        possible = possible or f"instances truncated: {len(envs)} of {total} expanded"
    return InstanceExpansion(
        kind=kind, labels=tuple(labels), envs=tuple(envs), total=total,
        possible=possible, truncated=truncated,
    )


def instance_labels(
    node: NodeRecord, resolver: ValueResolver
) -> list[str] | str | None:
    if not _instance_kind(node):
        return None
    expansion = expand_instances(node, resolver)
    if expansion.opaque:
        return [f"[{json.dumps(OPAQUE_LABEL)}]"]
    if expansion.unresolved:
        return "unknown"
    labels = (
        [f"[{label}]" for label in expansion.labels]
        if expansion.kind == "count"
        else [f"[{json.dumps(key)}]" for key in sorted(expansion.labels)]
    )
    shown = labels[:INSTANCE_LABELS_CAP]
    remaining = expansion.total - len(shown)
    if remaining > 0:
        shown.append(f"+{remaining} more")
    return shown


def instance_text(labels: list[str] | str) -> str:
    return labels if isinstance(labels, str) else ",".join(labels)


@dataclass(frozen=True)
class _TypeField:
    shape: _TypeShape
    optional: bool
    default: str | None


@dataclass(frozen=True)
class _TypeShape:
    element: _TypeShape | None = None
    fields: dict[str, _TypeField] | None = None


_PRIMITIVE_TYPE = _TypeShape()
_TYPE_CALL_RE = re.compile(r"^(map|list|set|object|optional)\((.*)\)$", re.DOTALL)


def _parse_type(text: str) -> _TypeShape | None:
    """Reduce a variable `type` expression to the parts that carry optional() defaults."""
    body = text.strip()
    if body.startswith("${") and body.endswith("}"):
        body = body[2:-1].strip()
    call = _TYPE_CALL_RE.match(body)
    if call is None:
        return _PRIMITIVE_TYPE
    name, inner = call.group(1), call.group(2).strip()
    if name in ("map", "list", "set"):
        element = _parse_type(inner)
        return None if element is None else _TypeShape(element=element)
    if name == "optional":
        return _parse_type(_split_top_level(inner)[0])
    if not (inner.startswith("{") and inner.endswith("}")):
        return None
    fields: dict[str, _TypeField] = {}
    for entry in _split_top_level(inner[1:-1]):
        parsed = _split_map_entry(entry)
        if parsed is None:
            return None
        key, type_text = parsed
        field = _parse_field(type_text)
        if field is None:
            return None
        fields[key.strip().strip('"')] = field
    return _TypeShape(fields=fields)


def _parse_field(text: str) -> _TypeField | None:
    body = text.strip()
    call = _TYPE_CALL_RE.match(body)
    if call is None or call.group(1) != "optional":
        shape = _parse_type(body)
        return None if shape is None else _TypeField(shape, False, None)
    parts = _split_top_level(call.group(2))
    shape = _parse_type(parts[0])
    if shape is None:
        return None
    return _TypeField(shape, True, parts[1].strip() if len(parts) > 1 else None)


def _split_map_entry(entry: str) -> tuple[str, str] | None:
    depth = 0
    in_quote = False
    index = 0
    while index < len(entry):
        char = entry[index]
        if char == "\\" and in_quote:
            index += 2
            continue
        if char == '"':
            in_quote = not in_quote
        elif not in_quote:
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif depth == 0 and char in ("=", ":"):
                return entry[:index].strip(), entry[index + 1 :].strip()
        index += 1
    return None


@dataclass(frozen=True)
class _ForSpec:
    names: tuple[str, ...]
    collection: str
    result: str
    condition: str | None
    is_map: bool


def _parse_for(inner: str, *, is_map: bool) -> _ForSpec | None:
    text = inner.strip()
    if not text.startswith("for "):
        return None
    body = text[4:].strip()
    in_index = _find_top_sequence(body, " in ")
    if in_index is None:
        return None
    names = tuple(
        name.strip() for name in body[:in_index].split(",") if name.strip()
    )
    if not names:
        return None
    tail = body[in_index + 4 :].strip()
    colon = _find_top_sequence(tail, ":")
    if colon is None:
        return None
    collection = tail[:colon].strip()
    remainder = tail[colon + 1 :].strip()
    if_index = _find_top_sequence(remainder, " if ")
    if if_index is None:
        result, condition = remainder, None
    else:
        result = remainder[:if_index].strip()
        condition = remainder[if_index + 4 :].strip()
    return _ForSpec(names, collection, result, condition, is_map)


def _split_arrow(text: str) -> tuple[str, str] | None:
    index = _find_top_sequence(text, "=>")
    if index is None:
        return None
    return text[:index].strip(), text[index + 2 :].strip()


def _find_top_sequence(text: str, needle: str) -> int | None:
    depth = 0
    in_quote = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == '"' and _unescaped(text, index):
            in_quote = not in_quote
        elif not in_quote:
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif depth == 0 and text.startswith(needle, index):
                return index
        index += 1
    return None


def _unescaped(text: str, index: int) -> bool:
    backslashes = 0
    cursor = index - 1
    while cursor >= 0 and text[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return backslashes % 2 == 0


def _split_ternary(text: str) -> tuple[str, str, str] | None:
    question = _find_top_sequence(text, "?")
    if question is None:
        return None
    condition = text[:question].strip()
    rest = text[question + 1 :]
    colon = _matching_colon(rest)
    if colon is None:
        return None
    return condition, rest[:colon].strip(), rest[colon + 1 :].strip()


def _matching_colon(text: str) -> int | None:
    depth = 0
    nested = 0
    in_quote = False
    for index, char in enumerate(text):
        if char == '"' and _unescaped(text, index):
            in_quote = not in_quote
            continue
        if in_quote:
            continue
        depth, nested, found = _colon_step(char, depth, nested)
        if found:
            return index
    return None


def _colon_step(char: str, depth: int, nested: int) -> tuple[int, int, bool]:
    if char in "([{":
        return depth + 1, nested, False
    if char in ")]}":
        return depth - 1, nested, False
    if depth != 0:
        return depth, nested, False
    if char == "?":
        return depth, nested + 1, False
    if char == ":" and nested == 0:
        return depth, nested, True
    if char == ":":
        return depth, nested - 1, False
    return depth, nested, False


_OPERATOR_PRECEDENCE = {
    "||": 0,
    "&&": 1,
    "==": 2,
    "!=": 2,
    "<": 3,
    "<=": 3,
    ">": 3,
    ">=": 3,
    "+": 4,
    "-": 4,
}


def _top_operators(text: str) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    depth = 0
    in_quote = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == '"' and _unescaped(text, index):
            in_quote = not in_quote
        elif not in_quote:
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif depth == 0:
                matched = _operator_at(text, index)
                if matched is not None:
                    found.append((matched, index))
                    index += len(matched) - 1
        index += 1
    return found


def _operator_at(text: str, index: int) -> str | None:
    for candidate in ("||", "&&", "==", "!=", "<=", ">="):
        if text.startswith(candidate, index):
            return candidate
    char = text[index]
    if char in "<>+-":
        return char
    return None


def _split_operator_chain(text: str) -> tuple[list[str], list[str]] | None:
    """Split on every top-level operator of the loosest precedence: operands and the operators between."""
    found = _find_top_operator(text)
    if found is None:
        return None
    level = _OPERATOR_PRECEDENCE[found[0]]
    exprs: list[str] = []
    operators: list[str] = []
    cursor = 0
    for operator, index in _top_operators(text):
        if _OPERATOR_PRECEDENCE[operator] != level:
            continue
        exprs.append(text[cursor:index].strip())
        operators.append(operator)
        cursor = index + len(operator)
    exprs.append(text[cursor:].strip())
    return exprs, operators


def _find_top_operator(text: str) -> tuple[str, int] | None:
    operators = _top_operators(text)
    if not operators:
        return None
    return min(
        operators,
        key=lambda item: (_OPERATOR_PRECEDENCE[item[0]], item[1]),
    )


def _truthy(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered in ("false", ""):
            return False
    return None


def _conditional_truths(result: Resolution) -> list[bool | None]:
    if result.unresolved:
        return [None]
    out: list[bool | None] = []
    for value in result.values:
        # A null predicate is a Terraform error, never false: the real value is not this one.
        truth = None if value is None else _truthy(value)
        if truth not in out:
            out.append(truth)
    return out


def _conditional_branches(
    truth: bool | None, true_expr: str, false_expr: str
) -> tuple[str, ...]:
    if truth is None:
        return (true_expr, false_expr)
    return (true_expr,) if truth else (false_expr,)


def _negate_resolution(result: Resolution) -> Resolution:
    if result.unresolved:
        return _without_managed(result)
    outcomes: list[Any] = []
    for value in result.values:
        truth = _truthy(value)
        if truth is None:
            return failed("unknown value")
        outcomes.append(not truth)
    return resolved(*outcomes)


def _all_truthy(result: Resolution, want: bool) -> bool:
    if result.unresolved or not result.values:
        return False
    return all(_truthy(value) is want for value in result.values)


def _unknown_binary_constant(
    operator: str, left: Resolution, right: Resolution
) -> Any:
    if operator == "||":
        if _all_truthy(left, True) or _all_truthy(right, True):
            return True
    if operator == "&&":
        if _all_truthy(left, False) or _all_truthy(right, False):
            return False
    return INVALID


def _apply_binary_resolution(
    operator: str, left: Resolution, right: Resolution
) -> Resolution:
    if left.unresolved or right.unresolved:
        constant = _unknown_binary_constant(operator, left, right)
        if constant is not INVALID:
            return resolved(constant)
        return failed(left.reason or right.reason)
    combos = _product([list(left.values), list(right.values)])
    if combos is None:
        return failed("choice budget")
    outcomes: list[Any] = []
    for left_value, right_value in combos:
        value = _apply_binary(operator, left_value, right_value)
        if value is INVALID:
            return failed("unknown value")
        outcomes.append(value)
    return resolved(*outcomes)


def _hole_compare_undecided(left: Any, right: Any) -> bool:
    """An account id is unknown until plan time: comparing it to anything else decides nothing."""
    holes = (isinstance(left, AccountIdHole), isinstance(right, AccountIdHole))
    return any(holes) and not (all(holes) and left == right)


def _apply_binary(operator: str, left: Any, right: Any) -> Any:
    if operator in ("==", "!=") and _hole_compare_undecided(left, right):
        return INVALID
    if operator in ("==", "!=") and (has_unknown(left) or has_unknown(right)):
        return _compare_unknown(operator, left, right)
    if operator in ("&&", "||"):
        return _binary_logic(operator, left, right)
    if operator in ("==", "!="):
        equal = _same_value(left, right)
        return equal if operator == "==" else not equal
    if operator == "+":
        return _binary_plus(left, right)
    if operator == "-":
        return _binary_minus(left, right)
    return _compare_values(operator, left, right)


def _compare_unknown(operator: str, left: Any, right: Any) -> Any:
    # Data with an unknown leaf still has a known shape: a different type is never equal.
    # Anything else (an unknown scalar, or equal shapes) is undecidable.
    if isinstance(left, Unknown) or isinstance(right, Unknown):
        return INVALID
    if type(left) is not type(right):
        return operator == "!="
    return INVALID


def _binary_plus(left: Any, right: Any) -> Any:
    if isinstance(left, bool) or isinstance(right, bool):
        return INVALID
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left + right
    if isinstance(left, str) and isinstance(right, str):
        if len(left) + len(right) > MAX_RESOLVED_LEN:
            raise _LimitExceeded("length cap")
        return left + right
    return INVALID


def _binary_minus(left: Any, right: Any) -> Any:
    if isinstance(left, bool) or isinstance(right, bool):
        return INVALID
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left - right
    return INVALID


def _binary_logic(operator: str, left: Any, right: Any) -> Any:
    left_truth = _truthy(left)
    right_truth = _truthy(right)
    if left_truth is None or right_truth is None:
        return INVALID
    if operator == "&&":
        return left_truth and right_truth
    return left_truth or right_truth


def _compare_values(operator: str, left: Any, right: Any) -> Any:
    try:
        if operator == "<":
            return bool(left < right)
        if operator == "<=":
            return bool(left <= right)
        if operator == ">":
            return bool(left > right)
        return bool(left >= right)
    except TypeError:
        return INVALID


def _combine_map_entries(
    entries: list[tuple[Resolution, Resolution]],
) -> Resolution:
    items: list[list[Any]] = []
    for key, value in entries:
        if key.unresolved:
            return _without_managed(key)
        items.extend((list(key.values), _leaf_options(value)))
    combos = _product(items)
    if combos is None:
        return failed("choice budget")
    built: list[dict[str, Any]] = []
    for combo in combos:
        mapping: dict[str, Any] = {}
        for index in range(len(entries)):
            mapping[str(combo[2 * index])] = combo[2 * index + 1]
        built.append(mapping)
    return resolved(*built)


def _call_with_resolutions(
    name: str, args: list[Resolution]
) -> Resolution:
    for arg in args:
        if arg.unresolved:
            return _without_managed(arg)
    combos = _product([list(arg.values) for arg in args])
    if combos is None:
        return failed("choice budget")
    outcomes: list[Any] = []
    for combo in combos:
        if name not in _UNKNOWN_SAFE_FUNCTIONS:
            found = _first_unknown(combo)
            if found is not None:
                return failed(found.reason)
        value = _call_function(name, combo)
        if value is INVALID:
            return failed("unknown value")
        outcomes.append(value)
    return resolved(*outcomes)


def _lookup_unknown_key(
    mappings: Resolution, default: Resolution | None
) -> Resolution:
    if default is not None and default.unresolved:
        return _without_managed(default)
    outcomes: list[Any] = []
    for mapping in mappings.values:
        if not isinstance(mapping, dict):
            return failed("unknown value")
        outcomes.extend(mapping.values())
        if default is not None:
            outcomes.extend(default.values)
    if not outcomes:
        return failed("unknown key")
    return resolved(*outcomes)


def _lookup_resolution(
    mappings: Resolution,
    key: Resolution,
    default: Resolution | None,
) -> Resolution:
    if mappings.unresolved:
        return _without_managed(mappings)
    if key.unresolved:
        return _lookup_unknown_key(mappings, default)
    combos = _product([list(mappings.values), list(key.values)])
    if combos is None:
        return failed("choice budget")
    outcomes: list[Any] = []
    for mapping, lookup_key in combos:
        if not isinstance(mapping, dict):
            return failed("unknown value")
        text = str(lookup_key)
        if text in mapping:
            outcomes.append(mapping[text])
            continue
        if default is None:
            return failed("unknown key")
        if default.unresolved:
            return _without_managed(default)
        outcomes.extend(default.values)
    return resolved(*outcomes)


def _capped_template(text: str) -> str:
    if len(text) > MAX_RESOLVED_LEN:
        raise _LimitExceeded("length cap")
    return text


_ACCOUNT_ARN_PREFIX_RE = re.compile(
    r"^arn:(?:aws|aws-cn|aws-us-gov|aws-iso|aws-iso-b|aws-iso-e|aws-iso-f):iam::$"
)
_ACCOUNT_ARN_SUFFIX_RE = re.compile(
    r"^:(?:root|[a-z0-9-]+/[A-Za-z0-9_+=,.@/-]+)$"
)


def _template_value(value: Any) -> Any:
    if isinstance(value, AccountIdHole):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return INVALID


def _template_account_arn(
    joined: str, hole: AccountIdHole
) -> Any:
    marker = "\x00"
    parts = joined.split(marker)
    if len(parts) != 2:
        return INVALID
    prefix, suffix = parts
    if not _ACCOUNT_ARN_PREFIX_RE.match(prefix):
        return INVALID
    if not _ACCOUNT_ARN_SUFFIX_RE.match(suffix):
        return INVALID
    return AccountArn(prefix, suffix, hole.source)


def _render_template_combo(
    segments: list[tuple[str, Any]], combo: list[Any]
) -> Any:
    pieces: list[str] = []
    hole: AccountIdHole | None = None
    position = 0
    for kind, payload in segments:
        if kind == "lit":
            pieces.append(str(payload))
            continue
        value = combo[position]
        position += 1
        piece = _template_value(value)
        if piece is INVALID:
            return INVALID
        if isinstance(piece, AccountIdHole):
            if hole is not None:
                return INVALID
            hole = piece
            pieces.append("\x00")
            continue
        pieces.append(str(piece))
    joined = _capped_template("".join(pieces))
    if hole is None:
        return joined
    return _template_account_arn(joined, hole)


def _render_template(segments: list[tuple[str, Any]]) -> Resolution:
    expr_values = [
        payload
        for kind, payload in segments
        if kind == "expr"
    ]
    for result in expr_values:
        if result.unresolved:
            return _without_managed(result)
    combos = _product([list(result.values) for result in expr_values])
    if combos is None:
        return failed("choice budget")
    outcomes: list[Any] = []
    for combo in combos:
        value = _render_template_combo(segments, combo)
        if value is INVALID:
            return failed("unknown template value")
        outcomes.append(value)
    return resolved(*outcomes)


def _for_pairs(collection: Any, name_count: int) -> list[tuple[Any, Any]] | None:
    if isinstance(collection, dict):
        if name_count >= 2:
            return list(collection.items())
        return [(key, key) for key in collection]
    if isinstance(collection, list):
        if name_count >= 2:
            return [
                (index, value) for index, value in enumerate(collection)
            ]
        return [(value, value) for value in collection]
    return None


def _for_env(
    env: dict[str, Any],
    names: tuple[str, ...],
    key: Any,
    value: Any,
) -> dict[str, Any]:
    scoped = dict(env)
    if len(names) == 1:
        scoped[names[0]] = key if key == value else value
        return scoped
    scoped[names[0]] = key
    scoped[names[1]] = value
    return scoped


def _coalesce_usable(name: str, value: Any) -> bool:
    if value is None:
        return False
    if name == "coalescelist":
        return isinstance(value, list) and bool(value)
    if value == "":
        return False
    return True


def _each_envs(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [
            {"each": {"key": key, "value": item}}
            for key, item in value.items()
        ]
    if isinstance(value, list):
        return [{"each": {"key": item, "value": item}} for item in value]
    return []


def _count_envs(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, int) or isinstance(value, bool):
        return []
    return [
        {"count": {"index": index}}
        for index in range(min(max(value, 0), MAX_STATIC_INSTANCES))
    ]


def _iteration_size(candidate: Any, is_count: bool) -> int:
    if is_count:
        return max(candidate, 0) if isinstance(candidate, int) and not isinstance(candidate, bool) else 0
    return len(for_each_items(candidate))


def _string_end(text: str) -> int | None:
    """Index of the quote closing the string literal that opens `text`, skipping `${...}` holes."""
    index = 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
        elif char == "$" and text.startswith("${", index):
            index = _template_end(text, index) + 1
        elif char == '"':
            return index
        else:
            index += 1
    return None


def _is_single_string(text: str) -> bool:
    return len(text) >= 2 and text[0] == '"' and _string_end(text) == len(text) - 1


def _literal_value(text: str) -> Any:
    if _is_single_string(text) and "${" not in text:
        return _unquote_hcl(text)
    if text[:1] == '"':
        return INVALID
    keyword = {"true": True, "false": False, "null": None}.get(text, INVALID)
    if keyword is not INVALID:
        return keyword
    if INT_RE.match(text):
        return int(text)
    if FLOAT_RE.match(text):
        return float(text)
    return INVALID


def _attr_value(current: Any, name: str) -> Any:
    if isinstance(current, dict) and name in current:
        return current[name]
    return INVALID


def _index_value(value: Any, index: Any) -> Any:
    if isinstance(value, list) and isinstance(index, int):
        if not isinstance(index, bool) and 0 <= index < len(value):
            return value[index]
        return INVALID
    if isinstance(value, dict) and str(index) in value:
        return value[str(index)]
    return INVALID


FUNCTIONS: dict[str, Callable[[list[Any]], Any]] = {
    "toset": lambda args: _as_set(args),
    "tolist": lambda args: _as_list(args),
    "tostring": lambda args: _tostring(args),
    "tonumber": lambda args: _tonumber(args),
    "tobool": lambda args: _tobool(args),
    "cidrsubnet": lambda args: _cidrsubnet(args),
    "cidrhost": lambda args: _cidrhost(args),
    "cidrnetmask": lambda args: _cidrnetmask(args),
    "format": lambda args: _format(args),
    "range": lambda args: _range(args),
    "length": lambda args: _length(args),
    "lower": lambda args: _string_case("lower", args),
    "upper": lambda args: _string_case("upper", args),
    "title": lambda args: _string_case("title", args),
    "trimspace": lambda args: _string_case("trimspace", args),
    "concat": lambda args: _concat(args),
    "join": lambda args: _join(args),
    "element": lambda args: _element(args),
    "replace": lambda args: _replace(args),
    "split": lambda args: _split_string(args),
    "substr": lambda args: _substr(args),
    "trim": lambda args: _trim(args),
    "trimprefix": lambda args: _trim_affix(args, prefix=True),
    "trimsuffix": lambda args: _trim_affix(args, prefix=False),
    "compact": lambda args: _compact(args),
    "distinct": lambda args: _distinct(args),
    "flatten": lambda args: _flatten(args),
    "keys": lambda args: _keys(args),
    "values": lambda args: _values(args),
    "merge": lambda args: _merge(args),
    "one": lambda args: _one(args),
    "slice": lambda args: _slice(args),
    "sort": lambda args: _sort(args),
    "contains": lambda args: _contains(args),
    "anytrue": lambda args: _any_all_true(args, any_=True),
    "alltrue": lambda args: _any_all_true(args, any_=False),
    "zipmap": lambda args: _zipmap(args),
    "setproduct": lambda args: _setproduct(args),
}


# Functions whose result does not depend on the value of an unknown list element or map leaf.
_UNKNOWN_SAFE_FUNCTIONS = frozenset({
    "length", "keys", "values", "merge", "concat", "flatten", "tolist", "element", "slice",
    "zipmap", "setproduct", "anytrue", "alltrue",
})


def _call_function(name: str, args: list[Any]) -> Any:
    function = FUNCTIONS.get(name)
    if function is None:
        return INVALID
    return function(args)


def _as_list(args: list[Any]) -> Any:
    return list(args[0]) if len(args) == 1 and isinstance(args[0], list) else INVALID


def _as_set(args: list[Any]) -> Any:
    items = _as_list(args)
    if items is INVALID or has_unknown(items):
        return items
    return _dedupe(items)


def _dedupe(items: list[Any]) -> list[Any]:
    out: list[Any] = []
    for item in items:
        if not any(_same_value(item, seen) for seen in out):
            out.append(item)
    return out


def _any_all_true(args: list[Any], *, any_: bool) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return INVALID
    decisive, unknown = False, None
    for item in args[0]:
        if isinstance(item, Unknown):
            unknown = item
        elif isinstance(item, bool):
            decisive = decisive or item is any_
        else:
            return INVALID
    if decisive:
        return any_
    return unknown if unknown is not None else not any_


def _zipmap(args: list[Any]) -> Any:
    if len(args) != 2 or not isinstance(args[0], list) or not isinstance(args[1], list):
        return INVALID
    keys, items = args
    if len(keys) != len(items) or not all(isinstance(key, (str, int)) and not isinstance(key, bool) for key in keys):
        return INVALID
    return {str(key): item for key, item in zip(keys, items)}


def _setproduct(args: list[Any]) -> Any:
    if not args or not all(isinstance(arg, list) for arg in args):
        return INVALID
    size = 1
    for arg in args:
        size *= len(arg)
        if size > MAX_RANGE_LEN:
            raise _LimitExceeded("length cap")
    combos: list[list[Any]] = [[]]
    for arg in args:
        combos = [combo + [item] for combo in combos for item in arg]
    return combos


def _length(args: list[Any]) -> Any:
    return len(args[0]) if len(args) == 1 and isinstance(args[0], (list, dict, str)) else INVALID


def _range(args: list[Any]) -> Any:
    if len(args) not in (1, 2, 3) or not all(_int_like(arg) for arg in args):
        return INVALID
    numbers = [int(arg) for arg in args]
    if len(numbers) == 1:
        start, stop, step = 0, numbers[0], 1
    elif len(numbers) == 2:
        start, stop, step = numbers[0], numbers[1], 1
    else:
        start, stop, step = numbers
    if step == 0:
        return INVALID
    try:
        values = range(start, stop, step)
        count = len(values)
    except (ValueError, OverflowError):
        return INVALID
    if count > MAX_RANGE_LEN:
        raise _LimitExceeded("length cap")
    return list(values)


def _string_case(name: str, args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], str):
        return INVALID
    if name == "lower":
        return _cap_text(args[0].lower())
    if name == "upper":
        return _cap_text(args[0].upper())
    if name == "title":
        return _cap_text(args[0].title())
    return _cap_text(args[0].strip())


def _tostring(args: list[Any]) -> Any:
    if len(args) != 1:
        return INVALID
    value = args[0]
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else _cap_text(str(value))


def _tonumber(args: list[Any]) -> Any:
    if len(args) != 1:
        return INVALID
    value = args[0]
    if isinstance(value, bool):
        return INVALID
    if isinstance(value, (int, float)):
        return value
    if not isinstance(value, str):
        return INVALID
    text = value.strip()
    if INT_RE.match(text):
        return int(text)
    if FLOAT_RE.match(text):
        return float(text)
    return INVALID


def _tobool(args: list[Any]) -> Any:
    return _truthy(args[0]) if len(args) == 1 else INVALID


def _split_string(args: list[Any]) -> Any:
    if len(args) != 2 or not all(isinstance(arg, str) for arg in args):
        return INVALID
    separator, text = str(args[0]), str(args[1])
    return text.split(separator) if separator else list(text)


def _substr(args: list[Any]) -> Any:
    if len(args) != 3 or not isinstance(args[0], str) or not _int_like(args[1]) or not _int_like(args[2]):
        return INVALID
    start, size = int(args[1]), int(args[2])
    return _cap_text(args[0][start:] if size < 0 else args[0][start : start + size])


def _int_like(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _trim(args: list[Any]) -> Any:
    if len(args) != 2 or not all(isinstance(arg, str) for arg in args):
        return INVALID
    return _cap_text(str(args[0]).strip(str(args[1])))


def _trim_affix(args: list[Any], *, prefix: bool) -> Any:
    if len(args) != 2 or not all(isinstance(arg, str) for arg in args):
        return INVALID
    text, affix = str(args[0]), str(args[1])
    if not affix:
        return _cap_text(text)
    if prefix and text.startswith(affix):
        return _cap_text(text[len(affix) :])
    if not prefix and text.endswith(affix):
        return _cap_text(text[: -len(affix)])
    return _cap_text(text)


def _compact(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return INVALID
    return [item for item in args[0] if item not in (None, "")]


def _distinct(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return INVALID
    return _dedupe(args[0])


def _flatten(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return INVALID
    out: list[Any] = []
    for item in args[0]:
        out.extend(item) if isinstance(item, list) else out.append(item)
    return out


def _keys(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], dict):
        return INVALID
    return list(args[0].keys())


def _values(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], dict):
        return INVALID
    return list(args[0].values())


def _merge(args: list[Any]) -> Any:
    if not all(isinstance(arg, dict) for arg in args):
        return INVALID
    merged: dict[str, Any] = {}
    for arg in args:
        merged.update(arg)
    return merged


def _one(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return INVALID
    return args[0][0] if len(args[0]) == 1 else None


def _slice(args: list[Any]) -> Any:
    if len(args) != 3 or not isinstance(args[0], list) or not _int_like(args[1]) or not _int_like(args[2]):
        return INVALID
    return args[0][int(args[1]) : int(args[2])]


def _sort(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list) or not all(isinstance(item, str) for item in args[0]):
        return INVALID
    return sorted(args[0])


def _contains(args: list[Any]) -> Any:
    if len(args) != 2 or not isinstance(args[0], list):
        return INVALID
    if any(_same_value(args[1], item) for item in args[0]):
        return True
    if isinstance(args[1], AccountIdHole) or any(isinstance(item, AccountIdHole) for item in args[0]):
        return INVALID
    return False


def _concat(args: list[Any]) -> Any:
    out: list[Any] = []
    for arg in args:
        if not isinstance(arg, list):
            return INVALID
        out.extend(arg)
    return out


def _join(args: list[Any]) -> Any:
    if len(args) != 2:
        return INVALID
    separator, items = args
    if not isinstance(separator, str) or not isinstance(items, list):
        return INVALID
    pieces: list[str] = []
    total = 0
    for index, item in enumerate(items):
        piece = str(item)
        total += len(piece) + (len(separator) if index else 0)
        if total > MAX_RESOLVED_LEN:
            raise _LimitExceeded("length cap")
        pieces.append(piece)
    return separator.join(pieces)


def _element(args: list[Any]) -> Any:
    if len(args) != 2:
        return INVALID
    items, index = args
    if not isinstance(items, list) or not items or not _int_like(index):
        return INVALID
    return items[index % len(items)]


def _replace(args: list[Any]) -> Any:
    if len(args) != 3 or not all(isinstance(arg, str) for arg in args):
        return INVALID
    text, old, new = str(args[0]), str(args[1]), str(args[2])
    projected = len(text) + (len(text) + 1) * len(new) if old == "" else len(text) + text.count(old) * (len(new) - len(old))
    if projected > MAX_RESOLVED_LEN:
        raise _LimitExceeded("length cap")
    return text.replace(old, new)


def _cidrsubnet(args: list[Any]) -> Any:
    if len(args) != 3 or not _cidrsubnet_args_valid(args[0], args[1], args[2]):
        return INVALID
    prefix, newbits, netnum = args
    try:
        network = ipaddress.ip_network(str(prefix), strict=False)
    except ValueError:
        return INVALID
    return _cidrsubnet_result(network, int(newbits), int(netnum))


def _cidrsubnet_args_valid(prefix: Any, newbits: Any, netnum: Any) -> bool:
    return isinstance(prefix, str) and _int_like(newbits) and _int_like(netnum)


def _cidrsubnet_result(network: ipaddress.IPv4Network | ipaddress.IPv6Network, newbits: int, netnum: int) -> Any:
    new_prefix = network.prefixlen + newbits
    if newbits < 0 or new_prefix > network.max_prefixlen or netnum < 0 or netnum >= (1 << newbits):
        return INVALID
    numeric = int(network.network_address) + (netnum << (network.max_prefixlen - new_prefix))
    address: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        ipaddress.IPv6Address(numeric) if network.version == 6 else ipaddress.IPv4Address(numeric)
    )
    return str(ipaddress.ip_network(f"{address}/{new_prefix}", strict=False))


def _cidrhost(args: list[Any]) -> Any:
    if len(args) != 2 or not isinstance(args[0], str) or not _int_like(args[1]):
        return INVALID
    try:
        network = ipaddress.ip_network(str(args[0]), strict=False)
    except ValueError:
        return INVALID
    index = int(args[1])
    if index < 0:
        index = network.num_addresses + index
    if index < 0 or index >= network.num_addresses:
        return INVALID
    return str(network.network_address + index)


def _cidrnetmask(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], str):
        return INVALID
    try:
        network = ipaddress.ip_network(str(args[0]), strict=False)
    except ValueError:
        return INVALID
    return str(network.netmask) if isinstance(network, ipaddress.IPv4Network) else INVALID


MAX_FORMAT_WIDTH = 64
_FORMAT_FLAGS = "0-+ "


@dataclass(frozen=True)
class _FormatSpec:
    verb: str
    explicit: int | None = None
    zero: bool = False
    left: bool = False
    plus: bool = False
    space: bool = False
    width: int | None = None
    precision: int | None = None


def _format(args: list[Any]) -> Any:
    if not args or not isinstance(args[0], str): return INVALID
    values = list(args[1:])
    if len(values) == 1 and isinstance(values[0], (list, tuple)): values = list(values[0])
    tokens = _format_tokens(args[0])
    if tokens is None: return INVALID
    try:
        return _render_format(tokens, values)
    except (ValueError, OverflowError, TypeError):
        return INVALID


def _format_tokens(fmt: str) -> list[str | _FormatSpec] | None:
    tokens: list[str | _FormatSpec] = []
    index = 0
    while index < len(fmt):
        if fmt[index] != "%":
            next_percent = fmt.find("%", index)
            if next_percent < 0: next_percent = len(fmt)
            tokens.append(fmt[index:next_percent]); index = next_percent; continue
        parsed = _parse_format_directive(fmt, index)
        if parsed is None: return None
        spec, index = parsed; tokens.append(spec)
    return tokens


def _parse_format_directive(fmt: str, index: int) -> tuple[_FormatSpec, int] | None:
    if index + 1 >= len(fmt): return None
    if fmt[index + 1] == "%": return _FormatSpec("%"), index + 2
    parsed = _parse_format_index(fmt, index + 1)
    if parsed is None: return None
    explicit, cursor = parsed
    flags, cursor = _parse_format_flags(fmt, cursor)
    dimension = _parse_format_dimension(fmt, cursor)
    if dimension is None: return None
    width, cursor = dimension
    precision_result = _parse_format_precision(fmt, cursor)
    if precision_result is None: return None
    precision, cursor = precision_result
    if cursor >= len(fmt) or fmt[cursor] not in ("s", "d", "v"): return None
    zero, left, plus, space = flags
    return (_FormatSpec(fmt[cursor], explicit, zero, left, plus, space, width, precision), cursor + 1)


def _parse_format_index(fmt: str, cursor: int) -> tuple[int | None, int] | None:
    if cursor >= len(fmt) or fmt[cursor] != "[": return None, cursor
    close = fmt.find("]", cursor + 1)
    digits = fmt[cursor + 1 : close]
    if close < 0 or not digits.isdigit(): return None
    return int(digits), close + 1


def _parse_format_flags(fmt: str, cursor: int) -> tuple[tuple[bool, bool, bool, bool], int]:
    flags: set[str] = set()
    while cursor < len(fmt) and fmt[cursor] in _FORMAT_FLAGS:
        flags.add(fmt[cursor]); cursor += 1
    return ("0" in flags, "-" in flags, "+" in flags, " " in flags), cursor


def _parse_format_dimension(fmt: str, cursor: int) -> tuple[int | None, int] | None:
    value, cursor = _parse_format_bound(fmt, cursor)
    if value < 0: return None
    return (value if value else None), cursor


def _parse_format_precision(fmt: str, cursor: int) -> tuple[int | None, int] | None:
    if cursor >= len(fmt) or fmt[cursor] != ".": return None, cursor
    value, end = _parse_format_bound(fmt, cursor + 1)
    return (value, end) if value >= 0 and end > cursor + 1 else None


def _parse_format_bound(fmt: str, cursor: int) -> tuple[int, int]:
    value = 0
    while cursor < len(fmt) and fmt[cursor].isdigit():
        value = value * 10 + int(fmt[cursor]); cursor += 1
        if value > MAX_FORMAT_WIDTH: return -1, cursor
    return value, cursor


def _render_format(tokens: list[str | _FormatSpec], values: list[Any]) -> Any:
    out: list[str] = []
    total, auto_index = 0, 0
    for token in tokens:
        if isinstance(token, str):
            total = _add_format_piece(out, total, token); continue
        if token.verb == "%":
            total = _add_format_piece(out, total, "%"); continue
        value_index, auto_index = _format_indices(token.explicit, auto_index)
        rendered = _format_token(token, value_index, values)
        if rendered is INVALID: return INVALID
        total = _add_format_piece(out, total, rendered)
    return "".join(out)


def _format_indices(explicit: int | None, auto_index: int) -> tuple[int, int]:
    if explicit is None: return auto_index, auto_index + 1
    return explicit - 1, auto_index


def _format_token(spec: _FormatSpec, index: int, values: list[Any]) -> Any:
    if index < 0 or index >= len(values): return INVALID
    value = values[index]
    if value is INVALID or isinstance(value, dict): return INVALID
    try: return _format_value(value, spec)
    except (ValueError, OverflowError, TypeError): return INVALID


def _add_format_piece(out: list[str], total: int, piece: str) -> int:
    total += len(piece)
    if total > MAX_RESOLVED_LEN: raise _LimitExceeded("length cap")
    out.append(piece)
    return total


def _format_value(value: Any, spec: _FormatSpec) -> Any:
    if spec.verb == "d": return _format_integer(value, spec)
    rendered = ("true" if value else "false") if isinstance(value, bool) else str(value)
    if spec.precision is not None: rendered = rendered[: spec.precision]
    return _apply_format_padding("", spec, rendered, numeric=False)


def _format_integer(value: Any, spec: _FormatSpec) -> Any:
    try: number = int(value)
    except (TypeError, ValueError, OverflowError): return INVALID
    if number < 0: sign, digits = "-", str(-number)
    else:
        digits = str(number)
        sign = "+" if spec.plus else (" " if spec.space else "")
    if spec.precision is not None:
        if len(digits) < spec.precision: digits = "0" * (spec.precision - len(digits)) + digits
        if spec.precision == 0 and digits == "0": digits = ""
    return _apply_format_padding(sign, spec, digits, numeric=True)


def _apply_format_padding(sign: str, spec: _FormatSpec, digits: str, *, numeric: bool) -> Any:
    text = sign + digits if numeric else digits
    if spec.width is not None and len(text) < spec.width:
        pad_len = spec.width - len(text)
        if spec.left: text = text + " " * pad_len
        elif spec.zero and numeric: text = sign + "0" * pad_len + digits
        else: text = " " * pad_len + text
    if len(text) > MAX_RESOLVED_LEN: raise _LimitExceeded("length cap")
    return text
