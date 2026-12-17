"""Static evaluation of simple Terraform expressions for value resolution."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from infragraph_slicer.store import NodeRecord


class _UnresolvedType:
    def __repr__(self) -> str:
        return "UNRESOLVED"


UNRESOLVED = _UnresolvedType()


class _Alternatives:
    def __init__(self, options: list[Any]) -> None:
        flat: list[Any] = []
        for option in options:
            if isinstance(option, _Alternatives):
                flat.extend(option.options)
            else:
                flat.append(option)
        unique: list[Any] = []
        for option in flat:
            if not any(_same_value(option, seen) for seen in unique):
                unique.append(option)
        self.options = unique

    def __repr__(self) -> str:
        return f"ALT{self.options!r}"


def _same_value(left: Any, right: Any) -> bool:
    if left is UNRESOLVED or right is UNRESOLVED:
        return left is right
    if type(left) is not type(right):
        return False
    try:
        return bool(left == right)
    except Exception:
        return left is right


def _make_choice(options: list[Any]) -> Any:
    flattened: list[Any] = []
    for option in options:
        if isinstance(option, _Alternatives):
            flattened.extend(option.options)
        else:
            flattened.append(option)
    unique: list[Any] = []
    for option in flattened:
        if not any(_same_value(option, seen) for seen in unique):
            unique.append(option)
    if len(unique) == 1:
        return unique[0]
    return _Alternatives(unique)


def _contains_unresolved(value: Any) -> bool:
    if value is UNRESOLVED:
        return True
    if isinstance(value, _Alternatives):
        return any(option is UNRESOLVED for option in value.options)
    return False


def _expand_choices(
    items: list[Any], build: Callable[[list[Any]], Any], limit: int = 64
) -> Any:
    combos: list[list[Any]] = [[]]
    for item in items:
        options = item.options if isinstance(item, _Alternatives) else [item]
        combos = [combo + [option] for combo in combos for option in options]
        if len(combos) > limit:
            combos = combos[:limit]
    return _make_choice([build(combo) for combo in combos])


def _choice_options(value: Any) -> list[Any]:
    if isinstance(value, _Alternatives):
        return list(value.options)
    return [value]


TRAVERSAL_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)"
    r"((?:\.(?:[A-Za-z_][A-Za-z0-9_-]*|\d+)|\[[^\]]*\])*)$"
)
CHAIN_RE = re.compile(r"\.([A-Za-z_][A-Za-z0-9_-]*|\d+)|\[([^\]]*)\]")
INT_RE = re.compile(r"^-?\d+$")
FLOAT_RE = re.compile(r"^-?\d+\.\d+$")
CALL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_:]*)\(")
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


def is_unresolved_value(value: Any) -> bool:
    if value is UNRESOLVED:
        return True
    if isinstance(value, str):
        return "${" in value
    if isinstance(value, _Alternatives):
        return any(is_unresolved_value(option) for option in value.options)
    if isinstance(value, (list, tuple)):
        return any(is_unresolved_value(item) for item in value)
    if isinstance(value, dict):
        return any(is_unresolved_value(item) for item in value.values())
    return False


def template_literal_text(value: str) -> str:
    pieces: list[str] = []
    index = 0
    while index < len(value):
        start = value.find("${", index)
        if start < 0:
            pieces.append(value[index:])
            break
        if start > index:
            pieces.append(value[index:start])
        end = _template_end(value, start)
        if end >= len(value):
            return "".join(pieces)
        index = end + 1
    return "".join(pieces)


def is_partially_unresolved(value: Any) -> bool:
    return (
        isinstance(value, str)
        and "${" in value
        and bool(template_literal_text(value).strip())
    )


def join_id(prefix: str, ident: str) -> str:
    return f"{prefix}.{ident}" if prefix else ident


def qualified_ref(ref: str, module_path: str) -> str:
    if not ref.startswith("module."):
        return join_id(module_path, ref)
    parts = ref.split(".")
    if len(parts) < 3:
        return join_id(module_path, ref)
    return join_id(module_path, f"module.{parts[1]}.output.{parts[2]}")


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


class ValueResolver:
    def __init__(self, by_id: dict[str, NodeRecord]) -> None:
        self.by_id = by_id
        self._steps = 0
        self._reasons: list[str] = []
        self._local_cache: dict[tuple[str, str], tuple[Any, str | None]] = {}
        self._var_cache: dict[tuple[str, str], tuple[Any, str | None]] = {}
        self._output_cache: dict[tuple[str, str], tuple[Any, str | None]] = {}

    def resolve(
        self,
        node: NodeRecord,
        value: Any,
        env: dict[str, Any] | None = None,
    ) -> Any:
        result, _reason = self.resolve_with_reason(node, value, env)
        return result

    def resolve_with_reason(
        self,
        node: NodeRecord,
        value: Any,
        env: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None]:
        self._begin()
        try:
            result = self._resolve_value(node, value, env or {}, 0)
        except _LimitExceeded as exc:
            self._note_reason(exc.reason)
            result = UNRESOLVED
        except RecursionError:
            self._note_reason("depth limit")
            result = UNRESOLVED
        if isinstance(result, _Alternatives):
            result = _pick_riskier(result.options)
        reason = None
        if is_unresolved_value(result):
            reason = self._reasons[0] if self._reasons else "unknown value"
        return result, reason

    def resolve_choices(
        self,
        node: NodeRecord,
        value: Any,
        env: dict[str, Any] | None = None,
    ) -> list[Any]:
        choices, _reason = self.resolve_choices_with_reason(node, value, env)
        return choices

    def resolve_choices_with_reason(
        self,
        node: NodeRecord,
        value: Any,
        env: dict[str, Any] | None = None,
    ) -> tuple[list[Any], str | None]:
        self._begin()
        try:
            result = self._resolve_value(node, value, env or {}, 0)
            choices = _choice_options(result)
        except _LimitExceeded as exc:
            self._note_reason(exc.reason)
            choices = [UNRESOLVED]
        except RecursionError:
            self._note_reason("depth limit")
            choices = [UNRESOLVED]
        reason = None
        if any(is_unresolved_value(choice) for choice in choices):
            reason = self._reasons[0] if self._reasons else "unknown value"
        return choices, reason

    def _begin(self) -> None:
        self._steps = 0
        self._reasons = []

    def _note_reason(self, reason: str) -> None:
        if reason not in self._reasons:
            self._reasons.append(reason)

    def _consume_step(self) -> bool:
        self._steps += 1
        if self._steps > MAX_STEPS:
            self._note_reason("step budget")
            return False
        return True

    def _store_memo(
        self,
        cache: dict[tuple[str, str], tuple[Any, str | None]],
        key: tuple[str, str],
        before: int,
        result: Any,
    ) -> Any:
        del before
        if not is_unresolved_value(result):
            cache[key] = (result, None)
        return result

    def _memo_lookup(
        self,
        cache: dict[tuple[str, str], tuple[Any, str | None]],
        key: tuple[str, str],
    ) -> tuple[bool, Any]:
        if key not in cache:
            return False, None
        value, reason = cache[key]
        if reason is not None:
            self._note_reason(reason)
        return True, value

    def _resolve_value(
        self,
        node: NodeRecord,
        value: Any,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if not self._consume_step():
            return UNRESOLVED
        if depth > MAX_DEPTH:
            self._note_reason("depth limit")
            return UNRESOLVED
        if isinstance(value, str):
            return self._resolve_string(node, value, env, depth)
        if isinstance(value, list):
            items = [
                self._resolve_value(node, item, env, depth + 1)
                for item in value
            ]
            return _expand_choices(items, list)
        if isinstance(value, dict):
            resolved = {
                key: self._resolve_value(node, item, env, depth + 1)
                for key, item in value.items()
            }
            keys = list(resolved)
            return _expand_choices(
                [resolved[key] for key in keys],
                lambda combo: {
                    key: combo[index] for index, key in enumerate(keys)
                },
            )
        return value

    def _resolve_string(
        self,
        node: NodeRecord,
        value: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if "${" not in value:
            return value
        segments = self._scan_segments(node, value, env, depth)
        if not segments:
            return value
        if len(segments) == 1 and segments[0][0] == "expr":
            result, _original = segments[0][1]
            return value if result is UNRESOLVED else result
        return _join_segments(segments)

    def _scan_segments(
        self,
        node: NodeRecord,
        value: str,
        env: dict[str, Any],
        depth: int,
    ) -> list[tuple[str, Any]]:
        segments: list[tuple[str, Any]] = []
        cursor = 0
        index = 0
        while index < len(value):
            start = value.find("${", index)
            if start < 0:
                break
            end = _template_end(value, start)
            if end >= len(value):
                break
            if start > cursor:
                segments.append(("lit", value[cursor:start]))
            expr = value[start + 2 : end]
            result = self._eval_expr(node, expr, env, depth + 1)
            segments.append(("expr", (result, value[start : end + 1])))
            cursor = end + 1
            index = end + 1
        if cursor < len(value):
            segments.append(("lit", value[cursor:]))
        return segments

    def _eval_expr(
        self,
        node: NodeRecord,
        expr: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if not self._consume_step():
            return UNRESOLVED
        if depth > MAX_DEPTH:
            self._note_reason("depth limit")
            return UNRESOLVED
        text = _strip_outer_parens(expr.strip())
        if not text:
            return UNRESOLVED
        literal = _literal_value(text)
        if literal is not UNRESOLVED:
            return literal
        conditional = _split_ternary(text)
        if conditional is not None:
            return self._eval_conditional(
                node, conditional, env, depth + 1
            )
        binary = self._eval_binary(node, text, env, depth + 1)
        if binary is not UNRESOLVED:
            return binary
        return self._eval_compound(node, text, env, depth)

    def _eval_conditional(
        self,
        node: NodeRecord,
        parts: tuple[str, str, str],
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        condition_expr, true_expr, false_expr = parts
        condition = self._eval_expr(node, condition_expr, env, depth)
        outcomes: list[Any] = []
        for option in _choice_options(condition):
            outcomes.extend(
                self._conditional_branches(
                    node, option, true_expr, false_expr, env, depth
                )
            )
        choice = _make_choice(outcomes)
        if _contains_unresolved(choice):
            self._note_reason("conditional branch unresolved")
        return choice

    def _conditional_branches(
        self,
        node: NodeRecord,
        condition: Any,
        true_expr: str,
        false_expr: str,
        env: dict[str, Any],
        depth: int,
    ) -> list[Any]:
        truth = _truthy(condition)
        if truth is True:
            return [self._eval_expr(node, true_expr, env, depth + 1)]
        if truth is False:
            return [self._eval_expr(node, false_expr, env, depth + 1)]
        return [
            self._eval_expr(node, true_expr, env, depth + 1),
            self._eval_expr(node, false_expr, env, depth + 1),
        ]

    def _eval_binary(
        self,
        node: NodeRecord,
        text: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if text.startswith("!") and not text.startswith("!="):
            operand = self._eval_expr(node, text[1:], env, depth + 1)
            return _expand_choices(
                [operand],
                lambda combo: _negate_truth(combo[0]),
            )
        found = _find_top_operator(text)
        if found is None:
            return UNRESOLVED
        operator, index = found
        left_expr = text[:index].strip()
        right_expr = text[index + len(operator) :].strip()
        if not left_expr or not right_expr:
            return UNRESOLVED
        left = self._eval_expr(node, left_expr, env, depth + 1)
        right = self._eval_expr(node, right_expr, env, depth + 1)
        return _expand_choices(
            [left, right],
            lambda combo: _apply_binary(operator, combo[0], combo[1]),
        )

    def _eval_compound(
        self,
        node: NodeRecord,
        text: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if text.startswith("[") and text.endswith("]"):
            return self._eval_list(node, text[1:-1], env, depth)
        if text.startswith("{") and text.endswith("}"):
            return self._eval_map(node, text[1:-1], env, depth)
        chained = _split_primary_chain(text)
        if chained is not None:
            base_text, chain_text = chained
            value = self._eval_expr(node, base_text, env, depth + 1)
            return self._apply_chain(
                value, self._chain_steps(chain_text), node, env, depth
            )
        call = CALL_RE.match(text)
        if call is not None and text.endswith(")"):
            inner = text[call.end() : -1]
            return self._eval_call(
                call.group(1), _split_top_level(inner), node, env, depth
            )
        traversal = TRAVERSAL_RE.match(text)
        if traversal is None:
            return UNRESOLVED
        return self._eval_traversal(
            node, traversal.group(1), traversal.group(2), env, depth
        )

    def _eval_list(
        self,
        node: NodeRecord,
        inner: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        for_kind = _parse_for(inner, is_map=False)
        if for_kind is not None:
            return self._eval_for(node, for_kind, env, depth)
        parts = _split_top_level(inner)
        items = [self._eval_expr(node, part, env, depth + 1) for part in parts]
        if any(item is UNRESOLVED for item in items):
            return UNRESOLVED
        return _expand_choices(items, list)

    def _eval_map(
        self,
        node: NodeRecord,
        inner: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        for_kind = _parse_for(inner, is_map=True)
        if for_kind is not None:
            return self._eval_for(node, for_kind, env, depth)
        entries: list[tuple[str, Any]] = []
        for entry in _split_top_level(inner):
            parsed = _split_map_entry(entry)
            if parsed is None:
                return UNRESOLVED
            raw_key, raw_value = parsed
            key = _map_key_value(raw_key, node, self, env, depth + 1)
            value = self._eval_expr(node, raw_value, env, depth + 1)
            if key is UNRESOLVED or value is UNRESOLVED:
                return UNRESOLVED
            entries.append((str(key), value))
        if any(isinstance(value, _Alternatives) for _key, value in entries):
            keys = [key for key, _value in entries]
            values = [value for _key, value in entries]
            return _expand_choices(
                values,
                lambda combo: {
                    key: combo[index] for index, key in enumerate(keys)
                },
            )
        return {key: value for key, value in entries}

    def _eval_for(
        self,
        node: NodeRecord,
        parsed: _ForSpec,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        collection = self._eval_expr(node, parsed.collection, env, depth + 1)
        if collection is UNRESOLVED:
            return UNRESOLVED
        if isinstance(collection, _Alternatives):
            options = [
                self._eval_for_collection(node, parsed, option, env, depth)
                for option in collection.options
                if option is not UNRESOLVED
            ]
            return _make_choice(options) if options else UNRESOLVED
        return self._eval_for_collection(node, parsed, collection, env, depth)

    def _eval_for_collection(
        self,
        node: NodeRecord,
        parsed: _ForSpec,
        collection: Any,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        pairs = _for_pairs(collection, len(parsed.names))
        if pairs is None:
            return UNRESOLVED
        if parsed.is_map:
            return self._eval_for_map(node, parsed, pairs, env, depth)
        return self._eval_for_list(node, parsed, pairs, env, depth)

    def _eval_for_list(
        self,
        node: NodeRecord,
        parsed: _ForSpec,
        pairs: list[tuple[Any, Any]],
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        out: list[Any] = []
        for key, value in pairs:
            iter_env = _for_env(env, parsed.names, key, value)
            if not _for_matches(
                node, self, parsed.condition, iter_env, depth
            ):
                continue
            item = self._eval_expr(node, parsed.result, iter_env, depth + 1)
            if item is UNRESOLVED:
                return UNRESOLVED
            out.append(item)
        return out

    def _eval_for_map(
        self,
        node: NodeRecord,
        parsed: _ForSpec,
        pairs: list[tuple[Any, Any]],
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        split = _split_arrow(parsed.result)
        if split is None:
            return UNRESOLVED
        key_expr, value_expr = split
        out: dict[str, Any] = {}
        for key, value in pairs:
            iter_env = _for_env(env, parsed.names, key, value)
            if not _for_matches(
                node, self, parsed.condition, iter_env, depth
            ):
                continue
            out_key = self._eval_expr(node, key_expr, iter_env, depth + 1)
            out_value = self._eval_expr(node, value_expr, iter_env, depth + 1)
            if out_key is UNRESOLVED or out_value is UNRESOLVED:
                return UNRESOLVED
            out[str(out_key)] = out_value
        return out

    def _eval_call(
        self,
        name: str,
        raw_args: list[str],
        node: NodeRecord,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        lower = name.lower()
        if lower == "try":
            return self._eval_try(raw_args, node, env, depth)
        if lower in ("coalesce", "coalescelist"):
            return self._eval_coalesce(lower, raw_args, node, env, depth)
        if lower == "lookup":
            return self._eval_lookup(raw_args, node, env, depth)
        args = [
            self._eval_expr(node, arg, env, depth + 1) for arg in raw_args
        ]
        if any(arg is UNRESOLVED for arg in args):
            return UNRESOLVED
        if any(isinstance(arg, _Alternatives) for arg in args):
            return _expand_choices(
                args, lambda combo: _call_function(lower, combo)
            )
        return _call_function(lower, args)

    def _eval_try(
        self,
        raw_args: list[str],
        node: NodeRecord,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        for raw in raw_args:
            result = self._eval_expr(node, raw, env, depth + 1)
            options = _choice_options(result)
            if any(
                option is not UNRESOLVED
                and not (isinstance(option, str) and "${" in option)
                for option in options
            ):
                return result
        return UNRESOLVED

    def _eval_coalesce(
        self,
        name: str,
        raw_args: list[str],
        node: NodeRecord,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        for raw in raw_args:
            result = self._eval_expr(node, raw, env, depth + 1)
            if any(
                _coalesce_usable(name, option)
                for option in _choice_options(result)
            ):
                return result
        return UNRESOLVED

    def _eval_lookup(
        self,
        raw_args: list[str],
        node: NodeRecord,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if len(raw_args) not in (2, 3):
            return UNRESOLVED
        mappings = self._eval_expr(node, raw_args[0], env, depth + 1)
        key = self._eval_expr(node, raw_args[1], env, depth + 1)
        default: Any = UNRESOLVED
        if len(raw_args) == 3:
            default = self._eval_expr(node, raw_args[2], env, depth + 1)
        outcomes: list[Any] = []
        for mapping in _choice_options(mappings):
            outcomes.extend(_lookup_one(mapping, key, default))
        return _make_choice(outcomes)

    def _chain_steps(self, chain_text: str) -> list[tuple[str, str]]:
        steps: list[tuple[str, str]] = []
        for match in CHAIN_RE.finditer(chain_text):
            if match.group(1) is not None:
                steps.append(("attr", match.group(1)))
            else:
                steps.append(("index", match.group(2) or ""))
        return steps

    def _eval_traversal(
        self,
        node: NodeRecord,
        base: str,
        chain_text: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        steps = self._chain_steps(chain_text)
        if base in env:
            return self._apply_chain(env[base], steps, node, env, depth)
        return self._eval_named_root(node, base, steps, env, depth)

    def _eval_named_root(
        self,
        node: NodeRecord,
        base: str,
        steps: list[tuple[str, str]],
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if base == "module":
            return self._eval_module_output(node, steps, env, depth)
        lookup = {"var": self._lookup_var, "local": self._lookup_local}.get(
            base
        )
        if lookup is None or not steps or steps[0][0] != "attr":
            return UNRESOLVED
        value = lookup(node, steps[0][1], depth + 1)
        return self._apply_chain(value, steps[1:], node, env, depth)

    def _eval_module_output(
        self,
        node: NodeRecord,
        steps: list[tuple[str, str]],
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if len(steps) < 2 or (steps[0][0], steps[1][0]) != ("attr", "attr"):
            return UNRESOLVED
        value = self._lookup_output(
            node, steps[0][1], steps[1][1], depth + 1
        )
        return self._apply_chain(value, steps[2:], node, env, depth)

    def _apply_chain(
        self,
        value: Any,
        steps: list[tuple[str, str]],
        node: NodeRecord,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        current = value
        for position, (kind, raw) in enumerate(steps):
            if not self._consume_step():
                return UNRESOLVED
            if isinstance(current, _Alternatives):
                rest = steps[position:]
                return _make_choice(
                    [
                        self._apply_chain(option, rest, node, env, depth)
                        for option in current.options
                    ]
                )
            if current is UNRESOLVED:
                return UNRESOLVED
            current = self._chain_step(current, kind, raw, node, env, depth)
        return current

    def _chain_step(
        self,
        current: Any,
        kind: str,
        raw: str,
        node: NodeRecord,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if kind != "index":
            if raw.isdigit():
                return _index_value(current, int(raw))
            return _attr_value(current, raw)
        index = self._eval_expr(node, raw, env, depth + 1)
        if index is UNRESOLVED:
            return _unknown_index(current)
        if isinstance(index, _Alternatives):
            return _make_choice(
                [
                    _index_value(current, option)
                    for option in index.options
                ]
            )
        return _index_value(current, index)

    def _lookup_var(self, node: NodeRecord, name: str, depth: int) -> Any:
        target = self.by_id.get(join_id(node.module_path, f"var.{name}"))
        if target is None or target.kind != "variable":
            return UNRESOLVED
        key = (target.module_path, name)
        found, cached = self._memo_lookup(self._var_cache, key)
        if found:
            return cached
        before = len(self._reasons)
        module = (
            self.by_id.get(target.module_path) if target.module_path else None
        )
        if module is not None and name in module.attrs:
            envs = self._module_envs(module, depth + 1)
            if envs == [{}]:
                result = self._resolve_value(
                    module, module.attrs[name], {}, depth + 1
                )
                return self._store_memo(self._var_cache, key, before, result)
            return _make_choice(
                [
                    self._resolve_value(
                        module, module.attrs[name], env, depth + 1
                    )
                    for env in envs
                ]
            )
        result = self._variable_default(target, depth + 1)
        return self._store_memo(self._var_cache, key, before, result)

    def _module_envs(
        self, module: NodeRecord, depth: int
    ) -> list[dict[str, Any]]:
        if "for_each" in module.attrs:
            raw_each = self._resolve_value(
                module, module.attrs["for_each"], {}, depth + 1
            )
            envs = _each_envs(raw_each)
            if envs:
                return envs
        if "count" in module.attrs:
            raw_count = self._resolve_value(
                module, module.attrs["count"], {}, depth + 1
            )
            envs = _count_envs(raw_count)
            if envs:
                return envs
        return [{}]

    def _variable_default(self, target: NodeRecord, depth: int) -> Any:
        if "default" not in target.attrs:
            return UNRESOLVED
        default = target.attrs["default"]
        if isinstance(default, str) and default == "<redacted>":
            return UNRESOLVED
        return self._resolve_value(target, default, {}, depth)

    def _lookup_local(self, node: NodeRecord, name: str, depth: int) -> Any:
        target = self.by_id.get(join_id(node.module_path, f"local.{name}"))
        if target is None or target.kind != "local":
            return UNRESOLVED
        if "value" not in target.attrs:
            return UNRESOLVED
        key = (target.module_path, name)
        found, cached = self._memo_lookup(self._local_cache, key)
        if found:
            return cached
        before = len(self._reasons)
        result = self._resolve_value(
            target, target.attrs["value"], {}, depth + 1
        )
        return self._store_memo(self._local_cache, key, before, result)

    def _lookup_output(
        self,
        node: NodeRecord,
        module_name: str,
        output_name: str,
        depth: int,
    ) -> Any:
        ident = f"module.{module_name}.output.{output_name}"
        target = self.by_id.get(join_id(node.module_path, ident))
        if target is None or target.kind != "output":
            return UNRESOLVED
        if "value" not in target.attrs:
            return UNRESOLVED
        key = (target.module_path, ident)
        found, cached = self._memo_lookup(self._output_cache, key)
        if found:
            return cached
        before = len(self._reasons)
        result = self._resolve_value(
            target, target.attrs["value"], {}, depth + 1
        )
        return self._store_memo(self._output_cache, key, before, result)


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


def _find_top_operator(text: str) -> tuple[str, int] | None:
    operators = _top_operators(text)
    if not operators:
        return None
    return min(
        operators,
        key=lambda item: (_OPERATOR_PRECEDENCE[item[0]], item[1]),
    )


def _truthy(value: Any) -> bool | None:
    if value is UNRESOLVED:
        return None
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
    return None


def _negate_truth(value: Any) -> Any:
    truth = _truthy(value)
    if truth is None:
        return UNRESOLVED
    return not truth


def _apply_binary(operator: str, left: Any, right: Any) -> Any:
    if left is UNRESOLVED or right is UNRESOLVED:
        return _binary_with_unknown(operator, left, right)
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


def _binary_plus(left: Any, right: Any) -> Any:
    if isinstance(left, bool) or isinstance(right, bool):
        return UNRESOLVED
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left + right
    if isinstance(left, str) and isinstance(right, str):
        if len(left) + len(right) > MAX_RESOLVED_LEN:
            raise _LimitExceeded("length cap")
        return left + right
    return UNRESOLVED


def _binary_minus(left: Any, right: Any) -> Any:
    if isinstance(left, bool) or isinstance(right, bool):
        return UNRESOLVED
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left - right
    return UNRESOLVED


def _binary_with_unknown(operator: str, left: Any, right: Any) -> Any:
    if operator == "||":
        if _truthy(left) is True or _truthy(right) is True:
            return True
        if _truthy(left) is False and _truthy(right) is False:
            return False
    if operator == "&&":
        if _truthy(left) is False or _truthy(right) is False:
            return False
    return UNRESOLVED


def _binary_logic(operator: str, left: Any, right: Any) -> Any:
    left_truth = _truthy(left)
    right_truth = _truthy(right)
    if left_truth is None or right_truth is None:
        return UNRESOLVED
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
        return UNRESOLVED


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


def _for_matches(
    node: NodeRecord,
    resolver: ValueResolver,
    condition: str | None,
    env: dict[str, Any],
    depth: int,
) -> bool:
    if condition is None:
        return True
    result = resolver._eval_expr(node, condition, env, depth + 1)
    return _truthy(result) is not False


def _map_key_value(
    raw_key: str,
    node: NodeRecord,
    resolver: ValueResolver,
    env: dict[str, Any],
    depth: int,
) -> Any:
    text = raw_key.strip()
    if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", text):
        return text
    return resolver._eval_expr(node, text, env, depth)


def _coalesce_usable(name: str, value: Any) -> bool:
    if value is UNRESOLVED or value is None:
        return False
    if isinstance(value, str) and "${" in value:
        return False
    if name == "coalescelist":
        return isinstance(value, list) and bool(value)
    if value == "":
        return False
    return True


def _lookup_one(mapping: Any, key: Any, default: Any) -> list[Any]:
    if not isinstance(mapping, dict):
        return [UNRESOLVED]
    if key is UNRESOLVED:
        return [*mapping.values(), default]
    if isinstance(key, _Alternatives):
        outcomes: list[Any] = []
        for option in key.options:
            outcomes.extend(_lookup_one(mapping, option, default))
        if any(
            option is UNRESOLVED or str(option) not in mapping
            for option in key.options
        ):
            outcomes.append(default)
        return outcomes
    lookup_key = str(key)
    if lookup_key in mapping:
        return [mapping[lookup_key]]
    return [default]


def _unknown_index(current: Any) -> Any:
    if isinstance(current, dict):
        return _make_choice(list(current.values()))
    if isinstance(current, list):
        return _make_choice(list(current))
    return UNRESOLVED


def _each_envs(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, _Alternatives):
        envs: list[dict[str, Any]] = []
        for option in value.options:
            envs.extend(_each_envs(option))
        return envs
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
        for index in range(min(max(value, 0), 64))
    ]


def _pick_riskier(options: list[Any]) -> Any:
    if not options:
        return UNRESOLVED
    if any(option is UNRESOLVED for option in options):
        return UNRESOLVED
    return max(options, key=_risk_key)


def _risk_key(value: Any) -> tuple[int, int, str]:
    if isinstance(value, bool):
        return (int(value), 0, "")
    if isinstance(value, str):
        return _string_risk(value)
    if isinstance(value, (list, tuple)):
        return _container_risk(list(value))
    if isinstance(value, dict):
        return _container_risk(list(value.values()))
    if isinstance(value, (int, float)):
        return (min(abs(int(value)), 999), 0, "")
    return (0, 0, "")


def _container_risk(items: list[Any]) -> tuple[int, int, str]:
    if not items:
        return (0, 0, "")
    return max(_risk_key(item) for item in items)


def _string_risk(value: str) -> tuple[int, int, str]:
    network = _parse_network(value)
    if network is not None:
        if network.prefixlen <= 1:
            return (6, -network.prefixlen, value)
        if network.is_private:
            return (1, 0, value)
        return (5, -network.prefixlen, value)
    lowered = value.strip().lower()
    if lowered in ("0.0.0.0/0", "::/0"):
        return (6, 0, value)
    weak = ("tls-1-0", "tls-1-1", "tls13-1-0", "tls13-1-1", "tlsv1")
    safe = ("tls-1-2", "tls13-1-2", "tls13-1-3", "tlsv1.2", "tlsv1_2")
    if any(token in lowered for token in weak):
        return (4, 0, value)
    if any(token in lowered for token in safe):
        return (1, 0, value)
    return (3, 0, value)


def _parse_network(value: str) -> Any:
    if "/" not in value:
        return None
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def _literal_value(text: str) -> Any:
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return _unquote_hcl(text)
    keyword = {"true": True, "false": False, "null": None}.get(text, UNRESOLVED)
    if keyword is not UNRESOLVED:
        return keyword
    if INT_RE.match(text):
        return int(text)
    if FLOAT_RE.match(text):
        return float(text)
    return UNRESOLVED


def _join_segments(segments: list[tuple[str, Any]]) -> str:
    pieces: list[str] = []
    total = 0
    for kind, payload in segments:
        if kind == "lit":
            piece = str(payload)
        else:
            result, original = payload
            piece = _segment_text(result, original)
        total += len(piece)
        if total > MAX_RESOLVED_LEN:
            raise _LimitExceeded("length cap")
        pieces.append(piece)
    return "".join(pieces)


def _segment_text(result: Any, original: str) -> str:
    if isinstance(result, _Alternatives):
        if any(option is UNRESOLVED for option in result.options):
            return str(original)
        result = _pick_riskier(result.options)
    if result is UNRESOLVED or isinstance(result, (list, dict, _Alternatives)):
        return str(original)
    if isinstance(result, bool):
        return "true" if result else "false"
    return str(result)


def _attr_value(current: Any, name: str) -> Any:
    if isinstance(current, dict) and name in current:
        return current[name]
    return UNRESOLVED


def _index_value(value: Any, index: Any) -> Any:
    if isinstance(value, list) and isinstance(index, int):
        if not isinstance(index, bool) and 0 <= index < len(value):
            return value[index]
        return UNRESOLVED
    if isinstance(value, dict) and str(index) in value:
        return value[str(index)]
    return UNRESOLVED


FUNCTIONS: dict[str, Callable[[list[Any]], Any]] = {
    "toset": lambda args: _as_list(args),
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
}


def _call_function(name: str, args: list[Any]) -> Any:
    function = FUNCTIONS.get(name)
    if function is None:
        return UNRESOLVED
    return function(args)


def _as_list(args: list[Any]) -> Any:
    if len(args) == 1 and isinstance(args[0], list):
        return list(args[0])
    return UNRESOLVED


def _length(args: list[Any]) -> Any:
    if len(args) == 1 and isinstance(args[0], (list, dict, str)):
        return len(args[0])
    return UNRESOLVED


def _range(args: list[Any]) -> Any:
    if len(args) not in (1, 2, 3) or not all(_int_like(arg) for arg in args):
        return UNRESOLVED
    numbers = [int(arg) for arg in args]
    if len(numbers) == 1:
        start, stop, step = 0, numbers[0], 1
    elif len(numbers) == 2:
        start, stop, step = numbers[0], numbers[1], 1
    else:
        start, stop, step = numbers
    if step == 0:
        return UNRESOLVED
    try:
        values = range(start, stop, step)
        count = len(values)
    except (ValueError, OverflowError):
        return UNRESOLVED
    if count > MAX_RANGE_LEN:
        raise _LimitExceeded("length cap")
    return list(values)


def _string_case(name: str, args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], str):
        return UNRESOLVED
    if name == "lower":
        return _cap_text(args[0].lower())
    if name == "upper":
        return _cap_text(args[0].upper())
    if name == "title":
        return _cap_text(args[0].title())
    return _cap_text(args[0].strip())


def _tostring(args: list[Any]) -> Any:
    if len(args) != 1:
        return UNRESOLVED
    value = args[0]
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else _cap_text(str(value))


def _tonumber(args: list[Any]) -> Any:
    if len(args) != 1:
        return UNRESOLVED
    value = args[0]
    if isinstance(value, bool):
        return UNRESOLVED
    if isinstance(value, (int, float)):
        return value
    if not isinstance(value, str):
        return UNRESOLVED
    text = value.strip()
    if INT_RE.match(text):
        return int(text)
    if FLOAT_RE.match(text):
        return float(text)
    return UNRESOLVED


def _tobool(args: list[Any]) -> Any:
    if len(args) != 1:
        return UNRESOLVED
    return _truthy(args[0])


def _split_string(args: list[Any]) -> Any:
    if len(args) != 2 or not all(isinstance(arg, str) for arg in args):
        return UNRESOLVED
    separator, text = str(args[0]), str(args[1])
    return text.split(separator) if separator else list(text)


def _substr(args: list[Any]) -> Any:
    if len(args) != 3 or not isinstance(args[0], str):
        return UNRESOLVED
    offset, length = args[1], args[2]
    if not _int_like(offset) or not _int_like(length):
        return UNRESOLVED
    start = int(offset)
    size = int(length)
    if size < 0:
        return _cap_text(args[0][start:])
    return _cap_text(args[0][start : start + size])


def _int_like(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _trim(args: list[Any]) -> Any:
    if len(args) != 2 or not all(isinstance(arg, str) for arg in args):
        return UNRESOLVED
    return _cap_text(str(args[0]).strip(str(args[1])))


def _trim_affix(args: list[Any], *, prefix: bool) -> Any:
    if len(args) != 2 or not all(isinstance(arg, str) for arg in args):
        return UNRESOLVED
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
        return UNRESOLVED
    return [
        item
        for item in args[0]
        if item not in (None, "") and item is not UNRESOLVED
    ]


def _distinct(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return UNRESOLVED
    out: list[Any] = []
    for item in args[0]:
        if not any(_same_value(item, seen) for seen in out):
            out.append(item)
    return out


def _flatten(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return UNRESOLVED
    out: list[Any] = []
    for item in args[0]:
        if isinstance(item, list):
            out.extend(item)
        else:
            out.append(item)
    return out


def _keys(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], dict):
        return UNRESOLVED
    return list(args[0].keys())


def _values(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], dict):
        return UNRESOLVED
    return list(args[0].values())


def _merge(args: list[Any]) -> Any:
    if not all(isinstance(arg, dict) for arg in args):
        return UNRESOLVED
    merged: dict[str, Any] = {}
    for arg in args:
        merged.update(arg)
    return merged


def _one(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return UNRESOLVED
    return args[0][0] if len(args[0]) == 1 else None


def _slice(args: list[Any]) -> Any:
    if len(args) != 3 or not isinstance(args[0], list):
        return UNRESOLVED
    start, end = args[1], args[2]
    if not _int_like(start) or not _int_like(end):
        return UNRESOLVED
    return args[0][int(start) : int(end)]


def _sort(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], list):
        return UNRESOLVED
    if not all(isinstance(item, str) for item in args[0]):
        return UNRESOLVED
    return sorted(args[0])


def _contains(args: list[Any]) -> Any:
    if len(args) != 2 or not isinstance(args[0], list):
        return UNRESOLVED
    return any(_same_value(args[1], item) for item in args[0])


def _concat(args: list[Any]) -> Any:
    out: list[Any] = []
    for arg in args:
        if not isinstance(arg, list):
            return UNRESOLVED
        out.extend(arg)
    return out


def _join(args: list[Any]) -> Any:
    if len(args) != 2:
        return UNRESOLVED
    separator, items = args
    if not isinstance(separator, str) or not isinstance(items, list):
        return UNRESOLVED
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
        return UNRESOLVED
    items, index = args
    if not isinstance(items, list) or not items:
        return UNRESOLVED
    if not isinstance(index, int) or isinstance(index, bool):
        return UNRESOLVED
    return items[index % len(items)]


def _replace(args: list[Any]) -> Any:
    if len(args) != 3 or not all(isinstance(arg, str) for arg in args):
        return UNRESOLVED
    text, old, new = str(args[0]), str(args[1]), str(args[2])
    if old == "":
        projected = len(text) + (len(text) + 1) * len(new)
    else:
        projected = len(text) + text.count(old) * (len(new) - len(old))
    if projected > MAX_RESOLVED_LEN:
        raise _LimitExceeded("length cap")
    return text.replace(old, new)


def _cidrsubnet(args: list[Any]) -> Any:
    if len(args) != 3:
        return UNRESOLVED
    prefix, newbits, netnum = args
    if not _cidrsubnet_args_valid(prefix, newbits, netnum):
        return UNRESOLVED
    try:
        network = ipaddress.ip_network(str(prefix), strict=False)
    except ValueError:
        return UNRESOLVED
    return _cidrsubnet_result(network, int(newbits), int(netnum))


def _cidrsubnet_args_valid(
    prefix: Any, newbits: Any, netnum: Any
) -> bool:
    if not isinstance(prefix, str):
        return False
    for value in (newbits, netnum):
        if not isinstance(value, int) or isinstance(value, bool):
            return False
    return True


def _cidrsubnet_result(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    newbits: int,
    netnum: int,
) -> Any:
    new_prefix = network.prefixlen + newbits
    if newbits < 0 or new_prefix > network.max_prefixlen:
        return UNRESOLVED
    if netnum < 0 or netnum >= (1 << newbits):
        return UNRESOLVED
    host_bits = network.max_prefixlen - new_prefix
    base = int(network.network_address)
    address = ipaddress.ip_address(base + (netnum << host_bits))
    return str(ipaddress.ip_network(f"{address}/{new_prefix}", strict=False))


def _cidrhost(args: list[Any]) -> Any:
    if len(args) != 2 or not isinstance(args[0], str):
        return UNRESOLVED
    hostnum = args[1]
    if not _int_like(hostnum):
        return UNRESOLVED
    try:
        network = ipaddress.ip_network(str(args[0]), strict=False)
    except ValueError:
        return UNRESOLVED
    index = int(hostnum)
    if index < 0:
        index = network.num_addresses + index
    if index < 0 or index >= network.num_addresses:
        return UNRESOLVED
    return str(network.network_address + index)


def _cidrnetmask(args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], str):
        return UNRESOLVED
    try:
        network = ipaddress.ip_network(str(args[0]), strict=False)
    except ValueError:
        return UNRESOLVED
    if not isinstance(network, ipaddress.IPv4Network):
        return UNRESOLVED
    return str(network.netmask)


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
    if not args or not isinstance(args[0], str):
        return UNRESOLVED
    values = list(args[1:])
    if len(values) == 1 and isinstance(values[0], (list, tuple)):
        values = list(values[0])
    tokens = _format_tokens(args[0])
    if tokens is None:
        return UNRESOLVED
    try:
        return _render_format(tokens, values)
    except (ValueError, OverflowError, TypeError):
        return UNRESOLVED


def _format_tokens(fmt: str) -> list[str | _FormatSpec] | None:
    tokens: list[str | _FormatSpec] = []
    index = 0
    while index < len(fmt):
        if fmt[index] != "%":
            next_percent = fmt.find("%", index)
            if next_percent < 0:
                next_percent = len(fmt)
            tokens.append(fmt[index:next_percent])
            index = next_percent
            continue
        parsed = _parse_format_directive(fmt, index)
        if parsed is None:
            return None
        spec, index = parsed
        tokens.append(spec)
    return tokens


def _parse_format_directive(
    fmt: str, index: int
) -> tuple[_FormatSpec, int] | None:
    if index + 1 >= len(fmt):
        return None
    if fmt[index + 1] == "%":
        return _FormatSpec("%"), index + 2
    parsed_index = _parse_format_index(fmt, index + 1)
    if parsed_index is None:
        return None
    explicit, cursor = parsed_index
    parsed_flags = _parse_format_flags(fmt, cursor)
    if parsed_flags is None:
        return None
    flags, cursor = parsed_flags
    parsed_width = _parse_format_dimension(fmt, cursor)
    if parsed_width is None:
        return None
    width, cursor = parsed_width
    parsed_precision = _parse_format_precision(fmt, cursor)
    if parsed_precision is None:
        return None
    precision, cursor = parsed_precision
    if cursor >= len(fmt):
        return None
    verb = fmt[cursor]
    if verb not in ("s", "d", "v"):
        return None
    zero, left, plus, space = flags
    return (
        _FormatSpec(
            verb=verb,
            explicit=explicit,
            zero=zero,
            left=left,
            plus=plus,
            space=space,
            width=width,
            precision=precision,
        ),
        cursor + 1,
    )


def _parse_format_index(
    fmt: str, cursor: int
) -> tuple[int | None, int] | None:
    if cursor >= len(fmt) or fmt[cursor] != "[":
        return None, cursor
    close = fmt.find("]", cursor + 1)
    if close < 0:
        return None
    digits = fmt[cursor + 1 : close]
    if not digits.isdigit():
        return None
    return int(digits), close + 1


def _parse_format_flags(
    fmt: str, cursor: int
) -> tuple[tuple[bool, bool, bool, bool], int] | None:
    flags: set[str] = set()
    while cursor < len(fmt) and fmt[cursor] in _FORMAT_FLAGS:
        flags.add(fmt[cursor])
        cursor += 1
    return ("0" in flags, "-" in flags, "+" in flags, " " in flags), cursor


def _parse_format_dimension(
    fmt: str, cursor: int
) -> tuple[int | None, int] | None:
    value, cursor = _parse_format_bound(fmt, cursor)
    if value < 0:
        return None
    return (value if value > 0 else None), cursor


def _parse_format_precision(
    fmt: str, cursor: int
) -> tuple[int | None, int] | None:
    if cursor >= len(fmt) or fmt[cursor] != ".":
        return None, cursor
    start = cursor + 1
    value, end = _parse_format_bound(fmt, start)
    if value < 0 or end == start:
        return None
    return value, end


def _parse_format_bound(fmt: str, cursor: int) -> tuple[int, int]:
    value = 0
    while cursor < len(fmt) and fmt[cursor].isdigit():
        value = value * 10 + int(fmt[cursor])
        cursor += 1
        if value > MAX_FORMAT_WIDTH:
            return -1, cursor
    return value, cursor


def _render_format(
    tokens: list[str | _FormatSpec],
    values: list[Any],
) -> Any:
    out: list[str] = []
    total = 0
    auto_index = 0
    for token in tokens:
        if isinstance(token, str):
            total = _add_format_piece(out, total, token)
            continue
        if token.verb == "%":
            total = _add_format_piece(out, total, "%")
            continue
        value_index, auto_index = _format_indices(token.explicit, auto_index)
        rendered = _format_token(token, value_index, values)
        if rendered is UNRESOLVED:
            return UNRESOLVED
        total = _add_format_piece(out, total, rendered)
    return "".join(out)


def _format_indices(
    explicit: int | None, auto_index: int
) -> tuple[int, int]:
    if explicit is None:
        return auto_index, auto_index + 1
    return explicit - 1, auto_index


def _format_token(spec: _FormatSpec, index: int, values: list[Any]) -> Any:
    if index < 0 or index >= len(values):
        return UNRESOLVED
    value = values[index]
    if value is UNRESOLVED or isinstance(value, (dict, _Alternatives)):
        return UNRESOLVED
    try:
        return _format_value(value, spec)
    except (ValueError, OverflowError, TypeError):
        return UNRESOLVED


def _add_format_piece(out: list[str], total: int, piece: str) -> int:
    total += len(piece)
    if total > MAX_RESOLVED_LEN:
        raise _LimitExceeded("length cap")
    out.append(piece)
    return total


def _format_value(value: Any, spec: _FormatSpec) -> Any:
    if spec.verb == "d":
        return _format_integer(value, spec)
    if isinstance(value, bool):
        rendered = "true" if value else "false"
    else:
        rendered = str(value)
    if spec.precision is not None:
        rendered = rendered[: spec.precision]
    return _apply_format_padding("", spec, rendered, numeric=False)


def _format_integer(value: Any, spec: _FormatSpec) -> Any:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return UNRESOLVED
    sign = ""
    if number < 0:
        sign = "-"
        digits = str(-number)
    else:
        digits = str(number)
        if spec.plus:
            sign = "+"
        elif spec.space:
            sign = " "
    if spec.precision is not None:
        if len(digits) < spec.precision:
            digits = "0" * (spec.precision - len(digits)) + digits
        if spec.precision == 0 and digits == "0":
            digits = ""
    return _apply_format_padding(sign, spec, digits, numeric=True)


def _apply_format_padding(
    sign: str,
    spec: _FormatSpec,
    digits: str,
    *,
    numeric: bool,
) -> Any:
    text = sign + digits if numeric else digits
    if spec.width is not None and len(text) < spec.width:
        pad_len = spec.width - len(text)
        if spec.left:
            text = text + " " * pad_len
        elif spec.zero and numeric:
            text = sign + "0" * pad_len + digits
        else:
            text = " " * pad_len + text
    if len(text) > MAX_RESOLVED_LEN:
        raise _LimitExceeded("length cap")
    return text
