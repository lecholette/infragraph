"""Static evaluation of simple Terraform expressions for value resolution."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable
from typing import Any

from infragraph_slicer.store import NodeRecord


class _UnresolvedType:
    def __repr__(self) -> str:
        return "UNRESOLVED"


UNRESOLVED = _UnresolvedType()
TRAVERSAL_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)"
    r"((?:\.(?:[A-Za-z_][A-Za-z0-9_-]*|\d+)|\[[^\]]*\])*)$"
)
CHAIN_RE = re.compile(r"\.([A-Za-z_][A-Za-z0-9_-]*|\d+)|\[([^\]]*)\]")
INT_RE = re.compile(r"^-?\d+$")
FLOAT_RE = re.compile(r"^-?\d+\.\d+$")
CALL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_:]*)\(")
MAX_DEPTH = 16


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

    def resolve(
        self,
        node: NodeRecord,
        value: Any,
        env: dict[str, Any] | None = None,
    ) -> Any:
        return self._resolve_value(node, value, env or {}, 0)

    def _resolve_value(
        self,
        node: NodeRecord,
        value: Any,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        if depth > MAX_DEPTH:
            return value
        if isinstance(value, str):
            return self._resolve_string(node, value, env, depth)
        if isinstance(value, list):
            return [
                self._resolve_value(node, item, env, depth + 1)
                for item in value
            ]
        if isinstance(value, dict):
            return {
                key: self._resolve_value(node, item, env, depth + 1)
                for key, item in value.items()
            }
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
        if depth > MAX_DEPTH:
            return UNRESOLVED
        text = _strip_outer_parens(expr.strip())
        if not text:
            return UNRESOLVED
        literal = _literal_value(text)
        if literal is not UNRESOLVED:
            return literal
        return self._eval_compound(node, text, env, depth)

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
        parts = _split_top_level(inner)
        items = [self._eval_expr(node, part, env, depth + 1) for part in parts]
        if any(item is UNRESOLVED for item in items):
            return UNRESOLVED
        return items

    def _eval_map(
        self,
        node: NodeRecord,
        inner: str,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        result: dict[str, Any] = {}
        for entry in _split_top_level(inner):
            parsed = _split_map_entry(entry)
            if parsed is None:
                return UNRESOLVED
            raw_key, raw_value = parsed
            key = self._eval_expr(node, raw_key, env, depth + 1)
            value = self._eval_expr(node, raw_value, env, depth + 1)
            if key is UNRESOLVED or value is UNRESOLVED:
                return UNRESOLVED
            result[str(key)] = value
        return result

    def _eval_call(
        self,
        name: str,
        raw_args: list[str],
        node: NodeRecord,
        env: dict[str, Any],
        depth: int,
    ) -> Any:
        args = [
            self._eval_expr(node, arg, env, depth + 1) for arg in raw_args
        ]
        if any(arg is UNRESOLVED for arg in args):
            return UNRESOLVED
        return _call_function(name.lower(), args)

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
        for kind, raw in steps:
            if current is UNRESOLVED:
                return UNRESOLVED
            if kind == "index":
                index = self._eval_expr(node, raw, env, depth + 1)
                if index is UNRESOLVED:
                    return UNRESOLVED
                current = _index_value(current, index)
            elif raw.isdigit():
                current = _index_value(current, int(raw))
            else:
                current = _attr_value(current, raw)
        return current

    def _lookup_var(self, node: NodeRecord, name: str, depth: int) -> Any:
        target = self.by_id.get(join_id(node.module_path, f"var.{name}"))
        if target is None or target.kind != "variable":
            return UNRESOLVED
        module = self.by_id.get(target.module_path) if target.module_path else None
        if module is not None and name in module.attrs:
            return self._resolve_value(module, module.attrs[name], {}, depth + 1)
        return self._variable_default(target, depth + 1)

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
        return self._resolve_value(
            target, target.attrs["value"], {}, depth + 1
        )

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
        return self._resolve_value(
            target, target.attrs["value"], {}, depth + 1
        )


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
    for kind, payload in segments:
        if kind == "lit":
            pieces.append(str(payload))
            continue
        result, original = payload
        pieces.append(_segment_text(result, original))
    return "".join(pieces)


def _segment_text(result: Any, original: str) -> str:
    if result is UNRESOLVED or isinstance(result, (list, dict)):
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
    "cidrsubnet": lambda args: _cidrsubnet(args),
    "format": lambda args: _format(args),
    "length": lambda args: _length(args),
    "lower": lambda args: _string_case("lower", args),
    "upper": lambda args: _string_case("upper", args),
    "trimspace": lambda args: _string_case("trimspace", args),
    "concat": lambda args: _concat(args),
    "join": lambda args: _join(args),
    "element": lambda args: _element(args),
    "replace": lambda args: _replace(args),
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


def _string_case(name: str, args: list[Any]) -> Any:
    if len(args) != 1 or not isinstance(args[0], str):
        return UNRESOLVED
    if name == "lower":
        return args[0].lower()
    if name == "upper":
        return args[0].upper()
    return args[0].strip()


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
    return separator.join(str(item) for item in items)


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
    return str(args[0]).replace(str(args[1]), str(args[2]))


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


def _format(args: list[Any]) -> Any:
    if not args or not isinstance(args[0], str):
        return UNRESOLVED
    fmt = args[0].replace("%v", "%s")
    values = tuple(args[1:])
    try:
        if len(values) == 1:
            return fmt % values[0]
        return fmt % values
    except (TypeError, ValueError):
        return UNRESOLVED
