"""Expression reference resolver for Terraform expressions."""

from __future__ import annotations

import re
from functools import lru_cache
from dataclasses import dataclass
from typing import Any

IGNORED_ROOTS = frozenset({"each", "count", "self", "path", "terraform"})

TYPE_WORDS = frozenset(
    {"string", "number", "bool", "any", "list", "map", "set", "object", "tuple"}
)

RESOURCE_PREFIXES = frozenset(
    {
        "aws",
        "google",
        "azurerm",
        "kubernetes",
        "helm",
        "null",
        "random",
        "tls",
        "local",
        "template",
        "time",
    }
)

REF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?:"
    r"data\.([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)"
    r"|(var|local|module|output)\.([A-Za-z_][A-Za-z0-9_]*)"
    r"|([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)"
    r")"
)

MODULE_OUTPUT_RE = re.compile(r"\.([A-Za-z_][A-Za-z0-9_]*)")
EACH_RE = re.compile(r"\beach\.")
COUNT_RE = re.compile(r"\bcount\.")
FOR_VARS_RE = re.compile(
    r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*([A-Za-z_][A-Za-z0-9_]*))?\s+in\b"
)


@dataclass(frozen=True)
class ExtractedRefs:
    refs: list[str]
    dynamic: bool
    uses_each: bool = False
    uses_count: bool = False


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _find_template_end(text: str, start: int) -> int:
    """Index of the closing brace for the template opened at `start`."""
    n = len(text)
    depth = 0
    j = start + 1
    in_quote = False
    while j < n:
        ch = text[j]
        if ch == '"' and text[j - 1] != "\\":
            in_quote = not in_quote
        elif not in_quote:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return j
        j += 1
    return n


def _classify_data(match: re.Match[str]) -> str | None:
    data_type, data_name = match.group(1), match.group(2)
    if data_type is None or data_name is None:
        return None
    return f"data.{data_type}.{data_name}"


def _classify_prefixed(match: re.Match[str], expr: str) -> str | None:
    root, ident = match.group(3), match.group(4)
    if root is None or ident is None:
        return None
    if root != "module":
        return f"{root}.{ident}"
    tail = MODULE_OUTPUT_RE.match(expr[match.end() :])
    if tail is None:
        return f"module.{ident}"
    return f"module.{ident}.{tail.group(1)}"


def _classify_resource(match: re.Match[str]) -> str | None:
    rtype, rname = match.group(5), match.group(6)
    if rtype is None or rname is None:
        return None
    if rtype in IGNORED_ROOTS or rtype in TYPE_WORDS:
        return None
    if "_" not in rtype and rtype not in RESOURCE_PREFIXES:
        return None
    return f"{rtype}.{rname}"


def _classify_match(match: re.Match[str], expr: str) -> str | None:
    if match.start() > 0:
        before = expr[match.start() - 1]
        if before.isalnum() or before in "._":
            return None
    after = expr[match.end() : match.end() + 1]
    if after.isalpha() or after == "_":
        return None
    return (
        _classify_data(match)
        or _classify_prefixed(match, expr)
        or _classify_resource(match)
    )


def _strip_literals(expr: str) -> str:
    """Drop string-literal text but keep the expressions interpolated inside it."""
    out: list[str] = []
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch != '"':
            out.append(ch)
            i += 1
            continue
        out.append('""')
        i += 1
        while i < n and expr[i] != '"':
            if expr[i] == "\\":
                i += 2
            elif expr.startswith("${", i) or expr.startswith("%{", i):
                end = _find_template_end(expr, i)
                out.append(" " + _strip_literals(expr[i + 2 : end]) + " ")
                i = end + 1
            else:
                i += 1
        i += 1
    return "".join(out)


def _extract_expr_text(expr: str, found: set[str], flags: list[bool]) -> None:
    expr = _strip_literals(expr)
    if EACH_RE.search(expr):
        flags[0] = True
    if COUNT_RE.search(expr):
        flags[1] = True
    for match in REF_RE.finditer(expr):
        ref = _classify_match(match, expr)
        if ref is not None:
            found.add(ref)


def _extract_text(text: str, found: set[str], flags: list[bool]) -> None:
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("${", i) or text.startswith("%{", i):
            end = _find_template_end(text, i)
            _extract_expr_text(text[i + 2 : end], found, flags)
            i = end + 1
        else:
            i += 1


@lru_cache(maxsize=1 << 17)
def _text_refs(text: str) -> tuple[frozenset[str], bool, bool]:
    """References and each/count flags of one string: pure in the text, and module bodies repeat it per stack."""
    found: set[str] = set()
    flags = [False, False]
    _extract_text(text, found, flags)
    return frozenset(found), flags[0], flags[1]


@lru_cache(maxsize=1 << 17)
def _for_vars(value: str) -> tuple[str, ...]:
    return tuple(g for match in FOR_VARS_RE.finditer(_strip_literals(value)) for g in match.groups() if g)


def _add_text(text: str, found: set[str], flags: list[bool]) -> None:
    refs, has_each, has_count = _text_refs(text)
    found |= refs
    flags[0] = flags[0] or has_each
    flags[1] = flags[1] or has_count


def _walk_value(value: Any, found: set[str], flags: list[bool]) -> None:
    if isinstance(value, str):
        _add_text(_strip_quotes(value), found, flags)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _walk_value(item, found, flags)
    elif isinstance(value, dict):
        for key, val in value.items():
            if isinstance(key, str):
                _add_text(_strip_quotes(key), found, flags)
            _walk_value(val, found, flags)


def _bound_names(value: Any, names: set[str]) -> None:
    """Names bound inside the value: for-expression variables and dynamic iterators."""
    if isinstance(value, str):
        names.update(_for_vars(value))
    elif isinstance(value, (list, tuple)):
        for item in value:
            _bound_names(item, names)
    elif isinstance(value, dict):
        for key, val in value.items():
            if key == "dynamic" and isinstance(val, list):
                for block in val:
                    for label, body in (block.items() if isinstance(block, dict) else ()):
                        names.add(_strip_quotes(str(label)))
                        iterator = body.get("iterator") if isinstance(body, dict) else None
                        if isinstance(iterator, str):
                            names.add(_strip_quotes(iterator).strip().removeprefix("${").removesuffix("}"))
            _bound_names(val, names)


def extract_refs_with_meta(expr: Any) -> ExtractedRefs:
    found: set[str] = set()
    flags = [False, False]
    _walk_value(expr, found, flags)
    bound: set[str] = set()
    _bound_names(expr, bound)
    refs = sorted(r for r in found if r.split(".", 1)[0] not in bound)
    return ExtractedRefs(refs, flags[0] or flags[1], flags[0], flags[1])


def extract_refs(expr: Any) -> list[str]:
    """Return deduplicated, sorted node references found in an expression."""
    return extract_refs_with_meta(expr).refs
