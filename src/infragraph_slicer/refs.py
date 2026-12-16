"""Expression reference resolver for Terraform expressions."""

from __future__ import annotations

import re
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
DYNAMIC_RE = re.compile(r"\b(?:each|count)\.")


@dataclass(frozen=True)
class ExtractedRefs:
    refs: list[str]
    dynamic: bool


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


def _extract_expr_text(expr: str, found: set[str], dynamic_flag: list[bool]) -> None:
    if DYNAMIC_RE.search(expr):
        dynamic_flag[0] = True
    for match in REF_RE.finditer(expr):
        ref = _classify_match(match, expr)
        if ref is not None:
            found.add(ref)


def _extract_text(text: str, found: set[str], dynamic_flag: list[bool]) -> None:
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("${", i) or text.startswith("%{", i):
            end = _find_template_end(text, i)
            _extract_expr_text(text[i + 2 : end], found, dynamic_flag)
            i = end + 1
        else:
            i += 1


def _walk_value(value: Any, found: set[str], dynamic_flag: list[bool]) -> None:
    if isinstance(value, str):
        _extract_text(_strip_quotes(value), found, dynamic_flag)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _walk_value(item, found, dynamic_flag)
    elif isinstance(value, dict):
        for key, val in value.items():
            if isinstance(key, str):
                _extract_text(_strip_quotes(key), found, dynamic_flag)
            _walk_value(val, found, dynamic_flag)


def extract_refs_with_meta(expr: Any) -> ExtractedRefs:
    found: set[str] = set()
    dynamic_flag = [False]
    _walk_value(expr, found, dynamic_flag)
    return ExtractedRefs(refs=sorted(found), dynamic=dynamic_flag[0])


def extract_refs(expr: Any) -> list[str]:
    """Return deduplicated, sorted node references found in an expression."""
    return extract_refs_with_meta(expr).refs
