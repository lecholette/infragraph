"""Sanitize untrusted text before it enters rendered markdown, XML or JSON."""

from __future__ import annotations

import functools
import json
import re
import unicodedata
from typing import Any

MAX_INLINE = 300
_INVISIBLE_CATEGORIES = frozenset({"Cf", "Co", "Cs", "Cn", "Zl", "Zp"})
_INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xE0000, 0xE007F),
    (0xE0100, 0xE01EF),
)


@functools.lru_cache(maxsize=65536)
def _is_invisible(code: int) -> bool:
    if any(low <= code <= high for low, high in _INVISIBLE_RANGES):
        return True
    return unicodedata.category(chr(code)) in _INVISIBLE_CATEGORIES


def strip_invisible(value: str) -> str:
    if value.isascii() and value.isprintable():
        return value  # no printable ASCII character is in an invisible range or category
    return "".join(ch for ch in value if not _is_invisible(ord(ch)))


def safe_inline(value: Any, limit: int | None = None) -> str:
    text = str(value)
    parts: list[str] = []
    for ch in text:
        code = ord(ch)
        if code == 0x0A:
            parts.append("\\n")
        elif code == 0x0D:
            parts.append("\\r")
        elif code == 0x09:
            parts.append("\\t")
        elif code < 0x20 or 0x7F <= code <= 0x9F:
            parts.append(f"\\x{code:02x}")
        elif _is_invisible(code):
            parts.append(f"\\u{{{code:04X}}}")
        elif ch == "`":
            parts.append("'")
        else:
            parts.append(ch)
    rendered = "".join(parts)
    cap = MAX_INLINE if limit is None else limit
    if len(rendered) > cap:
        extra = len(rendered) - cap
        rendered = rendered[:cap] + f"…(+{extra} chars)"
    return rendered


def code_fence(text: str) -> str:
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def fenced_source(text: str) -> tuple[str, str]:
    cleaned = strip_invisible(text)
    return code_fence(cleaned), cleaned


def _clean_json(value: Any) -> Any:
    if isinstance(value, str):
        return strip_invisible(value)
    if isinstance(value, list):
        return [_clean_json(item) for item in value]
    if isinstance(value, tuple):
        return [_clean_json(item) for item in value]
    if isinstance(value, dict):
        return {
            (strip_invisible(key) if isinstance(key, str) else key): _clean_json(item)
            for key, item in value.items()
        }
    return value


_PRETTY = False  # set once by the CLI's global --pretty flag


def set_pretty(value: bool) -> None:
    global _PRETTY
    _PRETTY = value


def safe_json_dumps(payload: Any, **kwargs: Any) -> str:
    """JSON text: minified unless --pretty; call sites keep writing indent=2 for the pretty form."""
    if not _PRETTY:
        kwargs.pop("indent", None)
        kwargs.setdefault("separators", (",", ":"))
    return json.dumps(_clean_json(payload), **kwargs)
