"""Sanitize untrusted text before it enters rendered markdown, XML or JSON."""

from __future__ import annotations

import json
import re
from typing import Any

MAX_INLINE = 300
_INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
    (0xFEFF, 0xFEFF),
)


def _is_invisible(code: int) -> bool:
    return any(low <= code <= high for low, high in _INVISIBLE_RANGES)


def strip_invisible(value: str) -> str:
    return "".join(ch for ch in value if not _is_invisible(ord(ch)))


def safe_inline(value: Any) -> str:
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
    if len(rendered) > MAX_INLINE:
        extra = len(rendered) - MAX_INLINE
        rendered = rendered[:MAX_INLINE] + f"…(+{extra} chars)"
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


def safe_json_dumps(payload: Any, **kwargs: Any) -> str:
    return json.dumps(_clean_json(payload), **kwargs)
