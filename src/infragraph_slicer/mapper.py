"""Render a compact map of the indexed infrastructure graph."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps

BYPASS_RESOURCE_LIMIT = 40
BYPASS_FILE_LIMIT = 15
TOP_N = 10


def _as_connection(db: sqlite3.Connection | str | Path) -> sqlite3.Connection:
    if isinstance(db, sqlite3.Connection):
        return db
    return store.connect(db)


def _resource_counts(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT type, COUNT(*) AS c FROM nodes WHERE kind = 'resource' "
        "GROUP BY type ORDER BY type"
    ).fetchall()
    return {str(r[0]): int(r[1]) for r in rows}


def _module_counts(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT module_path, COUNT(*) AS c FROM nodes WHERE kind = 'resource' "
        "GROUP BY module_path ORDER BY module_path"
    ).fetchall()
    return {str(r[0]) or "root": int(r[1]) for r in rows}


def _top_indegree(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT dst, COUNT(*) AS c FROM edges GROUP BY dst "
        "ORDER BY c DESC, dst ASC LIMIT ?",
        (TOP_N,),
    ).fetchall()
    return [{"id": str(r[0]), "in_degree": int(r[1])} for r in rows]


def _diagnostic_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT code, COUNT(*) AS c FROM (SELECT DISTINCT file, line, code, message "
        "FROM diagnostics) GROUP BY code ORDER BY code"
    ).fetchall()
    by_code = {str(r[0]): int(r[1]) for r in rows}
    return {"total": sum(by_code.values()), "by_code": by_code}


def _recommend(conn: sqlite3.Connection) -> dict[str, Any]:
    resource_count = int(
        conn.execute("SELECT COUNT(*) FROM nodes WHERE kind = 'resource'").fetchone()[0]
    )
    file_count = int(conn.execute("SELECT COUNT(*) FROM files").fetchone()[0])
    bypass = (
        resource_count < BYPASS_RESOURCE_LIMIT and file_count < BYPASS_FILE_LIMIT
    )
    if bypass:
        reason = (
            f"{resource_count} resources and {file_count} .tf files are below the "
            f"slicer thresholds ({BYPASS_RESOURCE_LIMIT} resources, "
            f"{BYPASS_FILE_LIMIT} files); reading the files directly is cheaper"
        )
    else:
        reason = (
            f"{resource_count} resources / {file_count} .tf files reach the slicer "
            f"thresholds ({BYPASS_RESOURCE_LIMIT} resources, {BYPASS_FILE_LIMIT} files); "
            "use bounded slices"
        )
    return {"bypass_slicer": bypass, "reason": reason}


def build_payload(conn: sqlite3.Connection) -> dict[str, Any]:
    return {
        "resource_counts": _resource_counts(conn),
        "modules": _module_counts(conn),
        "top_indegree": _top_indegree(conn),
        "diagnostics": _diagnostic_summary(conn),
        "recommend_workflow": _recommend(conn),
    }


def _markdown_section(title: str, lines: list[str]) -> list[str]:
    body = lines or ["- none"]
    return [f"## {title}", *body, ""]


def render_markdown(payload: dict[str, Any]) -> str:
    counts = payload["resource_counts"]
    modules = payload["modules"]
    top = payload["top_indegree"]
    diags = payload["diagnostics"]
    rec = payload["recommend_workflow"]
    lines = ["# Infrastructure map", ""]
    lines += _markdown_section(
        "Resources by type",
        [f"- {safe_inline(k)}: {v}" for k, v in counts.items()],
    )
    lines += _markdown_section(
        "Modules",
        [f"- {safe_inline(k)}: {v} resources" for k, v in modules.items()],
    )
    lines += _markdown_section(
        "Top nodes by in-degree",
        [f"- {safe_inline(item['id'])}: {item['in_degree']}" for item in top],
    )
    diag_lines = [
        f"- {safe_inline(k)}: {v}" for k, v in diags["by_code"].items()
    ]
    diag_lines.append(f"- total: {diags['total']}")
    lines += _markdown_section("Diagnostics", diag_lines)
    lines += _markdown_section(
        "Workflow recommendation",
        [
            f"- bypass_slicer: {str(rec['bypass_slicer']).lower()}",
            f"- reason: {safe_inline(rec['reason'])}",
        ],
    )
    return "\n".join(lines).rstrip() + "\n"


def _truncate(text: str, max_tokens: int | None) -> str:
    if max_tokens is None:
        return text
    budget_chars = max(0, max_tokens * 4)
    if len(text) <= budget_chars:
        return text
    lines = text.splitlines()
    kept: list[str] = []
    used = 0
    for line in lines:
        cost = len(line) + 1
        if used + cost > budget_chars - 24:
            break
        kept.append(line)
        used += cost
    omitted = len(lines) - len(kept)
    marker = f"... {omitted} more lines"
    if kept:
        return "\n".join([*kept, marker]) + "\n"
    return marker + "\n"


def _shrink_json(payload: dict[str, Any], max_tokens: int) -> str:
    """Valid JSON within the budget: drop trailing entries of the largest container until it fits."""
    budget = max(0, max_tokens * 4)
    work: dict[str, Any] = dict(payload)
    omitted: dict[str, int] = {}

    def render() -> str:
        body = dict(work)
        body["truncated"] = dict(omitted) if omitted else True
        return safe_json_dumps(body, indent=2, sort_keys=True)

    while len(render()) > budget:
        sized = [
            (key, len(value))
            for key, value in work.items()
            if isinstance(value, (list, dict)) and len(value) > 0
        ]
        if not sized:
            return safe_json_dumps({"truncated": True}, indent=2, sort_keys=True) + "\n"
        key = max(sized, key=lambda item: item[1])[0]
        value = work[key]
        keep = len(value) // 2
        omitted[key] = omitted.get(key, 0) + len(value) - keep
        work[key] = (
            value[:keep] if isinstance(value, list) else dict(list(value.items())[:keep])
        )
    return render() + "\n"


def render_map(
    db: sqlite3.Connection | str | Path,
    fmt: str = "markdown",
    max_tokens: int | None = None,
) -> str:
    conn = _as_connection(db)
    payload = build_payload(conn)
    if fmt == "json":
        rendered = safe_json_dumps(payload, indent=2, sort_keys=True)
        if max_tokens is not None and len(rendered) > max(0, max_tokens * 4):
            return _shrink_json(payload, max_tokens)
        return rendered
    elif fmt == "markdown":
        rendered = render_markdown(payload)
    else:
        raise ValueError(f"unsupported map format: {fmt}")
    return _truncate(rendered, max_tokens)
