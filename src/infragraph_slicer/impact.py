"""Blast-radius analysis: who depends on an anchor, directly or transitively."""

from __future__ import annotations

import json
import sqlite3
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from infragraph_slicer import plan_ingest, store
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps
from infragraph_slicer.slicer import _Edge, _Node, resolve_anchor

BACKWARD_KINDS = frozenset({"REFERENCES", "DEPENDS_ON", "MODULE_OUTPUT"})
REPLACEMENT_SOURCE = "curated; confirm with a plan"


@dataclass(frozen=True)
class _RiskEntry:
    type: str
    attributes: list[str]
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_type": self.type,
            "attributes": list(self.attributes),
            "source": self.source,
        }


@dataclass(frozen=True)
class _Step:
    src: str
    dst: str
    attr: str
    file: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "attr": self.attr,
            "file": self.file,
            "line": self.line,
        }


@dataclass(frozen=True)
class _Reached:
    node: _Node
    depth: int
    witness: tuple[_Step, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.node.id,
            "kind": self.node.kind,
            "type": self.node.type,
            "name": self.node.name,
            "file": self.node.file,
            "start_line": self.node.start_line,
            "end_line": self.node.end_line,
            "depth": self.depth,
            "witness_path": [step.to_dict() for step in self.witness],
        }


def _load_force_new() -> tuple[str, dict[str, tuple[str, ...]]]:
    text = resources.files("infragraph_slicer.rules").joinpath(
        "force_new.json"
    ).read_text(encoding="utf-8")
    data: Any = json.loads(text)
    if not isinstance(data, dict):
        return REPLACEMENT_SOURCE, {}
    source = data.get("source", REPLACEMENT_SOURCE)
    raw_resources = data.get("resources", {})
    if not isinstance(raw_resources, dict):
        return str(source), {}
    table: dict[str, tuple[str, ...]] = {}
    for key, value in raw_resources.items():
        if isinstance(value, list):
            table[str(key)] = tuple(str(item) for item in value)
    return str(source), table


def replacement_risk(resource_type: str) -> _RiskEntry:
    source, table = _load_force_new()
    return _RiskEntry(
        type=resource_type,
        attributes=list(table.get(resource_type, ())),
        source=source,
    )


def _step_from_edge(edge: _Edge) -> _Step:
    return _Step(
        src=edge.src, dst=edge.dst, attr=edge.attr, file=edge.file, line=edge.line
    )


def _adjacency(
    edges: list[_Edge],
) -> tuple[dict[str, list[_Edge]], dict[str, list[_Edge]]]:
    incoming: dict[str, list[_Edge]] = {}
    module_input_out: dict[str, list[_Edge]] = {}
    for edge in edges:
        if edge.kind in BACKWARD_KINDS:
            incoming.setdefault(edge.dst, []).append(edge)
        if edge.kind == "MODULE_INPUT":
            module_input_out.setdefault(edge.src, []).append(edge)
    return incoming, module_input_out


def _neighbors(
    node_id: str,
    incoming: dict[str, list[_Edge]],
    module_input_out: dict[str, list[_Edge]],
) -> list[tuple[str, _Edge]]:
    found: list[tuple[str, _Edge]] = []
    for edge in incoming.get(node_id, []):
        found.append((edge.src, edge))
    for edge in module_input_out.get(node_id, []):
        found.append((edge.dst, edge))
    found.sort(
        key=lambda item: (
            item[0],
            item[1].kind,
            item[1].attr,
            item[1].file,
            item[1].line,
        )
    )
    return found


def _plan_replace(conn: sqlite3.Connection, anchor_id: str) -> bool:
    entry = store.load_plan_data(conn).get(anchor_id)
    if entry is None:
        return False
    return plan_ingest.is_replace_actions(entry["plan_actions"])


def _with_plan_replace(payload: dict[str, Any], replace: bool) -> dict[str, Any]:
    if replace:
        payload["plan_replace"] = True
    return payload


def _security_findings(
    conn: sqlite3.Connection,
    involved: set[str],
    owned_accounts: Iterable[str] | None = None,
    spec_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    result = evaluate(conn, spec_path, None, owned_accounts)
    out: list[dict[str, Any]] = []
    for finding in result.active_findings():
        path_ids = {hop.node for hop in finding.path}
        if finding.anchor in involved or path_ids & involved:
            out.append(finding.to_dict())
    return out


def impact(
    conn: sqlite3.Connection,
    anchor: str,
    max_depth: int = 3,
    max_nodes: int = 200,
    owned_accounts: Iterable[str] | None = None,
    spec_path: str | Path | None = None,
) -> dict[str, Any]:
    """Find nodes that depend on anchor via backwards dependency traversal."""
    anchor_id = resolve_anchor(conn, anchor)[0]
    nodes_by_id = {
        node.id: node
        for node in (_Node.from_row(row) for row in store.load_nodes(conn))
    }
    edges = [_Edge.from_row(row) for row in store.load_edges(conn)]
    incoming, module_input_out = _adjacency(edges)

    visited: set[str] = {anchor_id}
    reached: dict[str, _Reached] = {}
    truncated = False
    omitted = 0

    queue: deque[tuple[str, int, tuple[_Step, ...]]] = deque([(anchor_id, 0, ())])
    while queue:
        current, depth, path = queue.popleft()
        neighbors = _neighbors(current, incoming, module_input_out)
        if depth >= max_depth:
            if any(
                neighbor_id not in visited and neighbor_id in nodes_by_id
                for neighbor_id, _edge in neighbors
            ):
                truncated = True
            continue
        for neighbor_id, edge in neighbors:
            if neighbor_id in visited or neighbor_id not in nodes_by_id:
                continue
            visited.add(neighbor_id)
            if len(reached) >= max_nodes:
                truncated = True
                omitted += 1
                continue
            witness = (*path, _step_from_edge(edge))
            reached[neighbor_id] = _Reached(
                node=nodes_by_id[neighbor_id], depth=depth + 1, witness=witness
            )
            queue.append((neighbor_id, depth + 1, witness))

    anchor_node = nodes_by_id.get(anchor_id)
    anchor_type = anchor_node.type if anchor_node is not None else ""
    involved = {anchor_id, *reached}
    ordered = sorted(
        reached.values(), key=lambda item: (item.depth, item.node.id)
    )
    payload: dict[str, Any] = {
        "anchor": anchor_id,
        "anchor_type": anchor_type,
        "nodes": [item.to_dict() for item in ordered],
        "truncated": truncated,
        "counts": {
            "nodes": len(ordered),
            "omitted": omitted,
            "max_nodes": max_nodes,
            "max_depth": max_depth,
        },
        "replacement_risk": replacement_risk(anchor_type).to_dict(),
        "security_findings": _security_findings(
            conn, involved, owned_accounts, spec_path
        ),
    }
    return _with_plan_replace(payload, _plan_replace(conn, anchor_id))


def render_hybrid(payload: dict[str, Any]) -> str:
    lines: list[str] = []
    for node in payload["nodes"]:
        path = node["witness_path"]
        last = path[-1] if path else {"attr": "", "file": "", "line": 0}
        lines.append(
            f"{node['depth']}\t{safe_inline(node['id'])}\t"
            f"via {safe_inline(last['attr'])}\t"
            f"{safe_inline(last['file'])}:{last['line']}"
        )
    return "\n".join(lines) + ("\n" if lines else "")


def render_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# Impact",
        "",
        f"- anchor: `{safe_inline(payload['anchor'])}`",
        f"- nodes: {payload['counts']['nodes']}",
        f"- truncated: {str(payload['truncated']).lower()}",
        "",
        "## Impacted nodes",
        "",
    ]
    if not payload["nodes"]:
        lines.append("- none")
    for node in payload["nodes"]:
        lines.append(
            f"- `{safe_inline(node['id'])}` depth {node['depth']} "
            f"({safe_inline(node['file'])}:{node['start_line']})"
        )
        for edge in node["witness_path"]:
            lines.append(
                f"  - {safe_inline(edge['src'])} -> "
                f"{safe_inline(edge['dst'])} "
                f"({safe_inline(edge['attr'])}) "
                f"{safe_inline(edge['file'])}:{edge['line']}"
            )
    risk = payload["replacement_risk"]
    attributes = (
        ", ".join(safe_inline(item) for item in risk["attributes"])
        if risk["attributes"]
        else "none"
    )
    lines.extend(
        [
            "",
            "## Replacement risk",
            "",
            f"- source: {safe_inline(risk['source'])}",
            f"- resource_type: `{safe_inline(risk['resource_type'])}`",
            f"- attributes: {attributes}",
            "",
            "## Security findings",
            "",
        ]
    )
    if not payload["security_findings"]:
        lines.append("- none")
    for finding in payload["security_findings"]:
        lines.append(
            f"- {safe_inline(finding['rule_id'])} "
            f"[{safe_inline(finding['severity'])}] "
            f"`{safe_inline(finding['anchor'])}` — "
            f"{safe_inline(finding['title'])}"
        )
    return "\n".join(lines).rstrip() + "\n"


def render_impact(payload: dict[str, Any], fmt: str = "markdown") -> str:
    if fmt == "json":
        return safe_json_dumps(payload, indent=2, sort_keys=True) + "\n"
    if fmt == "markdown":
        return render_markdown(payload)
    if fmt == "hybrid":
        return render_hybrid(payload)
    raise ValueError(f"unsupported impact format: {fmt}")
