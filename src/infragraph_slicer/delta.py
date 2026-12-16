"""Diff two indexed snapshots: graph changes and security posture shifts."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.exposure import (
    PUBLIC_CIDRS,
    SEVERITY_RANK,
    Finding,
    evaluate,
)
from infragraph_slicer.slicer import _Edge, _Node

SUMMARY_LIMIT = 8
SG_CIDR_TYPES = frozenset(
    {
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
    }
)
MEDIUM_RANK = SEVERITY_RANK["medium"]


@dataclass(frozen=True)
class _AttrChange:
    attr: str
    before: Any
    after: Any

    def to_dict(self) -> dict[str, Any]:
        return {"attr": self.attr, "before": self.before, "after": self.after}


@dataclass(frozen=True)
class _NodeChange:
    id: str
    changes: tuple[_AttrChange, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "changes": [change.to_dict() for change in self.changes],
        }


@dataclass(frozen=True)
class _Escalated:
    before: Finding
    after: Finding

    def to_dict(self) -> dict[str, Any]:
        payload = self.after.to_dict()
        payload["previous_severity"] = self.before.severity
        return payload


@dataclass(frozen=True)
class DeltaReport:
    nodes_added: tuple[str, ...] = ()
    nodes_removed: tuple[str, ...] = ()
    nodes_changed: tuple[_NodeChange, ...] = ()
    edges_added: tuple[_Edge, ...] = ()
    edges_removed: tuple[_Edge, ...] = ()
    findings_new: tuple[Finding, ...] = ()
    findings_resolved: tuple[Finding, ...] = ()
    findings_escalated: tuple[_Escalated, ...] = ()
    widening: bool = False
    omitted: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes_added": list(self.nodes_added),
            "nodes_removed": list(self.nodes_removed),
            "nodes_changed": [change.to_dict() for change in self.nodes_changed],
            "edges_added": [_edge_dict(edge) for edge in self.edges_added],
            "edges_removed": [_edge_dict(edge) for edge in self.edges_removed],
            "findings_new": [f.to_dict() for f in self.findings_new],
            "findings_resolved": [f.to_dict() for f in self.findings_resolved],
            "findings_escalated": [
                item.to_dict() for item in self.findings_escalated
            ],
            "widening": self.widening,
            "omitted": dict(self.omitted),
        }

    def bounded(self, full: bool) -> "DeltaReport":
        if full:
            return self
        lists: dict[str, tuple[Any, ...]] = {
            "nodes_added": self.nodes_added,
            "nodes_removed": self.nodes_removed,
            "nodes_changed": self.nodes_changed,
            "edges_added": self.edges_added,
            "edges_removed": self.edges_removed,
            "findings_new": self.findings_new,
            "findings_resolved": self.findings_resolved,
            "findings_escalated": self.findings_escalated,
        }
        omitted: dict[str, int] = {}
        trimmed: dict[str, tuple[Any, ...]] = {}
        for key, items in lists.items():
            if len(items) > SUMMARY_LIMIT:
                omitted[key] = len(items) - SUMMARY_LIMIT
                trimmed[key] = items[:SUMMARY_LIMIT]
            else:
                trimmed[key] = items
        return DeltaReport(
            nodes_added=trimmed["nodes_added"],
            nodes_removed=trimmed["nodes_removed"],
            nodes_changed=trimmed["nodes_changed"],
            edges_added=trimmed["edges_added"],
            edges_removed=trimmed["edges_removed"],
            findings_new=trimmed["findings_new"],
            findings_resolved=trimmed["findings_resolved"],
            findings_escalated=trimmed["findings_escalated"],
            widening=self.widening,
            omitted=omitted,
        )


def _node_map(conn: sqlite3.Connection) -> dict[str, _Node]:
    return {
        node.id: node
        for node in (_Node.from_row(row) for row in store.load_nodes(conn))
    }


def _edge_map(conn: sqlite3.Connection) -> dict[tuple[str, str, str, str], _Edge]:
    out: dict[tuple[str, str, str, str], _Edge] = {}
    for edge in (_Edge.from_row(row) for row in store.load_edges(conn)):
        key = (edge.src, edge.dst, edge.kind, edge.attr)
        out.setdefault(key, edge)
    return out


def _node_changes(
    base_nodes: dict[str, _Node], head_nodes: dict[str, _Node]
) -> list[_NodeChange]:
    changes: list[_NodeChange] = []
    for node_id in sorted(set(base_nodes) & set(head_nodes)):
        before = base_nodes[node_id].attrs
        after = head_nodes[node_id].attrs
        diffs: list[_AttrChange] = []
        for key in sorted(set(before) | set(after)):
            if (key in before) != (key in after) or before.get(key) != after.get(key):
                diffs.append(
                    _AttrChange(attr=key, before=before.get(key), after=after.get(key))
                )
        if diffs:
            changes.append(_NodeChange(id=node_id, changes=tuple(diffs)))
    return changes


def _edge_dict(edge: _Edge) -> dict[str, Any]:
    return {
        "src": edge.src,
        "dst": edge.dst,
        "kind": edge.kind,
        "attr": edge.attr,
        "file": edge.file,
        "line": edge.line,
    }


def _edge_diff(
    base_edges: dict[tuple[str, str, str, str], _Edge],
    head_edges: dict[tuple[str, str, str, str], _Edge],
) -> tuple[list[_Edge], list[_Edge]]:
    base_keys = set(base_edges)
    head_keys = set(head_edges)
    added = [head_edges[key] for key in sorted(head_keys - base_keys)]
    removed = [base_edges[key] for key in sorted(base_keys - head_keys)]
    return added, removed


def _finding_map(
    conn: sqlite3.Connection,
    owned_accounts: Iterable[str] | None = None,
    spec_path: str | Path | None = None,
) -> dict[tuple[str, str], Finding]:
    out: dict[tuple[str, str], Finding] = {}
    for finding in evaluate(
        conn, spec_path, None, owned_accounts
    ).findings:
        out.setdefault((finding.rule_id, finding.anchor), finding)
    return out


def _findings_diff(
    base_findings: dict[tuple[str, str], Finding],
    head_findings: dict[tuple[str, str], Finding],
) -> tuple[list[Finding], list[Finding], list[_Escalated]]:
    base_keys = set(base_findings)
    head_keys = set(head_findings)
    new = [head_findings[key] for key in sorted(head_keys - base_keys)]
    resolved = [base_findings[key] for key in sorted(base_keys - head_keys)]
    escalated: list[_Escalated] = []
    for key in sorted(base_keys & head_keys):
        before = base_findings[key]
        after = head_findings[key]
        if SEVERITY_RANK[after.severity] > SEVERITY_RANK[before.severity]:
            escalated.append(_Escalated(before=before, after=after))
    return new, resolved, escalated


def _as_dicts(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        out: list[dict[str, Any]] = []
        for item in value:
            out.extend(_as_dicts(item))
        return out
    return []


def _cidr_strings(value: Any) -> set[str]:
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        out: set[str] = set()
        for item in value:
            out |= _cidr_strings(item)
        return out
    return set()


def _scan_rule_cidrs(container: dict[str, Any]) -> set[str]:
    cidrs: set[str] = set()
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        if key in container:
            cidrs |= _cidr_strings(container[key])
    return cidrs


def _node_cidrs(node: _Node) -> set[str]:
    if node.type == "aws_security_group_rule":
        rule_type = node.attrs.get("type")
        if rule_type is not None and str(rule_type) != "ingress":
            return set()
    cidrs = _scan_rule_cidrs(node.attrs)
    for block in _as_dicts(node.attrs.get("ingress")):
        cidrs |= _scan_rule_cidrs(block)
    return cidrs


def _sg_cidrs(conn: sqlite3.Connection) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for node in _node_map(conn).values():
        if node.kind != "resource" or node.type not in SG_CIDR_TYPES:
            continue
        out[node.id] = _node_cidrs(node)
    return out


def _cidr_widening(
    base_conn: sqlite3.Connection, head_conn: sqlite3.Connection
) -> bool:
    base_cidrs = _sg_cidrs(base_conn)
    head_cidrs = _sg_cidrs(head_conn)
    for node_id, cidrs in head_cidrs.items():
        new_cidrs = cidrs - base_cidrs.get(node_id, set())
        if new_cidrs & PUBLIC_CIDRS:
            return True
    return False


def _at_least_medium(findings: list[Finding]) -> bool:
    return any(SEVERITY_RANK[finding.severity] >= MEDIUM_RANK for finding in findings)


def compute_delta(
    base_conn: sqlite3.Connection,
    head_conn: sqlite3.Connection,
    full: bool = False,
    owned_accounts: Iterable[str] | None = None,
    spec_path: str | Path | None = None,
) -> DeltaReport:
    """Diff two snapshots for graph changes and security posture shifts."""
    base_nodes = _node_map(base_conn)
    head_nodes = _node_map(head_conn)
    base_edges = _edge_map(base_conn)
    head_edges = _edge_map(head_conn)
    base_findings = _finding_map(base_conn, owned_accounts, spec_path)
    head_findings = _finding_map(head_conn, owned_accounts, spec_path)

    edges_added, edges_removed = _edge_diff(base_edges, head_edges)
    findings_new, findings_resolved, findings_escalated = _findings_diff(
        base_findings, head_findings
    )
    escalated_after = [item.after for item in findings_escalated]
    findings_widening = _at_least_medium(findings_new) or _at_least_medium(
        escalated_after
    )
    report = DeltaReport(
        nodes_added=tuple(sorted(set(head_nodes) - set(base_nodes))),
        nodes_removed=tuple(sorted(set(base_nodes) - set(head_nodes))),
        nodes_changed=tuple(_node_changes(base_nodes, head_nodes)),
        edges_added=tuple(edges_added),
        edges_removed=tuple(edges_removed),
        findings_new=tuple(findings_new),
        findings_resolved=tuple(findings_resolved),
        findings_escalated=tuple(findings_escalated),
        widening=findings_widening or _cidr_widening(base_conn, head_conn),
    )
    return report.bounded(full)


def delta(
    base_conn: sqlite3.Connection,
    head_conn: sqlite3.Connection,
    full: bool = False,
    owned_accounts: Iterable[str] | None = None,
    spec_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return the delta payload as a JSON-serializable dict."""
    return compute_delta(
        base_conn,
        head_conn,
        full=full,
        owned_accounts=owned_accounts,
        spec_path=spec_path,
    ).to_dict()


def _node_change_line(change: _NodeChange) -> str:
    parts = ", ".join(
        f"{item.attr}: {item.before!r} -> {item.after!r}" for item in change.changes
    )
    return f"- `{change.id}` {parts}"


def _edge_line(edge: _Edge) -> str:
    return (
        f"- `{edge.src}` -> `{edge.dst}` "
        f"({edge.kind} {edge.attr}) {edge.file}:{edge.line}"
    )


def _finding_line(finding: Finding) -> str:
    return (
        f"- {finding.rule_id} [{finding.severity}] "
        f"`{finding.anchor}` — {finding.title}"
    )


def _escalated_line(item: _Escalated) -> str:
    return (
        f"- {item.after.rule_id} [{item.before.severity} -> {item.after.severity}] "
        f"`{item.after.anchor}` — {item.after.title}"
    )


def _section(title: str, lines: list[str], omitted: int | None) -> list[str]:
    out = ["", f"## {title}", ""]
    out.extend(lines or ["- none"])
    if omitted:
        out.append(f"- ... {omitted} more omitted")
    return out


def render_report_markdown(report: DeltaReport) -> str:
    lines = ["# Delta", "", f"- widening: {str(report.widening).lower()}"]
    omitted = report.omitted
    lines += _section(
        "Nodes added",
        [f"- `{node_id}`" for node_id in report.nodes_added],
        omitted.get("nodes_added"),
    )
    lines += _section(
        "Nodes removed",
        [f"- `{node_id}`" for node_id in report.nodes_removed],
        omitted.get("nodes_removed"),
    )
    lines += _section(
        "Nodes changed",
        [_node_change_line(change) for change in report.nodes_changed],
        omitted.get("nodes_changed"),
    )
    lines += _section(
        "Edges added",
        [_edge_line(edge) for edge in report.edges_added],
        omitted.get("edges_added"),
    )
    lines += _section(
        "Edges removed",
        [_edge_line(edge) for edge in report.edges_removed],
        omitted.get("edges_removed"),
    )
    lines += _section(
        "Findings new",
        [_finding_line(finding) for finding in report.findings_new],
        omitted.get("findings_new"),
    )
    lines += _section(
        "Findings resolved",
        [_finding_line(finding) for finding in report.findings_resolved],
        omitted.get("findings_resolved"),
    )
    lines += _section(
        "Findings escalated",
        [_escalated_line(item) for item in report.findings_escalated],
        omitted.get("findings_escalated"),
    )
    return "\n".join(lines).rstrip() + "\n"


def render_delta(report: DeltaReport, fmt: str = "json") -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"
    if fmt == "markdown":
        return render_report_markdown(report)
    raise ValueError(f"unsupported delta format: {fmt}")
