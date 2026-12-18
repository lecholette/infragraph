"""Diff two indexed snapshots: graph changes and security posture shifts."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from infragraph_slicer import access, netcheck, store
from infragraph_slicer.exposure import (
    SEVERITY_RANK,
    Finding,
    _Graph,
    evaluate,
)
from infragraph_slicer.netcheck import CLASS_ORDER, IngressRule
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps
from infragraph_slicer.slicer import _Edge, _Node

SUMMARY_LIMIT = 8
# Sync records a failed parse as files.parsed_ok = 0 and/or one of these diagnostics (tf, tfvars, terragrunt, cli).
PARSE_FAILURE_CODES = ("PARSE_ERROR", "TFVARS_PARSE_ERROR", "TG_PARSE_ERROR", "CLI_PARSE_ERROR")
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
    unknown_cidrs: tuple[str, ...] = ()
    unresolved_sg_rules: tuple[IngressRule, ...] = ()
    reach_growth: tuple[access.GrowthItem, ...] = ()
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
            "unknown_cidrs": list(self.unknown_cidrs),
            "unresolved_sg_rules": [
                rule.to_dict() for rule in self.unresolved_sg_rules
            ],
            "reach_growth": [item.to_dict() for item in self.reach_growth],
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
            "unresolved_sg_rules": self.unresolved_sg_rules,
            "reach_growth": self.reach_growth,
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
            unknown_cidrs=self.unknown_cidrs,
            unresolved_sg_rules=trimmed["unresolved_sg_rules"],
            reach_growth=trimmed["reach_growth"],
            omitted=omitted,
        )


class DeltaIncomplete(Exception):
    """A snapshot is incomplete (a file failed to parse), so a delta over it cannot be trusted."""

    def __init__(self, files: list[str]) -> None:
        self.files = files
        super().__init__("snapshot incomplete, files did not parse: " + ", ".join(files))


def _failed_files(conn: sqlite3.Connection) -> set[str]:
    marks = ",".join("?" for _ in PARSE_FAILURE_CODES)
    rows = conn.execute(
        "SELECT path FROM files WHERE parsed_ok = 0 "
        f"UNION SELECT file FROM diagnostics WHERE code IN ({marks})",
        PARSE_FAILURE_CODES,
    ).fetchall()
    return {str(row[0]) for row in rows}


def _files_with_nodes(conn: sqlite3.Connection, files: set[str]) -> set[str]:
    return {f for f in files if conn.execute("SELECT 1 FROM nodes WHERE file = ? LIMIT 1", (f,)).fetchone()}


def incomplete_files(base_conn: sqlite3.Connection, head_conn: sqlite3.Connection) -> list[str]:
    """Files whose parse failure makes the diff untrustworthy: any failure at head, or a base failure
    in a file that still has resources at head. A vanished file reads as resolved findings otherwise."""
    head_failed = _failed_files(head_conn)
    base_failed = _failed_files(base_conn)
    # A file that fails to parse with identical bytes on both sides contributes nothing to either graph,
    # so it cannot make the diff of everything else untrustworthy. An edited one still can.
    base_hash, head_hash = store.get_files(base_conn), store.get_files(head_conn)
    same = {f for f in head_failed & base_failed if f in base_hash and base_hash.get(f) == head_hash.get(f)}
    head_failed -= same
    base_failed -= same
    return sorted(head_failed | _files_with_nodes(head_conn, base_failed))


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
    ).active_findings():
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


def _port_key(
    rule: IngressRule,
) -> tuple[str, str, int | None, int | None]:
    return (rule.sg, rule.sg_instance, rule.from_port, rule.to_port)


def _unresolved_identity(rule: IngressRule) -> tuple[object, ...]:
    """An unresolved source is the same one only if its port AND what it could not resolve match."""
    return (_port_key(rule), rule.unresolved_attr, rule.unresolved_value)


def _port_classes(
    rules: list[IngressRule],
) -> dict[tuple[str, str, int | None, int | None], str]:
    groups: dict[tuple[str, str, int | None, int | None], list[str]] = {}
    for rule in rules:
        groups.setdefault(_port_key(rule), []).extend(rule.cidrs)
    out: dict[tuple[str, str, int | None, int | None], str] = {}
    for key, cidrs in groups.items():
        if netcheck.union_is_internet(cidrs):
            out[key] = "internet"
            continue
        classes = [netcheck.classify_cidr(cidr) for cidr in cidrs]
        if classes:
            out[key] = max(classes, key=lambda item: CLASS_ORDER[item])
    return out


def _rule_identity(
    rule: IngressRule,
) -> tuple[str, str, int | None, int | None, str, tuple[str, ...]]:
    return (
        rule.sg,
        rule.sg_instance,
        rule.from_port,
        rule.to_port,
        rule.protocol,
        tuple(sorted(rule.cidrs)),
    )


def _rule_is_public(rule: IngressRule) -> bool:
    if rule.cls in ("public", "internet"):
        return True
    return netcheck.union_is_internet(rule.cidrs)


def _ingress_widening(
    base_conn: sqlite3.Connection, head_conn: sqlite3.Connection
) -> tuple[bool, tuple[str, ...], tuple[IngressRule, ...]]:
    base_rules = netcheck.ingress_rules(_Graph(base_conn))
    head_rules = netcheck.ingress_rules(_Graph(head_conn))
    base_classes = _port_classes(base_rules)
    head_classes = _port_classes(head_rules)
    widening = False
    for key, head_class in head_classes.items():
        if head_class == "unknown":
            continue
        base_class = base_classes.get(key, "unknown")
        if CLASS_ORDER[head_class] > CLASS_ORDER[base_class]:
            widening = True
    base_ids = {_rule_identity(rule) for rule in base_rules}
    for rule in head_rules:
        if _rule_identity(rule) in base_ids:
            continue
        if _rule_is_public(rule):
            widening = True
    # A source that was resolved (or absent) at base and is unresolved at head is a possible widening:
    # unresolved never reads as safe, so it is listed and trips --fail-on widening.
    base_unresolved = {_unresolved_identity(rule) for rule in base_rules if rule.unresolved_attr}
    newly_unresolved = tuple(
        rule for rule in head_rules
        if rule.unresolved_attr and _unresolved_identity(rule) not in base_unresolved
    )
    if newly_unresolved:
        widening = True
    unknowns = {
        cidr
        for rule in head_rules
        for cidr in rule.cidrs
        if netcheck.classify_cidr(cidr) == "unknown"
    }
    unresolved = tuple(
        rule for rule in head_rules if not rule.sg_resolved or rule in newly_unresolved
    )
    return widening, tuple(sorted(unknowns)), unresolved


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
    broken = incomplete_files(base_conn, head_conn)
    if broken:
        raise DeltaIncomplete(broken)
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
    cidr_widening, unknown_cidrs, unresolved_sg_rules = _ingress_widening(
        base_conn, head_conn
    )
    accounts = {str(a).strip() for a in owned_accounts or () if str(a).strip()}
    growth = tuple(access.reach_growth(_Graph(base_conn, accounts), _Graph(head_conn, accounts)))
    report = DeltaReport(
        nodes_added=tuple(sorted(set(head_nodes) - set(base_nodes))),
        nodes_removed=tuple(sorted(set(base_nodes) - set(head_nodes))),
        nodes_changed=tuple(_node_changes(base_nodes, head_nodes)),
        edges_added=tuple(edges_added),
        edges_removed=tuple(edges_removed),
        findings_new=tuple(findings_new),
        findings_resolved=tuple(findings_resolved),
        findings_escalated=tuple(findings_escalated),
        widening=findings_widening or cidr_widening or any(item.widens for item in growth),
        unknown_cidrs=unknown_cidrs,
        unresolved_sg_rules=unresolved_sg_rules,
        reach_growth=growth,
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
        f"{safe_inline(item.attr)}: {safe_inline(repr(item.before))} -> "
        f"{safe_inline(repr(item.after))}"
        for item in change.changes
    )
    return f"- `{safe_inline(change.id)}` {parts}"


def _edge_line(edge: _Edge) -> str:
    return (
        f"- `{safe_inline(edge.src)}` -> `{safe_inline(edge.dst)}` "
        f"({safe_inline(edge.kind)} {safe_inline(edge.attr)}) "
        f"{safe_inline(edge.file)}:{edge.line}"
    )


def _finding_line(finding: Finding) -> str:
    return (
        f"- {safe_inline(finding.rule_id)} [{safe_inline(finding.severity)}] "
        f"`{safe_inline(finding.anchor)}` — {safe_inline(finding.title)}"
    )


def _escalated_line(item: _Escalated) -> str:
    return (
        f"- {safe_inline(item.after.rule_id)} "
        f"[{safe_inline(item.before.severity)} -> "
        f"{safe_inline(item.after.severity)}] "
        f"`{safe_inline(item.after.anchor)}` — "
        f"{safe_inline(item.after.title)}"
    )


def _unresolved_rule_line(rule: IngressRule) -> str:
    cidrs = ", ".join(safe_inline(cidr) for cidr in rule.cidrs)
    return (
        f"- `{safe_inline(rule.sg)}` {safe_inline(rule.source)} "
        f"{safe_inline(rule.file)}:{rule.line} "
        f"({safe_inline(rule.cls)}) {cidrs}"
    )


def _growth_line(item: access.GrowthItem) -> str:
    return (
        f"- [{safe_inline(item.tier)}] `{safe_inline(item.identity)}` "
        f"{safe_inline(item.what)}" + (" (possible)" if item.possible else "")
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
        [f"- `{safe_inline(node_id)}`" for node_id in report.nodes_added],
        omitted.get("nodes_added"),
    )
    lines += _section(
        "Nodes removed",
        [f"- `{safe_inline(node_id)}`" for node_id in report.nodes_removed],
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
    lines += _section(
        "Unresolved SG rules",
        [_unresolved_rule_line(rule) for rule in report.unresolved_sg_rules],
        omitted.get("unresolved_sg_rules"),
    )
    lines += _section(
        "Reach growth",
        [_growth_line(item) for item in report.reach_growth],
        omitted.get("reach_growth"),
    )
    return "\n".join(lines).rstrip() + "\n"


def render_delta(report: DeltaReport, fmt: str = "json") -> str:
    if fmt == "json":
        return safe_json_dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"
    if fmt == "markdown":
        return render_report_markdown(report)
    raise ValueError(f"unsupported delta format: {fmt}")
