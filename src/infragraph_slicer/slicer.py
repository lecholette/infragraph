"""Bounded, cited slices of the infrastructure graph."""

from __future__ import annotations

import difflib
import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from infragraph_slicer import confine, iam, store, values
from infragraph_slicer.refs import extract_refs
from infragraph_slicer.safe_text import (
    fenced_source,
    safe_inline,
    safe_json_dumps,
    strip_invisible,
)
from infragraph_slicer.tf_extractor import REDACTED, SENSITIVE_KEY_RE

UNRESOLVED_CODES = ("UNRESOLVED_REF", "DYNAMIC_REF")
INCOMING_BODY_KINDS = ("output", "variable")
INCOMING_MAX_LINES = 15

_ASSIGN_RE = re.compile(
    r'^(\s*)((?:[A-Za-z_][A-Za-z0-9_.-]*)|(?:"[^"]*"))(\s*=\s*)(.*)$'
)


class AnchorError(Exception):
    """Raised when an anchor does not match any node."""

    def __init__(self, anchor: str, suggestions: list[str] | None = None) -> None:
        self.anchor = anchor
        self.suggestions = suggestions or []
        message = f"unknown anchor: {anchor}"
        if self.suggestions:
            message += " (did you mean: " + ", ".join(self.suggestions) + ")"
        super().__init__(message)


class BudgetOverflow(Exception):
    """Raised when the required targets alone exceed the token budget."""

    def __init__(self, needed: int, max_tokens: int) -> None:
        self.needed = needed
        self.max_tokens = max_tokens
        super().__init__(f"targets need ~{needed} tokens but budget is {max_tokens}")


@dataclass(frozen=True)
class _Node:
    id: str
    kind: str
    type: str
    name: str
    module_path: str
    file: str
    start_line: int
    end_line: int
    attrs: dict[str, Any]

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "_Node":
        raw = row.get("attrs_json", "{}")
        try:
            parsed: Any = json.loads(str(raw or "{}"))
        except (ValueError, TypeError):
            parsed = {}
        return cls(
            id=str(row["id"]),
            kind=str(row["kind"]),
            type=str(row["type"]),
            name=str(row["name"]),
            module_path=str(row["module_path"]),
            file=str(row["file"]),
            start_line=int(row["start_line"]),
            end_line=int(row["end_line"]),
            attrs=parsed if isinstance(parsed, dict) else {},
        )


@dataclass(frozen=True)
class _Edge:
    src: str
    dst: str
    kind: str
    attr: str
    file: str
    line: int

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "_Edge":
        return cls(
            src=str(row["src"]),
            dst=str(row["dst"]),
            kind=str(row["kind"]),
            attr=str(row["attr"]),
            file=str(row["file"]),
            line=int(row["line"]),
        )


@dataclass(frozen=True)
class _Diag:
    file: str
    line: int
    code: str
    message: str

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "_Diag":
        return cls(
            file=str(row["file"]),
            line=int(row["line"]),
            code=str(row["code"]),
            message=str(row["message"]),
        )


@dataclass
class SliceNode:
    id: str
    kind: str
    type: str
    name: str
    file: str
    start_line: int
    end_line: int
    source: str
    role: str = "target"
    instances: list[str] | str | None = None


@dataclass
class SliceRef:
    id: str
    file: str
    line: int
    attr: str
    edge_kind: str
    node_file: str
    node_start: int
    node_end: int
    source: str | None
    included: bool
    instances: list[str] | str | None = None


@dataclass
class TargetSlice:
    node: SliceNode
    uses: list[SliceRef] = field(default_factory=list)
    used_by: list[SliceRef] = field(default_factory=list)


@dataclass(frozen=True)
class _DiagEntry:
    id: str
    file: str
    line: int
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "file": self.file,
            "line": self.line,
            "code": self.code,
            "message": self.message,
        }


@dataclass(frozen=True)
class Coverage:
    frontier: tuple[str, ...] = ()
    unresolved: tuple[_DiagEntry, ...] = ()
    remote_modules: tuple[_DiagEntry, ...] = ()
    dropped: tuple[str, ...] = ()
    next_anchors: tuple[str, ...] = ()

    def is_empty(self) -> bool:
        return not (
            self.frontier
            or self.unresolved
            or self.remote_modules
            or self.dropped
            or self.next_anchors
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.frontier:
            out["frontier"] = list(self.frontier)
        if self.unresolved:
            out["unresolved"] = [entry.to_dict() for entry in self.unresolved]
        if self.remote_modules:
            out["remote_modules"] = [entry.to_dict() for entry in self.remote_modules]
        if self.dropped:
            out["budget"] = {"dropped": list(self.dropped)}
        if self.next_anchors:
            out["next"] = list(self.next_anchors)
        return out


@dataclass
class SliceResult:
    anchors: list[str]
    targets: list[TargetSlice]
    coverage: Coverage = field(default_factory=Coverage)
    depth: int = 1
    max_tokens: int = 8000
    iam_statements: list[dict[str, Any]] = field(default_factory=list)


def token_cost(text: str) -> int:
    return (len(text) + 3) // 4


def _load_node_records(conn: sqlite3.Connection) -> list[_Node]:
    return [_Node.from_row(row) for row in store.load_nodes(conn)]


def _node_map(conn: sqlite3.Connection) -> dict[str, _Node]:
    return {node.id: node for node in _load_node_records(conn)}


def _normalize_path(path: str) -> str:
    p = path.replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    return p


def _file_matches(node_file: str, anchor_path: str) -> bool:
    norm = _normalize_path(anchor_path)
    if node_file == norm:
        return True
    return norm.startswith("/") and norm.endswith("/" + node_file)


def _suggest(query: str, ids: list[str]) -> list[str]:
    return difflib.get_close_matches(query, ids, n=3, cutoff=0.5)


def _innermost(file_nodes: list[_Node], line: int) -> _Node | None:
    covering = [n for n in file_nodes if n.start_line <= line <= n.end_line]
    if not covering:
        return None
    return min(covering, key=lambda n: (n.end_line - n.start_line, -n.start_line))


def _resolve_file_anchor(
    anchor: str, path: str, spec: str, nodes: list[_Node], ids: list[str]
) -> list[str]:
    file_nodes = [n for n in nodes if _file_matches(n.file, path)]
    if spec.isdigit():
        best = _innermost(file_nodes, int(spec))
        if best is not None:
            return [best.id]
        raise AnchorError(anchor, _suggest(anchor, ids))
    matches = [n for n in file_nodes if n.id == spec]
    if matches:
        return [matches[0].id]
    raise AnchorError(anchor, _suggest(spec, ids))


def resolve_anchor(conn: sqlite3.Connection, anchor: str) -> list[str]:
    """Resolve an anchor (node id, file:id or file:line) to node ids."""
    nodes = _load_node_records(conn)
    ids = sorted(node.id for node in nodes)
    if anchor in ids:
        return [anchor]
    if ":" in anchor:
        path, spec = anchor.rsplit(":", 1)
        return _resolve_file_anchor(anchor, path, spec, nodes, ids)
    raise AnchorError(anchor, _suggest(anchor, ids))


def _sensitive_var_names(nodes: list[_Node]) -> set[str]:
    return {
        node.name
        for node in nodes
        if node.kind == "variable" and node.attrs.get("sensitive") is True
    }


_SENSITIVE_CALL_RE = re.compile(r"(?<![A-Za-z0-9_])sensitive\s*\(")


def _redact_line(
    line: str,
    force_keys: frozenset[str],
    sensitive_ref_re: re.Pattern[str] | None,
) -> str:
    match = _ASSIGN_RE.match(line)
    if not match:
        return line
    indent, key, sep, rhs = match.groups()
    key_plain = key[1:-1] if key.startswith('"') and key.endswith('"') else key
    ref_hit = sensitive_ref_re is not None and bool(sensitive_ref_re.search(rhs))
    if (
        SENSITIVE_KEY_RE.search(key_plain)
        or key_plain in force_keys
        or ref_hit
        or _SENSITIVE_CALL_RE.search(rhs)
    ):
        return f'{indent}{key}{sep}"{REDACTED}"'
    return line


def _redact_text(
    text: str,
    force_keys: frozenset[str],
    sensitive_ref_re: re.Pattern[str] | None,
) -> str:
    return "\n".join(
        _redact_line(line, force_keys, sensitive_ref_re) for line in text.splitlines()
    )


def _sensitive_ref_re(names: set[str]) -> re.Pattern[str] | None:
    if not names:
        return None
    alternatives = "|".join(re.escape(name) for name in sorted(names))
    return re.compile(
        r"(?:\bvar\.|\bmodule\.[A-Za-z0-9_]+\.var\.)(?:" + alternatives + r")\b"
    )


def _read_file_lines(root: Path, cache: dict[str, list[str]], rel: str) -> list[str]:
    if rel not in cache:
        text = confine.read_text_confined(root / rel)
        cache[rel] = text.splitlines() if text is not None else []
    return cache[rel]


def _cli_source(node: _Node) -> str:
    service = str(node.attrs.get("service", ""))
    operation = str(node.attrs.get("operation", ""))
    raw_args = node.attrs.get("args", [])
    args = [str(item) for item in raw_args] if isinstance(raw_args, list) else []
    return " ".join(["aws", service, operation, *args]).strip()


def _read_block(
    root: Path,
    cache: dict[str, list[str]],
    node: _Node,
    sensitive_ref: re.Pattern[str] | None,
    sensitive_ids: frozenset[str] = frozenset(),
) -> str:
    if node.kind == "cli_call":
        return _cli_source(node)
    lines = _read_file_lines(root, cache, node.file)
    start = max(1, node.start_line)
    text = "\n".join(lines[start - 1 : node.end_line])
    sensitive_var = node.kind == "variable" and node.attrs.get("sensitive") is True
    force_keys = frozenset({"default"}) if sensitive_var else frozenset()
    if node.kind == "module":  # inputs bound to a sensitive child variable
        force_keys = frozenset(
            key for key in node.attrs if f"{node.id}.var.{key}" in sensitive_ids
        )
    # whatever was redacted at sync (for_each feeding a sensitive input, a sensitive output's value)
    force_keys |= frozenset(
        key for key, value in node.attrs.items() if isinstance(value, str) and value.startswith("<redacted>")
    )
    return _redact_text(text, force_keys, sensitive_ref)


def _resolve_anchors(conn: sqlite3.Connection, anchors: list[str]) -> list[str]:
    resolved: list[str] = []
    for anchor in anchors:
        for node_id in resolve_anchor(conn, anchor):
            if node_id not in resolved:
                resolved.append(node_id)
    return resolved


def _build_adjacency(edges: list[_Edge]) -> tuple[
    dict[str, list[_Edge]], dict[str, list[_Edge]]
]:
    edges.sort(key=lambda e: (e.src, e.dst, e.kind, e.attr, e.line))
    out_adj: dict[str, list[_Edge]] = {}
    in_adj: dict[str, list[_Edge]] = {}
    for edge in edges:
        out_adj.setdefault(edge.src, []).append(edge)
        in_adj.setdefault(edge.dst, []).append(edge)
    return out_adj, in_adj


class _SliceBuilder:
    def __init__(
        self,
        conn: sqlite3.Connection,
        root_path: Path,
        resolved: list[str],
        max_tokens: int,
    ) -> None:
        self.node_map = _node_map(conn)
        self.root_path = root_path
        self.resolved = resolved
        sensitive_ref = _sensitive_ref_re(_sensitive_var_names(list(self.node_map.values())))
        self.file_cache: dict[str, list[str]] = {}
        self.source_cache: dict[str, str] = {}
        self.sensitive_ref = sensitive_ref
        self.sensitive_ids = frozenset(
            n.id for n in self.node_map.values()
            if n.kind == "variable" and n.attrs.get("sensitive") is True
        )
        self.max_tokens = max_tokens
        self.remaining = max_tokens
        self.targets: list[TargetSlice] = []
        self.included_ids: set[str] = set(resolved)
        self.dropped: list[str] = []
        self.dropped_set: set[str] = set()
        self.seen_refs: set[tuple[int, str, bool, str, str, int]] = set()
        self._records: dict[str, store.NodeRecord] | None = None
        self._resolver: values.ValueResolver | None = None
        self._instances: dict[str, list[str] | str | None] = {}
        edges = [_Edge.from_row(row) for row in store.load_edges(conn)]
        self.out_adj, self.in_adj = _build_adjacency(edges)

    def source_for(self, node_id: str) -> str:
        if node_id not in self.source_cache:
            self.source_cache[node_id] = _read_block(
                self.root_path,
                self.file_cache,
                self.node_map[node_id],
                self.sensitive_ref,
                self.sensitive_ids,
            )
        return self.source_cache[node_id]

    def init_targets(self) -> None:
        target_sources = {node_id: self.source_for(node_id) for node_id in self.resolved}
        required = sum(token_cost(text) for text in target_sources.values())
        if required > self.max_tokens:
            raise BudgetOverflow(required, self.max_tokens)
        self.remaining = self.max_tokens - required
        for node_id in self.resolved:
            node = self.node_map[node_id]
            self.targets.append(
                TargetSlice(
                    SliceNode(
                        id=node_id,
                        kind=node.kind,
                        type=node.type,
                        name=node.name,
                        file=node.file,
                        start_line=node.start_line,
                        end_line=node.end_line,
                        source=target_sources[node_id],
                    )
                )
            )

    def _ref_base(self, edge: _Edge, neighbor: _Node) -> dict[str, Any]:
        return dict(
            id=neighbor.id,
            file=edge.file,
            line=edge.line,
            attr=edge.attr,
            edge_kind=edge.kind,
            node_file=neighbor.file,
            node_start=neighbor.start_line,
            node_end=neighbor.end_line,
        )

    def _neighbor_body(self, neighbor: _Node, use: bool) -> str | None:
        if use:
            return self.source_for(neighbor.id)
        span = neighbor.end_line - neighbor.start_line + 1
        if neighbor.kind in INCOMING_BODY_KINDS and span <= INCOMING_MAX_LINES:
            return self.source_for(neighbor.id)
        return None

    def _include(
        self, neighbor: _Node, use: bool
    ) -> tuple[bool, str | None, bool]:
        """Return (newly_included, source, included)."""
        body = self._neighbor_body(neighbor, use)
        cost = token_cost(body) if body is not None else 0
        if cost <= self.remaining:
            self.remaining -= cost
            self.included_ids.add(neighbor.id)
            return True, body, True
        if neighbor.id not in self.dropped_set:
            self.dropped_set.add(neighbor.id)
            self.dropped.append(neighbor.id)
        return False, None, False

    def add_ref(
        self, target_idx: int, edge: _Edge, neighbor_id: str, use: bool
    ) -> bool:
        neighbor = self.node_map.get(neighbor_id)
        if neighbor is None:
            return False
        dedupe = (target_idx, neighbor_id, use, edge.attr, edge.file, edge.line)
        if dedupe in self.seen_refs:
            return False
        self.seen_refs.add(dedupe)
        refs = self.targets[target_idx].uses if use else self.targets[target_idx].used_by
        base = self._ref_base(edge, neighbor)
        if neighbor_id in self.included_ids:
            refs.append(SliceRef(source=None, included=True, **base))
            return False
        newly, body, included = self._include(neighbor, use)
        refs.append(SliceRef(source=body, included=included, **base))
        return newly

    def _expand_parent(self, parent_id: str, target_idx: int) -> list[tuple[str, int]]:
        added: list[tuple[str, int]] = []
        for edge in self.out_adj.get(parent_id, []):
            if self.add_ref(target_idx, edge, edge.dst, True):
                added.append((edge.dst, target_idx))
        for edge in self.in_adj.get(parent_id, []):
            if self.add_ref(target_idx, edge, edge.src, False):
                added.append((edge.src, target_idx))
        return added

    def expand(self, depth: int) -> None:
        owner = {node_id: i for i, node_id in enumerate(self.resolved)}
        current = [(node_id, owner[node_id]) for node_id in self.resolved]
        for _level in range(max(1, depth)):
            next_level: list[tuple[str, int]] = []
            for parent_id, target_idx in current:
                next_level.extend(self._expand_parent(parent_id, target_idx))
            current = next_level

    def _instance_labels(self, node_id: str) -> list[str] | str | None:
        if node_id in self._instances:
            return self._instances[node_id]
        node = self.node_map[node_id]
        if "for_each" not in node.attrs and "count" not in node.attrs:
            result: list[str] | str | None = None
        else:
            records, resolver = self._records, self._resolver
            if records is None or resolver is None:
                records = {
                    nid: _record_from_node(item)
                    for nid, item in self.node_map.items()
                }
                resolver = values.ValueResolver(records)
                self._records, self._resolver = records, resolver
            result = values.instance_labels(records[node_id], resolver)
        self._instances[node_id] = result
        return result

    def attach_instances(self) -> None:
        for target in self.targets:
            target.node.instances = self._instance_labels(target.node.id)
            for ref in target.uses + target.used_by:
                ref.instances = self._instance_labels(ref.id)

    def frontier(self) -> set[str]:
        result: set[str] = set()
        for node_id in self.included_ids:
            for edge in self.out_adj.get(node_id, []):
                if edge.dst in self.node_map and edge.dst not in self.included_ids:
                    result.add(edge.dst)
            for edge in self.in_adj.get(node_id, []):
                if edge.src in self.node_map and edge.src not in self.included_ids:
                    result.add(edge.src)
        return result


def _included_ranges(builder: _SliceBuilder) -> list[tuple[str, str, int, int]]:
    return [
        (
            node_id,
            builder.node_map[node_id].file,
            builder.node_map[node_id].start_line,
            builder.node_map[node_id].end_line,
        )
        for node_id in sorted(builder.included_ids)
    ]


def _diag_entry(node_id: str, diag: _Diag) -> _DiagEntry:
    return _DiagEntry(
        id=node_id,
        file=diag.file,
        line=diag.line,
        code=diag.code,
        message=diag.message,
    )


def _collect_coverage_diags(
    conn: sqlite3.Connection,
    builder: _SliceBuilder,
) -> tuple[list[_DiagEntry], list[_DiagEntry]]:
    ranges = _included_ranges(builder)
    unresolved: list[_DiagEntry] = []
    remote_modules: list[_DiagEntry] = []
    wanted = (*UNRESOLVED_CODES, "REMOTE_MODULE")
    for row in store.load_diagnostics(conn):
        diag = _Diag.from_row(row)
        if diag.code not in wanted:
            continue
        match_id = _matching_included_node(diag, ranges)
        if match_id is None:
            continue
        entry = _diag_entry(match_id, diag)
        if diag.code == "REMOTE_MODULE":
            remote_modules.append(entry)
        else:
            unresolved.append(entry)
    unresolved.sort(key=lambda d: (d.file, d.line, d.id, d.code))
    remote_modules.sort(key=lambda d: (d.file, d.line, d.id, d.code))
    return unresolved, remote_modules


def _matching_included_node(
    diag: _Diag, ranges: list[tuple[str, str, int, int]]
) -> str | None:
    for node_id, node_file, start, end in ranges:
        if node_file == diag.file and start <= diag.line <= end:
            return node_id
    return None


def _next_anchors(dropped: list[str], frontier: set[str]) -> list[str]:
    ordered: list[str] = []
    for candidate in [*dropped, *sorted(frontier)]:
        if candidate not in ordered:
            ordered.append(candidate)
        if len(ordered) >= 3:
            break
    return ordered


def _build_coverage(
    conn: sqlite3.Connection,
    builder: _SliceBuilder,
) -> Coverage:
    frontier = builder.frontier()
    unresolved, remote_modules = _collect_coverage_diags(conn, builder)
    next_anchors = _next_anchors(builder.dropped, frontier)
    return Coverage(
        frontier=tuple(sorted(frontier)),
        unresolved=tuple(unresolved),
        remote_modules=tuple(remote_modules),
        dropped=tuple(builder.dropped),
        next_anchors=tuple(next_anchors),
    )


def _record_from_node(node: _Node) -> store.NodeRecord:
    return store.NodeRecord(
        id=node.id,
        kind=node.kind,
        type=node.type,
        name=node.name,
        module_path=node.module_path,
        file=node.file,
        start_line=node.start_line,
        end_line=node.end_line,
        attrs=node.attrs,
    )


def _statement_entry(statement: iam.Statement) -> dict[str, Any]:
    return {
        "node": statement.source_node,
        "effect": statement.effect,
        "actions": statement.actions,
        "not_actions": statement.not_actions,
        "resources": statement.resources,
        "principals": [[ptype, pid] for ptype, pid in statement.principals],
        "conditions": statement.conditions,
        "file": statement.file,
        "line": statement.line,
    }


def _attach_targets(node: store.NodeRecord) -> set[str]:
    refs: list[str] = []
    for attr in ("role", "roles", "policy_arn"):
        if attr in node.attrs:
            refs.extend(extract_refs(node.attrs[attr]))
    prefix = node.module_path
    return {f"{prefix}.{ref}" if prefix else ref for ref in refs}


def _owned_statements(
    records: list[store.NodeRecord], by_id: dict[str, store.NodeRecord]
) -> dict[str, list[iam.Statement]]:
    ctx = iam.make_context(set(by_id))
    owned: dict[str, list[iam.Statement]] = {}
    for record in records:
        statements = iam.statements_for_node(record, ctx, by_id)
        if statements:
            owned[record.id] = statements
    return owned


def _statement_hit(
    record: store.NodeRecord,
    statement: iam.Statement,
    wanted: set[str],
    attached: bool,
) -> bool:
    return (
        record.id in wanted
        or statement.source_node in wanted
        or attached
        or bool(set(statement.resolved_nodes) & wanted)
    )


def _collect_iam_statements(
    conn: sqlite3.Connection, resolved: list[str]
) -> list[dict[str, Any]]:
    raw_nodes = [_Node.from_row(row) for row in store.load_nodes(conn)]
    records = [_record_from_node(node) for node in raw_nodes]
    owned = _owned_statements(records, {record.id: record for record in records})
    wanted = set(resolved)
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for record in records:
        attached = bool(_attach_targets(record) & wanted)
        for statement in owned.get(record.id, []):
            if not _statement_hit(record, statement, wanted, attached):
                continue
            key = (statement.source_node, statement.file, statement.line)
            if key in seen:
                continue
            seen.add(key)
            entries.append(_statement_entry(statement))
    entries.sort(key=lambda e: (e["file"], e["line"], e["node"], e["effect"]))
    return entries


def build_slice(
    conn: sqlite3.Connection,
    root: str | Path,
    anchors: list[str],
    depth: int = 1,
    max_tokens: int = 8000,
) -> SliceResult:
    """Build a bounded slice rooted at the given anchors."""
    resolved = _resolve_anchors(conn, anchors)
    builder = _SliceBuilder(conn, Path(root), resolved, max_tokens)
    builder.init_targets()
    builder.expand(depth)
    builder.attach_instances()
    coverage = _build_coverage(conn, builder)
    return SliceResult(
        anchors=list(anchors),
        targets=builder.targets,
        coverage=coverage,
        depth=depth,
        max_tokens=max_tokens,
        iam_statements=_collect_iam_statements(conn, resolved),
    )


def _ref_payload(ref: SliceRef) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": ref.id,
        "file": ref.file,
        "line": ref.line,
        "attr": ref.attr,
        "edge_kind": ref.edge_kind,
        "node_file": ref.node_file,
        "lines": [ref.node_start, ref.node_end],
        "included": ref.included,
    }
    if ref.source is not None:
        payload["source"] = ref.source
    if ref.instances is not None:
        payload["instances"] = ref.instances
    return payload


def _target_payload(target: TargetSlice) -> dict[str, Any]:
    node = target.node
    payload: dict[str, Any] = {
        "id": node.id,
        "kind": node.kind,
        "type": node.type,
        "name": node.name,
        "file": node.file,
        "line": node.start_line,
        "lines": [node.start_line, node.end_line],
        "source": node.source,
        "uses": [_ref_payload(ref) for ref in target.uses],
        "used_by": [_ref_payload(ref) for ref in target.used_by],
    }
    if node.instances is not None:
        payload["instances"] = node.instances
    return payload


def slice_payload(result: SliceResult) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "anchors": result.anchors,
        "depth": result.depth,
        "max_tokens": result.max_tokens,
        "targets": [_target_payload(t) for t in result.targets],
    }
    if result.iam_statements:
        payload["iam"] = result.iam_statements
    if not result.coverage.is_empty():
        payload["coverage"] = result.coverage.to_dict()
    return payload


def _xml_attr(value: Any) -> str:
    return xml_escape(_xml_safe(str(value)), {'"': "&quot;"})


def _xml_safe(text: str) -> str:
    return "".join(
        ch
        for ch in strip_invisible(text)
        if ch in "\t\n\r"
        or 0x20 <= ord(ch) <= 0xD7FF
        or 0xE000 <= ord(ch) <= 0xFFFD
        or 0x10000 <= ord(ch) <= 0x10FFFF
    )


def _cdata(text: str) -> str:
    safe = _xml_safe(text).replace("]]>", "]]]]><![CDATA[>")
    return "<![CDATA[" + safe + "]]>"


def _xml_instances_attr(instances: list[str] | str | None) -> str:
    if instances is None:
        return ""
    text = values.instance_text(instances)
    return f' instances="{_xml_attr(text)}"'


def _xml_ref_lines(ref: SliceRef, indent: str) -> list[str]:
    attrs = (
        f'id="{_xml_attr(ref.id)}" file="{_xml_attr(ref.node_file)}" '
        f'lines="{ref.node_start}-{ref.node_end}" '
        f'edge_kind="{_xml_attr(ref.edge_kind)}" '
        f'edge_file="{_xml_attr(ref.file)}" edge_line="{ref.line}" '
        f'attr="{_xml_attr(ref.attr)}" '
        f'included="{"true" if ref.included else "false"}"'
        f"{_xml_instances_attr(ref.instances)}"
    )
    if ref.source is None:
        return [f"{indent}<node {attrs} />"]
    return [
        f"{indent}<node {attrs}>",
        f"{indent}  <source>{_cdata(ref.source)}</source>",
        f"{indent}</node>",
    ]


def _xml_target_lines(target: TargetSlice) -> list[str]:
    node = target.node
    lines = [
        f'  <target id="{_xml_attr(node.id)}" file="{_xml_attr(node.file)}" '
        f'lines="{node.start_line}-{node.end_line}"'
        f"{_xml_instances_attr(node.instances)}>",
        f"    <source>{_cdata(node.source)}</source>",
        "    <uses>",
    ]
    for ref in target.uses:
        lines.extend(_xml_ref_lines(ref, "      "))
    lines.append("    </uses>")
    lines.append("    <used_by>")
    for ref in target.used_by:
        lines.extend(_xml_ref_lines(ref, "      "))
    lines.append("    </used_by>")
    lines.append("  </target>")
    return lines


def _xml_diag_lines(diags: tuple[_DiagEntry, ...], tag: str) -> list[str]:
    lines = [f"    <{tag}>"]
    for diag in diags:
        message = xml_escape(_xml_safe(diag.message))
        lines.append(
            f'      <diagnostic id="{_xml_attr(diag.id)}" '
            f'file="{_xml_attr(diag.file)}" '
            f'line="{diag.line}" '
            f'code="{_xml_attr(diag.code)}">'
            f"{message}</diagnostic>"
        )
    lines.append(f"    </{tag}>")
    return lines


def _xml_id_list(items: list[str], tag: str, item_tag: str) -> list[str]:
    lines = [f"    <{tag}>"]
    for item in items:
        lines.append(f'      <{item_tag} id="{_xml_attr(item)}" />')
    lines.append(f"    </{tag}>")
    return lines


def _xml_budget_lines(dropped: tuple[str, ...]) -> list[str]:
    return [
        "    <budget>",
        *_xml_id_list(list(dropped), "dropped", "node"),
        "    </budget>",
    ]


def _xml_coverage_lines(coverage: Coverage) -> list[str]:
    lines = ["  <coverage>"]
    if coverage.frontier:
        lines.extend(_xml_id_list(list(coverage.frontier), "frontier", "node"))
    if coverage.unresolved:
        lines.extend(_xml_diag_lines(coverage.unresolved, "unresolved"))
    if coverage.remote_modules:
        lines.extend(_xml_diag_lines(coverage.remote_modules, "remote_modules"))
    if coverage.dropped:
        lines.extend(_xml_budget_lines(coverage.dropped))
    if coverage.next_anchors:
        lines.extend(_xml_id_list(list(coverage.next_anchors), "next", "anchor"))
    lines.append("  </coverage>")
    return lines


def _xml_iam_lines(statements: list[dict[str, Any]]) -> list[str]:
    lines = ["  <iam>"]
    for statement in statements:
        actions = ",".join(str(a) for a in statement["actions"])
        resources = ",".join(str(r) for r in statement["resources"])
        principals = ",".join(
            f"{ptype}:{pid}" for ptype, pid in statement["principals"]
        )
        lines.append(
            f'    <statement node="{_xml_attr(statement["node"])}" '
            f'file="{_xml_attr(statement["file"])}" '
            f'line="{statement["line"]}" '
            f'effect="{_xml_attr(statement["effect"])}" '
            f'actions="{_xml_attr(actions)}" '
            f'resources="{_xml_attr(resources)}" '
            f'principals="{_xml_attr(principals)}" />'
        )
    lines.append("  </iam>")
    return lines


def render_xml(result: SliceResult) -> str:
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    lines.append(
        f'<infra_slice anchors="{_xml_attr(" ".join(result.anchors))}" '
        f'depth="{result.depth}" max_tokens="{result.max_tokens}">'
    )
    for target in result.targets:
        lines.extend(_xml_target_lines(target))
    if result.iam_statements:
        lines.extend(_xml_iam_lines(result.iam_statements))
    if not result.coverage.is_empty():
        lines.extend(_xml_coverage_lines(result.coverage))
    lines.append("</infra_slice>")
    return "\n".join(lines) + "\n"


def _md_instances_suffix(instances: list[str] | str | None) -> str:
    if instances is None:
        return ""
    return f" instances: {safe_inline(values.instance_text(instances))}"


def _md_ref_lines(refs: list[SliceRef], title: str) -> list[str]:
    lines = ["", f"### {title}", ""]
    if not refs:
        return [*lines, "- none"]
    for ref in refs:
        lines.append(
            f"- `{safe_inline(ref.id)}` "
            f"({safe_inline(ref.edge_kind)} {safe_inline(ref.attr)}) "
            f"{safe_inline(ref.file)}:{ref.line} "
            f"included={str(ref.included).lower()}"
            f"{_md_instances_suffix(ref.instances)}"
        )
        if ref.source is not None:
            fence, source = fenced_source(ref.source)
            lines.extend(["", f"{fence}hcl", source, fence, ""])
    return lines


def _md_target_lines(target: TargetSlice) -> list[str]:
    node = target.node
    fence, source = fenced_source(node.source)
    lines = [
        "",
        f"## Target `{safe_inline(node.id)}` "
        f"({safe_inline(node.file)}:{node.start_line}-{node.end_line})"
        f"{_md_instances_suffix(node.instances)}",
        "",
        f"{fence}hcl",
        source,
        fence,
    ]
    lines.extend(_md_ref_lines(target.uses, "Uses"))
    lines.extend(_md_ref_lines(target.used_by, "Used by"))
    return lines


def _md_coverage_lines(coverage: Coverage) -> list[str]:
    lines = ["", "## Coverage", ""]
    if coverage.frontier:
        lines.append(
            "- frontier: "
            + ", ".join(safe_inline(item) for item in coverage.frontier)
        )
    for label, diags in (
        ("unresolved", coverage.unresolved),
        ("remote_module", coverage.remote_modules),
    ):
        for diag in diags:
            lines.append(
                f"- {label}: {safe_inline(diag.code)} "
                f"{safe_inline(diag.file)}:{diag.line} "
                f"({safe_inline(diag.id)}) {safe_inline(diag.message)}"
            )
    if coverage.dropped:
        lines.append(
            "- budget dropped: "
            + ", ".join(safe_inline(item) for item in coverage.dropped)
        )
    if coverage.next_anchors:
        lines.append(
            "- next: "
            + ", ".join(safe_inline(item) for item in coverage.next_anchors)
        )
    return lines


def render_markdown(result: SliceResult) -> str:
    lines = [
        "# Slice",
        "",
        f"- anchors: {', '.join(safe_inline(item) for item in result.anchors)}",
        f"- depth: {result.depth}",
        f"- max_tokens: {result.max_tokens}",
    ]
    for target in result.targets:
        lines.extend(_md_target_lines(target))
    if result.iam_statements:
        lines.extend(["", "## IAM statements", ""])
        for statement in result.iam_statements:
            lines.append(
                f"- `{safe_inline(statement['node'])}` "
                f"{safe_inline(statement['file'])}:{statement['line']} "
                f"{safe_inline(statement['effect'])} "
                f"actions={safe_inline(statement['actions'])} "
                f"resources={safe_inline(statement['resources'])} "
                f"principals={safe_inline(statement['principals'])}"
            )
    if not result.coverage.is_empty():
        lines.extend(_md_coverage_lines(result.coverage))
    return "\n".join(lines).rstrip() + "\n"


def render_json(result: SliceResult) -> str:
    return safe_json_dumps(slice_payload(result), indent=2, sort_keys=True) + "\n"


def render_slice(result: SliceResult, fmt: str = "xml") -> str:
    if fmt == "xml":
        return render_xml(result)
    if fmt == "markdown":
        return render_markdown(result)
    if fmt == "json":
        return render_json(result)
    raise ValueError(f"unsupported slice format: {fmt}")
