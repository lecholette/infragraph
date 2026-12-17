"""Node lookup (`query`) and single-node inspection (`show`) over the graph."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from infragraph_slicer import store, values
from infragraph_slicer.exposure import _Graph
from infragraph_slicer.refs import extract_refs
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps
from infragraph_slicer.slicer import _suggest
from infragraph_slicer.store import NodeRecord

KINDS = ("resource", "data", "module", "variable", "local", "output", "provider", "cli_call")
YES, POSSIBLE, NO = "yes", "possible", "no"
MAX_ENTITIES_PER_NODE = 2000
SHOW_ATTR_LINES = 80
_WHERE_RE = re.compile(r"^([^=!~?\s][^=!~?]*?)(\?|!=|=|~)(.*)$", re.DOTALL)
_MODULE_SEG_RE = re.compile(r'module\.[^.\[]+(?:\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\])?')
_INDEX_RE = re.compile(r'\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\]')


class QueryError(Exception):
    def __init__(self, message: str, suggestions: list[str] | None = None) -> None:
        super().__init__(message)
        self.suggestions = suggestions or []


@dataclass(frozen=True)
class Condition:
    attr: str
    op: str
    value: str


@dataclass(frozen=True)
class QuerySpec:
    kind: str | None = None
    type: str | None = None
    module: str | None = None
    name: str | None = None
    where: tuple[str, ...] = ()
    refs_to: str | None = None
    refs_from: str | None = None
    depth: int = 1


@dataclass
class Entity:
    address: str
    node: NodeRecord
    base: NodeRecord
    mod_inst: str = ""
    stack: tuple[tuple[str, dict[str, Any]], ...] = ()
    env: dict[str, Any] = field(default_factory=lambda: {})
    possible: str = ""
    repeated: bool = False


@dataclass(frozen=True)
class Row:
    address: str
    base: str
    kind: str
    type: str
    file: str
    line: int
    match: str
    why: tuple[str, ...] = ()
    via: str = ""
    depth: int = 0


def _glob(pattern: str) -> re.Pattern[str]:
    """`*` and `?` are wildcards; everything else (including brackets) is literal."""
    parts = [".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern]
    return re.compile("".join(parts), re.DOTALL)


def parse_where(text: str) -> Condition:
    match = _WHERE_RE.match(text)
    if match is None:
        raise QueryError(f"bad --where {text!r}: expected ATTR=VALUE, ATTR!=VALUE, ATTR~GLOB or ATTR?")
    attr, op, value = match.group(1).strip(), match.group(2), match.group(3)
    if op == "?" and value:
        raise QueryError(f"bad --where {text!r}: 'ATTR?' takes no value")
    return Condition(attr, op, value)


# ---------------------------------------------------------------- entities


def _repeat_kind(node: NodeRecord) -> str:
    if node.kind not in ("resource", "data", "module"):
        return ""
    return "for_each" if "for_each" in node.attrs else "count" if "count" in node.attrs else ""


def _suffix(kind: str, label: str) -> str:
    if not label:
        return ""
    if kind == "count" or (not kind and label.isdigit()):
        return f"[{label}]"
    return "[" + json.dumps(label, ensure_ascii=False) + "]"


def _own_instances(
    graph: _Graph, base: NodeRecord, stack: tuple[tuple[str, dict[str, Any]], ...]
) -> list[tuple[str, NodeRecord, dict[str, Any], str]]:
    plan = graph._instance_nodes.get(base.id)  # pyright: ignore[reportPrivateUsage]
    if plan:
        return [(label, variant, {}, "") for label, variant in plan]
    kind = _repeat_kind(base)
    if not kind and "dynamic" not in base.attrs:
        return [("", base, {}, "")]
    with graph.resolver.module_envs(stack):
        expansion = values.expand_instances(base, graph.resolver)
        if expansion.zero:
            return []
        out: list[tuple[str, NodeRecord, dict[str, Any], str]] = []
        envs = expansion.envs or (("", {}),)
        for label, env in envs[:MAX_ENTITIES_PER_NODE]:
            variant = base
            if base.kind == "resource" and "dynamic" in base.attrs:
                variant = graph._variant_node(base, env, expansion.possible)  # pyright: ignore[reportPrivateUsage]
            reason = expansion.possible or ("instances unresolved" if expansion.unresolved else "")
            out.append((label, variant, env, reason))
        return out


def entities_of(graph: _Graph, base: NodeRecord) -> list[Entity]:
    if base.kind not in ("resource", "data", "module"):
        return [Entity(base.id, base, base)]
    local = base.id[len(base.module_path) + 1 :] if base.module_path else base.id
    kind = _repeat_kind(base)
    out: list[Entity] = []
    for prefix, stack, why in graph.resolver.module_instances(base.module_path):
        head = f"{prefix}." if prefix else ""
        for label, variant, env, reason in _own_instances(graph, base, stack):
            out.append(
                Entity(
                    f"{head}{local}{_suffix(kind, label)}",
                    variant,
                    base,
                    prefix,
                    stack,
                    env,
                    why or reason,
                    bool(label) or bool(prefix),
                )
            )
        if len(out) >= MAX_ENTITIES_PER_NODE:
            break
    return out[:MAX_ENTITIES_PER_NODE]


# ---------------------------------------------------------------- where


def _norm(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float, str)):
        return str(value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    return None


def _scalar_state(value: Any, pred: Callable[[str], bool]) -> str:
    if isinstance(value, list):
        items: list[Any] = value
        if any(pred(s) for s in map(_norm, items) if s is not None):
            return YES
        return POSSIBLE if any(_norm(i) is None for i in items) else NO
    text = _norm(value)
    if text is None:
        return POSSIBLE
    return YES if pred(text) else NO


def _combine_values(states: list[str]) -> str:
    if all(s == YES for s in states):
        return YES
    if all(s == NO for s in states):
        return NO
    return POSSIBLE


def _flip(state: str) -> str:
    return {YES: NO, NO: YES}.get(state, POSSIBLE)


def _make_pred(cond: Condition) -> Callable[[str], bool]:
    if cond.op == "~":
        rx = _glob(cond.value)
        return lambda s: rx.fullmatch(s) is not None
    want = cond.value
    return lambda s: s == want or (s in ("true", "false") and s == want.lower())


def _resolve(graph: _Graph, e: Entity, raw: Any) -> values.Resolution:
    with graph.resolver.module_envs(e.stack):
        return graph.resolve_value(e.node, raw, e.env)


def _dig(value: Any, segs: list[str]) -> list[Any]:
    if isinstance(value, values.Resolution):
        if value.unresolved:
            return [value]
        return [leaf for item in value.values for leaf in _dig(item, segs)]
    if not segs:
        return [value]
    if isinstance(value, dict):
        return _dig(value[segs[0]], segs[1:]) if segs[0] in value else [None]
    if isinstance(value, list):
        return [leaf for item in value for leaf in _dig(item, segs)]
    return [None]


def _candidates(graph: _Graph, e: Entity, raw: Any, segs: list[str]) -> list[values.Resolution]:
    if not segs:
        return [_resolve(graph, e, raw)]
    if isinstance(raw, dict):
        return _candidates(graph, e, raw[segs[0]], segs[1:]) if segs[0] in raw else []
    if isinstance(raw, list):
        return [c for item in raw for c in _candidates(graph, e, item, segs)]
    if isinstance(raw, str):
        res = _resolve(graph, e, raw)
        if res.unresolved:
            return [res]
        leaves = _dig(res, segs)
        bad = next((x for x in leaves if isinstance(x, values.Resolution)), None)
        return [bad] if bad is not None else [values.resolved(*leaves)]
    return []


def _candidate_state(cond: Condition, res: values.Resolution) -> tuple[str, str]:
    if res.unresolved:
        return POSSIBLE, f"{cond.attr} unresolved ({res.reason})"
    if cond.op == "?":
        vals = [v is not None for v in res.values]
        return _combine_values([YES if v else NO for v in vals]), f"{cond.attr} may be null"
    pred = _make_pred(cond)
    state = _combine_values([_scalar_state(v, pred) for v in res.values])
    if cond.op == "!=":
        state = _flip(state)
    return state, f"{cond.attr} has {len(res.values)} candidate values"


def evaluate_condition(graph: _Graph, e: Entity, cond: Condition) -> tuple[str, str]:
    segs = cond.attr.split(".")
    cands = _candidates(graph, e, e.node.attrs[segs[0]], segs[1:]) if segs[0] in e.node.attrs else []
    if not cands:
        if cond.op == "!=":
            return POSSIBLE, f"{cond.attr} unset (provider default unknown)"
        return NO, ""
    results = [_candidate_state(cond, c) for c in cands]
    if any(state == YES for state, _ in results):
        return YES, ""
    for state, why in results:
        if state == POSSIBLE:
            return POSSIBLE, why
    return NO, ""


def evaluate_where(graph: _Graph, e: Entity, conds: list[Condition]) -> tuple[str, list[str]]:
    state, whys = YES, []
    for cond in conds:
        s, why = evaluate_condition(graph, e, cond)
        if s == NO:
            return NO, []
        if s == POSSIBLE:
            state = POSSIBLE
            whys.append(why)
    return state, whys


# ---------------------------------------------------------------- refs


def base_id(address: str) -> str:
    return _INDEX_RE.sub("", address)


def _adjacency(conn: sqlite3.Connection, incoming: bool) -> dict[str, list[tuple[str, str]]]:
    adj: dict[str, list[tuple[str, str]]] = {}
    for edge in store.load_edges(conn):
        src, dst, attr = str(edge["src"]), str(edge["dst"]), str(edge["attr"])
        key, other = (dst, src) if incoming else (src, dst)
        adj.setdefault(key, []).append((other, attr))
    return adj


def _check_id(conn: sqlite3.Connection, raw: str) -> str:
    ident = base_id(raw)
    if store.node_exists(conn, ident):
        return ident
    ids = [str(r["id"]) for r in store.load_nodes(conn)]
    raise QueryError(f"unknown node: {raw}", _suggest(ident, ids))


def _reach(conn: sqlite3.Connection, start: str, incoming: bool, depth: int) -> dict[str, tuple[int, str]]:
    adj = _adjacency(conn, incoming)
    seen: dict[str, tuple[int, str]] = {}
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    while queue:
        cur, d = queue.popleft()
        if d >= depth:
            continue
        for other, attr in adj.get(cur, ()):
            if other != start and other not in seen:
                seen[other] = (d + 1, attr)
                queue.append((other, d + 1))
    return seen


# ---------------------------------------------------------------- query


def _module_prefixes(path: str) -> list[str]:
    segs = _MODULE_SEG_RE.findall(path)
    return [".".join(segs[: i + 1]) for i in range(len(segs))]


def _module_ok(pattern: str, *paths: str) -> bool:
    rx = _glob(pattern)
    return any(
        rx.fullmatch(prefix) is not None for path in paths for prefix in _module_prefixes(path)
    )


def query(conn: sqlite3.Connection, spec: QuerySpec) -> list[Row]:
    if spec.kind is not None and spec.kind not in KINDS:
        raise QueryError(f"unknown --kind {spec.kind!r}; choose from {', '.join(KINDS)}")
    conds = [parse_where(w) for w in spec.where]
    reach: dict[str, tuple[int, str]] | None = None
    if spec.refs_to is not None:
        reach = _reach(conn, _check_id(conn, spec.refs_to), True, max(spec.depth, 1))
    if spec.refs_from is not None:
        down = _reach(conn, _check_id(conn, spec.refs_from), False, max(spec.depth, 1))
        reach = down if reach is None else {k: v for k, v in down.items() if k in reach}
    graph = _Graph(conn)
    type_rx = _glob(spec.type) if spec.type else None
    name_rx = _glob(spec.name) if spec.name else None
    rows: list[Row] = []
    for base in graph.nodes:
        if spec.kind and base.kind != spec.kind:
            continue
        if type_rx and type_rx.fullmatch(base.type) is None:
            continue
        if reach is not None and base.id not in reach:
            continue
        if spec.module and "[" not in spec.module and not _module_ok(spec.module, base.module_path):
            continue
        for e in entities_of(graph, base):
            if name_rx and name_rx.fullmatch(e.address) is None and name_rx.fullmatch(base.id) is None:
                continue
            if spec.module and not _module_ok(spec.module, base.module_path, e.mod_inst):
                continue
            state, whys = evaluate_where(graph, e, conds) if conds else (YES, [])
            if state == NO:
                continue
            depth, via = reach[base.id] if reach is not None else (0, "")
            rows.append(
                Row(e.address, base.id, base.kind, base.type, base.file, base.start_line, state, tuple(whys), via, depth)
            )
    return rows


# ---------------------------------------------------------------- render


def _where_note(row: Row) -> str:
    if row.match != POSSIBLE:
        return ""
    return f"  ?possible: {'; '.join(row.why)}" if row.why else "  ?possible"


def _via_note(row: Row, spec: QuerySpec) -> str:
    if not row.via and not row.depth:
        return ""
    prefix = f"d{row.depth} " if spec.depth > 1 else ""
    return f"  [{prefix}via {row.via}]" if row.via else f"  [{prefix.strip()}]"


def render_query(rows: list[Row], spec: QuerySpec, fmt: str = "markdown", count: bool = False) -> str:
    bases = len({r.base for r in rows})
    if count:
        suffix = f" ({bases} node{'s' if bases != 1 else ''})" if bases != len(rows) else ""
        return f"{len(rows)}{suffix}\n"
    if fmt == "ids":
        return "".join(f"{safe_inline(r.address)}\n" for r in rows)
    if fmt == "json":
        payload = {
            "count": len(rows),
            "possible": sum(1 for r in rows if r.match == POSSIBLE),
            "results": [
                {
                    "address": r.address,
                    "node": r.base,
                    "kind": r.kind,
                    "type": r.type,
                    "file": r.file,
                    "line": r.line,
                    "match": r.match,
                    **({"why": list(r.why)} if r.why else {}),
                    **({"via": r.via, "depth": r.depth} if r.depth else {}),
                }
                for r in rows
            ],
        }
        return safe_json_dumps(payload, indent=2) + "\n"
    possible = sum(1 for r in rows if r.match == POSSIBLE)
    head = f"{len(rows)} results" + (f" ({possible} possible)" if possible else "")
    lines = [head]
    groups: dict[str, list[Row]] = {}
    for row in rows:
        groups.setdefault(row.base, []).append(row)
    for base, group in groups.items():
        first = group[0]
        loc = f"{first.file}:{first.line}"
        kind = first.kind if first.kind == first.type else f"{first.kind}/{first.type}"
        if len(group) == 1:
            lines.append(f"{safe_inline(first.address)}  {safe_inline(kind)}  {safe_inline(loc)}{_via_note(first, spec)}{safe_inline(_where_note(first))}")
            continue
        shown = []
        for row in group[:8]:
            tail = row.address[len(base) :] if row.address.startswith(base) else row.address
            shown.append(safe_inline(tail or row.address) + ("?" if row.match == POSSIBLE else ""))
        more = f", +{len(group) - 8} more" if len(group) > 8 else ""
        lines.append(
            f"{safe_inline(base)}  {safe_inline(kind)}  {safe_inline(loc)}  x{len(group)}: {', '.join(shown)}{more}"
            f"{_via_note(first, spec)}"
        )
        notes = sorted({w for r in group for w in r.why})
        if notes:
            lines.append(f"  ?possible: {safe_inline('; '.join(notes))}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- show


def _fmt_value(value: Any) -> str:
    if isinstance(value, str):
        text = json.dumps(value, ensure_ascii=False)
    elif isinstance(value, (bool, int, float)) or value is None:
        text = json.dumps(value)
    elif isinstance(value, (list, dict)):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    else:
        text = str(value)
    return text if len(text) <= 120 else text[:117] + "..."


def _strip_expr(raw: Any) -> str:
    if isinstance(raw, str):
        m = re.fullmatch(r"\$\{(.*)\}", raw, re.DOTALL)
        return m.group(1) if m else raw
    return json.dumps(raw, default=str, separators=(",", ":"))[:80]


def _flatten(graph: _Graph, e: Entity, raw: Any, prefix: str, out: list[tuple[str, Any, values.Resolution]]) -> None:
    if isinstance(raw, dict) and raw:
        for key, item in raw.items():
            if not str(key).startswith("__"):
                _flatten(graph, e, item, f"{prefix}.{key}" if prefix else str(key), out)
    elif isinstance(raw, list) and raw and all(isinstance(x, dict) for x in raw):
        for i, item in enumerate(raw):
            _flatten(graph, e, item, prefix if len(raw) == 1 else f"{prefix}[{i}]", out)
    else:
        out.append((prefix, raw, _resolve(graph, e, raw)))


def _computed_by(graph: _Graph, e: Entity, raw: Any) -> str:
    for ref in extract_refs(raw):
        target = graph.by_id.get(values.qualified_ref(ref, e.base.module_path))
        if target is not None and target.kind in ("resource", "data"):
            return target.id
    return ""


def _attr_line(graph: _Graph, e: Entity, path: str, raw: Any, res: values.Resolution) -> dict[str, Any]:
    if res.unresolved:
        by = _computed_by(graph, e, raw) if res.reason == "unknown value" else ""
        reason = f"known after apply, from {by}" if by else res.reason
        return {"path": path, "unresolved": reason, "raw": _strip_expr(raw)}
    if len(res.values) == 1:
        return {"path": path, "value": res.values[0]}
    return {"path": path, "possible_values": list(res.values)}


def _entity_attrs(graph: _Graph, e: Entity) -> list[dict[str, Any]]:
    out: list[tuple[str, Any, values.Resolution]] = []
    _flatten(graph, e, e.node.attrs, "", out)
    return [_attr_line(graph, e, path, raw, res) for path, raw, res in out]


def _find_entity(graph: _Graph, address: str) -> tuple[NodeRecord, list[Entity], Entity | None]:
    ident = base_id(address)
    node = graph.by_id.get(ident)
    if node is None:
        raise QueryError(f"unknown node: {address}", _suggest(ident, sorted(graph.by_id)))
    ents = entities_of(graph, node)
    if address == node.id:
        return node, ents, ents[0] if len(ents) == 1 and ents[0].address == node.id else None
    for e in ents:
        if e.address == address:
            return node, ents, e
    shown = [e.address for e in ents[:10]]
    raise QueryError(f"no such instance: {address}", shown)


def _module_chain(graph: _Graph, node: NodeRecord) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    mid = ""
    for name in node.module_path.split(".")[1::2] if node.module_path else []:
        mid = values.join_id(mid, f"module.{name}")
        mod = graph.by_id.get(mid)
        if mod is not None:
            chain.append({"id": mid, "file": mod.file, "line": mod.start_line, "source": str(mod.attrs.get("source", ""))})
    return chain


def show(conn: sqlite3.Connection, address: str) -> dict[str, Any]:
    graph = _Graph(conn)
    if address not in graph.by_id and base_id(address) not in graph.by_id:
        ident = base_id(address)
        if store.node_exists(conn, ident):
            row = next(r for r in store.load_nodes(conn) if r["id"] == ident)
            return {"address": address, "kind": row["kind"], "type": row["type"], "file": row["file"], "line": row["start_line"], "zero_instances": True}
    node, ents, ent = _find_entity(graph, address)
    payload: dict[str, Any] = {
        "address": address,
        "base": node.id,
        "kind": node.kind,
        "type": node.type,
        "file": node.file,
        "line": node.start_line,
        "end_line": node.end_line,
        "module_chain": _module_chain(graph, node),
    }
    if ent is None:
        payload["instances"] = [e.address for e in ents]
        attrs = _entity_attrs(graph, ents[0]) if ents else []
        for other in ents[1:]:
            theirs = {a["path"]: a for a in _entity_attrs(graph, other)}
            for a in attrs:
                if theirs.get(a["path"]) != a:
                    a["varies"] = True
        payload["attributes"] = attrs
    else:
        payload["attributes"] = _entity_attrs(graph, ent)
        if ent.repeated:
            payload["instance"] = ent.address
        if ent.possible:
            payload["possible"] = ent.possible
    out: list[dict[str, Any]] = []
    inc: list[dict[str, Any]] = []
    for edge in store.load_edges(conn):
        item = {"attr": str(edge["attr"]), "kind": str(edge["kind"]), "line": int(edge["line"])}
        if edge["src"] == node.id:
            out.append({**item, "node": str(edge["dst"])})
        if edge["dst"] == node.id:
            inc.append({**item, "node": str(edge["src"])})
    payload["refs_out"] = sorted(out, key=lambda r: (r["line"], r["attr"], r["node"]))
    payload["refs_in"] = sorted(inc, key=lambda r: (r["node"], r["attr"]))
    return payload


def _fmt_attr(a: dict[str, Any]) -> str:
    path = safe_inline(a["path"])
    if "unresolved" in a:
        return f"{path} = UNRESOLVED ({safe_inline(a['unresolved'])}): {safe_inline(_strip_expr(a['raw']))}"
    if "possible_values" in a:
        vals = " | ".join(safe_inline(_fmt_value(v)) for v in a["possible_values"])
        return f"{path} = one of: {vals}"
    return f"{path} = {safe_inline(_fmt_value(a['value']))}" + ("  (varies by instance)" if a.get("varies") else "")


def render_show(payload: dict[str, Any], fmt: str = "markdown") -> str:
    if fmt == "json":
        return safe_json_dumps(payload, indent=2, default=str) + "\n"
    kind = payload["kind"] if payload["kind"] == payload["type"] else f"{payload['kind']}/{payload['type']}"
    lines = [f"{safe_inline(payload['address'])}  {safe_inline(kind)}"]
    end = payload.get("end_line")
    lines.append(f"at {safe_inline(payload['file'])}:{payload['line']}" + (f"-{end}" if end and end != payload["line"] else ""))
    if payload.get("zero_instances"):
        lines.append("declared, but count/for_each resolves to zero instances")
        return "\n".join(lines) + "\n"
    if payload["module_chain"]:
        chain = " > ".join(
            f"{safe_inline(m['id'])} ({safe_inline(m['file'])}:{m['line']}, source {safe_inline(m['source'])})"
            for m in payload["module_chain"]
        )
        lines.append(f"module chain: {chain}")
    if "instances" in payload:
        insts = payload["instances"]
        lines.append(f"instances ({len(insts)}): " + ", ".join(safe_inline(i) for i in insts[:12]) + (f", +{len(insts) - 12} more" if len(insts) > 12 else ""))
    if payload.get("possible"):
        lines.append(f"possible: {safe_inline(payload['possible'])}")
    attrs = payload["attributes"]
    lines.append("attributes:" if attrs else "attributes: none")
    lines.extend(f"  {_fmt_attr(a)}" for a in attrs[:SHOW_ATTR_LINES])
    if len(attrs) > SHOW_ATTR_LINES:
        lines.append(f"  +{len(attrs) - SHOW_ATTR_LINES} more (use --format json)")
    for key, label, arrow in (("refs_out", "references", "->"), ("refs_in", "referenced by", "<-")):
        refs = payload[key]
        if refs:
            lines.append(f"{label}:")
            lines.extend(
                f"  {safe_inline(r['attr'] or '-')} {arrow} {safe_inline(r['node'])} ({safe_inline(r['kind'])}, line {r['line']})"
                for r in refs
            )
    return "\n".join(lines) + "\n"
