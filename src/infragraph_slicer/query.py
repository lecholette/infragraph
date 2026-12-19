"""Node lookup (`query`) and single-node inspection (`show`) over the graph."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from infragraph_slicer import deploy, iam, terragrunt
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
    stack: str | None = None  # glob over the relative path of the Terragrunt stack a node lives in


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
    truncated: str = ""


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
    truncated: str = ""
    stack: str = ""  # relative path of the Terragrunt stack the node lives in
    stack_address: str = ""  # address relative to that stack's root module
    stack_meta: dict[str, Any] | None = field(default=None, compare=False, hash=False)  # provenance etc. of a stack node row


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
) -> tuple[list[tuple[str, NodeRecord, dict[str, Any], str]], str]:
    plan = graph._instance_nodes.get(base.id)  # pyright: ignore[reportPrivateUsage]
    if plan:
        return [(label, variant, {}, "") for label, variant in plan], ""
    kind = _repeat_kind(base)
    if not kind and "dynamic" not in base.attrs:
        return [("", base, {}, "")], ""
    with graph.resolver.module_envs(stack):
        expansion = values.expand_instances(base, graph.resolver)
        if expansion.zero:
            return [], ""
        out: list[tuple[str, NodeRecord, dict[str, Any], str]] = []
        envs = expansion.envs or (("", {}),)
        total = max(expansion.total, len(envs))
        note = ""
        if expansion.truncated or len(envs) > MAX_ENTITIES_PER_NODE:
            shown = min(len(envs), MAX_ENTITIES_PER_NODE)
            note = f"{base.id}: instance list truncated, {shown} of {total} instances listed"
        for label, env in envs[:MAX_ENTITIES_PER_NODE]:
            variant = base
            if base.kind == "resource" and "dynamic" in base.attrs:
                variant = graph._variant_node(base, env, expansion.possible)  # pyright: ignore[reportPrivateUsage]
            reason = expansion.possible or ("instances unresolved" if expansion.unresolved else "")
            out.append((label, variant, env, reason))
        return out, note


def entities_of(graph: _Graph, base: NodeRecord) -> list[Entity]:
    tainted = graph.resolver.stack_possible(base)
    if base.kind not in ("resource", "data", "module"):
        return [Entity(base.id, base, base, possible=tainted)]
    local = base.id[len(base.module_path) + 1 :] if base.module_path else base.id
    kind = _repeat_kind(base)
    out: list[Entity] = []
    note = ""
    capped = False
    for prefix, stack, why in graph.resolver.module_instances(base.module_path):
        if len(out) >= MAX_ENTITIES_PER_NODE:
            capped = True
            break
        head = f"{prefix}." if prefix else ""
        own, own_note = _own_instances(graph, base, stack)
        note = note or own_note
        for label, variant, env, reason in own:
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
    if len(out) > MAX_ENTITIES_PER_NODE:
        capped = True
    module_cut = graph.resolver.module_truncation(base.module_path)
    if module_cut:
        note = note or f"{base.id}: {module_cut}"
    if capped and not note:
        note = f"{base.id}: instance list truncated at {MAX_ENTITIES_PER_NODE} instances"
    out = out[:MAX_ENTITIES_PER_NODE]
    if tainted:
        for e in out:
            e.possible = e.possible or tainted  # substitute checkout / generate-able file: never a certain answer
    if note:
        for e in out:
            e.truncated = note
    return out


# ---------------------------------------------------------------- where


def _norm(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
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
    canon = _canon_number(want)
    return lambda s: s in (want, canon) or (s in ("true", "false") and s == want.lower())


def _canon_number(text: str) -> str:
    """`5432.0` -> `5432`, so a float-valued attribute equals the integer the user types."""
    if re.fullmatch(r"-?\d+\.\d*", text):
        number = float(text)
        if number.is_integer():
            return str(int(number))
    return text


def split_attr(path: str) -> list[str]:
    """Split an attribute path on '.', keeping `["a.b"]` bracket-quoted keys whole."""
    segs: list[str] = []
    buf, i = "", 0
    while i < len(path):
        ch = path[i]
        if ch == "[" and path.startswith('["', i):
            end = path.find('"]', i + 2)
            if end != -1:
                if buf:
                    segs.append(buf)
                    buf = ""
                segs.append(path[i + 2 : end])
                i = end + 2
                if path.startswith(".", i):
                    i += 1
                continue
        if ch == ".":
            segs.append(buf)
            buf = ""
        else:
            buf += ch
        i += 1
    if buf or not segs:
        segs.append(buf)
    return segs


def _key_splits(mapping: dict[str, Any], segs: list[str]) -> list[tuple[Any, list[str]]]:
    """Ways to consume leading segments as ONE key; keys may themselves contain dots."""
    out: list[tuple[Any, list[str]]] = []
    for n in range(1, len(segs) + 1):
        key = ".".join(segs[:n])
        if key in mapping:
            out.append((mapping[key], segs[n:]))
    return out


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
        hits = _key_splits(value, segs)
        return [leaf for sub, rest in hits for leaf in _dig(sub, rest)] if hits else [None]
    if isinstance(value, list):
        return [leaf for item in value for leaf in _dig(item, segs)]
    return [None]


def _candidates(graph: _Graph, e: Entity, raw: Any, segs: list[str]) -> list[values.Resolution]:
    if not segs:
        return [_resolve(graph, e, raw)]
    if isinstance(raw, dict):
        return [c for sub, rest in _key_splits(raw, segs) for c in _candidates(graph, e, sub, rest)]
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


def evaluate_condition(
    graph: _Graph, e: Entity, cond: Condition, block: Any = None
) -> tuple[str, str]:
    """`block`, when given, replaces the first path segment's raw value (one nested block)."""
    segs = split_attr(cond.attr)
    if block is not None:
        cands = _candidates(graph, e, block, segs[1:])
    else:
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


def _and(conds: list[Condition], run: Callable[[Condition], tuple[str, str]]) -> tuple[str, list[str]]:
    state, whys = YES, []
    for cond in conds:
        s, why = run(cond)
        if s == NO:
            return NO, []
        if s == POSSIBLE:
            state = POSSIBLE
            whys.append(why)
    return state, whys


def _block_list(e: Entity, cond: Condition) -> list[Any] | None:
    """The repeated nested blocks `cond` addresses, when there are several."""
    segs = split_attr(cond.attr)
    raw = e.node.attrs.get(segs[0]) if len(segs) > 1 else None
    if isinstance(raw, list):
        items: list[Any] = raw
        if len(items) > 1 and all(isinstance(i, dict) for i in items):
            return items
    return None


def evaluate_where(graph: _Graph, e: Entity, conds: list[Condition]) -> tuple[str, list[str]]:
    """AND the conditions; conditions on one repeated nested block must hold in the SAME block."""
    groups: dict[str, list[Condition]] = {}
    plain: list[Condition] = []
    for cond in conds:
        if _block_list(e, cond) is not None:
            groups.setdefault(split_attr(cond.attr)[0], []).append(cond)
        else:
            plain.append(cond)
    state, whys = _and(plain, lambda c: evaluate_condition(graph, e, c))
    if state == NO:
        return NO, []
    for name, group in groups.items():
        blocks = _block_list(e, group[0]) or []
        best, best_whys = NO, []
        for block in blocks:
            s, w = _and(group, lambda c, b=block: evaluate_condition(graph, e, c, b))
            if s == YES:
                best, best_whys = YES, []
                break
            if s == POSSIBLE and best == NO:
                best, best_whys = POSSIBLE, w
        if best == NO:
            return NO, []
        if best == POSSIBLE:
            state = POSSIBLE
            whys.extend(best_whys)
    return state, whys


# ---------------------------------------------------------------- refs


def base_id(address: str) -> str:
    return _INDEX_RE.sub("", address)


# one reached node: (depth, via attr, YES|POSSIBLE, why)
Reached = tuple[int, str, str, str]
_STR_LEAF_LIMIT = 4000


def _string_leaves(value: Any) -> list[str]:
    out: list[str] = []
    stack: list[Any] = [value]
    while stack and len(out) < _STR_LEAF_LIMIT:
        cur = stack.pop()
        if isinstance(cur, str):
            out.append(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return out


def _index_literal(raw: str) -> str | None:
    """`"a"` -> a, `2` -> 2; anything dynamic (`*`, expressions) -> None."""
    inner = raw[1:-1]
    if len(inner) >= 2 and inner[0] == '"' and inner[-1] == '"' and '"' not in inner[1:-1].replace('\\"', ""):
        try:
            return str(json.loads(inner))
        except ValueError:
            return None
    return inner if inner.isdigit() else None


def _want_indexes(address: str) -> dict[str, str]:
    """Literal instance index per base node the address indexes, e.g. module.net["a"].x -> {module.net: a}."""
    want: dict[str, str] = {}
    for m in _INDEX_RE.finditer(address):
        lit = _index_literal(m.group(0))
        if lit is not None:
            want[base_id(address[: m.start()])] = lit
    return want


def _mention_state(src: NodeRecord | None, attr: str, target: str, want: str) -> tuple[str, str] | None:
    """How `src.attr` mentions `target` w.r.t. instance `want`: YES, POSSIBLE+why, or None (a different instance)."""
    if src is None:
        return POSSIBLE, "reference index not determined"
    local = target[len(src.module_path) + 1 :] if src.module_path and target.startswith(src.module_path + ".") else target
    top = attr.split(".")[0].split("[")[0]
    raw = src.attrs.get(top, src.attrs)
    rx = re.compile(r"(?<![A-Za-z0-9_.])" + re.escape(local) + r'(\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\])?(?![A-Za-z0-9_])')
    seen = False
    for text in _string_leaves(raw):
        for m in rx.finditer(text):
            seen = True
            if m.group(1) is None:
                return POSSIBLE, f"references all instances of {target}"
            lit = _index_literal(m.group(1))
            if lit is None:
                return POSSIBLE, f"instance of {target} not determined"
            if lit == want:
                return YES, ""
    return (None if seen else (POSSIBLE, "reference index not determined"))


def _adjacency(
    conn: sqlite3.Connection, incoming: bool, by_id: dict[str, NodeRecord]
) -> dict[str, list[tuple[str, str, str]]]:
    """node -> [(neighbor, attr, edge dst)]. Incoming also routes `module.X.<out>` consumers to X's output node."""
    adj: dict[str, list[tuple[str, str, str]]] = {}
    for edge in store.load_edges(conn):
        src, dst, attr = str(edge["src"]), str(edge["dst"]), str(edge["attr"])
        key, other = (dst, src) if incoming else (src, dst)
        adj.setdefault(key, []).append((other, attr, dst))
        node = by_id.get(src)
        if incoming and node is not None and by_id.get(dst) is not None and by_id[dst].kind == "module":
            call = dst[len(node.module_path) + 1 :] if node.module_path else dst
            top = attr.split(".")[0].split("[")[0]
            rx = re.compile(r"(?<![A-Za-z0-9_.])" + re.escape(call) + r'(?:\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\])?\.([A-Za-z_][A-Za-z0-9_]*)')
            for text in _string_leaves(node.attrs.get(top, node.attrs)):
                for m in rx.finditer(text):
                    out_id = f"{dst}.output.{m.group(1)}"
                    if out_id in by_id and (src, attr, dst) not in adj.get(out_id, ()):
                        adj.setdefault(out_id, []).append((src, attr, dst))
    return adj


def _check_id(conn: sqlite3.Connection, raw: str) -> str:
    ident = base_id(raw)
    if store.node_exists(conn, ident):
        return ident
    ids = [str(r["id"]) for r in store.load_nodes(conn)]
    raise QueryError(f"unknown node: {raw}", _suggest(ident, ids))


def _reach(
    conn: sqlite3.Connection,
    by_id: dict[str, NodeRecord],
    start: str,
    incoming: bool,
    depth: int,
    want: dict[str, str] | None = None,
) -> dict[str, Reached]:
    adj = _adjacency(conn, incoming, by_id)
    seen: dict[str, Reached] = {}
    queue: deque[tuple[str, int, str, str]] = deque([(start, 0, YES, "")])
    while queue:
        cur, d, state, why = queue.popleft()
        if d >= depth:
            continue
        for other, attr, dst in adj.get(cur, ()):
            if other == start or other in seen:
                continue
            nstate, nwhy = state, why
            if incoming and want and dst in want:
                verdict = _mention_state(by_id.get(other), attr, dst, want[dst])
                if verdict is None:
                    continue
                if verdict[0] == POSSIBLE and nstate == YES:
                    nstate, nwhy = POSSIBLE, f"{other}: {verdict[1]}"
            seen[other] = (d + 1, attr, nstate, nwhy)
            queue.append((other, d + 1, nstate, nwhy))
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


class Rows(list[Row]):
    """Query result rows plus the truncation notes of every entity examined, filtered out or not."""

    def __init__(self, items: list[Row] | None = None) -> None:
        super().__init__(items or [])
        self.notes: set[str] = set()


def query(conn: sqlite3.Connection, spec: QuerySpec, graph: _Graph | None = None) -> Rows:
    """`graph` lets a caller that runs many queries (wa audit) build the graph once."""
    if spec.kind is not None and spec.kind not in KINDS:
        raise QueryError(f"unknown --kind {spec.kind!r}; choose from {', '.join(KINDS)}")
    conds = [parse_where(w) for w in spec.where]
    if spec.depth < 1:
        raise QueryError(f"--depth must be at least 1, got {spec.depth}")
    graph = graph or _Graph(conn)
    reach: dict[str, Reached] | None = None
    if spec.refs_to is not None:
        reach = _reach(conn, graph.by_id, _check_id(conn, spec.refs_to), True, spec.depth, _want_indexes(spec.refs_to))
    if spec.refs_from is not None:
        down = _reach(conn, graph.by_id, _check_id(conn, spec.refs_from), False, spec.depth)
        if reach is None:
            reach = down
        else:
            both = reach
            reach = {k: (v[0], v[1], v[2] if v[2] == POSSIBLE else both[k][2], v[3] or both[k][3]) for k, v in down.items() if k in both}
    type_rx = _glob(spec.type) if spec.type else None
    name_rx = _glob(spec.name) if spec.name else None
    stack_rx = _glob(spec.stack) if spec.stack else None
    stack_of = {sid: path for path, sid in terragrunt.stack_paths(conn).items()}
    deployments: dict[str, dict[str, Any]] | None = None
    rows = Rows()
    incomplete = store.incomplete_codes(conn)
    if incomplete:
        rows.notes.add(f"snapshot incomplete ({', '.join(incomplete)}): files were left out, answers are possible")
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
            if e.truncated:
                rows.notes.add(e.truncated)
            if name_rx and name_rx.fullmatch(e.address) is None and name_rx.fullmatch(base.id) is None:
                continue
            if spec.module and not _module_ok(spec.module, base.module_path, e.mod_inst):
                continue
            root = terragrunt.stack_root_id(base)
            stack = stack_of.get(root, "")
            if stack_rx and (not stack or stack_rx.fullmatch(stack) is None):
                continue
            state, whys = evaluate_where(graph, e, conds) if conds else (YES, [])
            if state == NO:
                continue
            meta = terragrunt.stack_answers(base)
            if meta is not None:
                if deployments is None:
                    from infragraph_slicer import coverage  # lazy: coverage reads through this module

                    deployments = coverage.stack_deployments(conn, graph)
                meta = {**meta, "deployment": deployments.get(base.id)}
            elif stack and base.kind == "resource" and (scope := deploy.resource_scope(base.type, base.attrs)):
                meta = {"scope": scope}
            depth, via, rstate, rwhy = reach[base.id] if reach is not None else (0, "", YES, "")
            if rstate == POSSIBLE:
                state, whys = POSSIBLE, [rwhy, *whys]
            if e.possible:
                state, whys = POSSIBLE, [*whys, f"instance: {e.possible}"]
            if incomplete:
                state, whys = POSSIBLE, [*whys, "snapshot incomplete"]
            rows.append(
                Row(
                    e.address, base.id, base.kind, base.type, base.file, base.start_line,
                    state, tuple(whys), via, depth, e.truncated,
                    stack, terragrunt.stack_address(e.address, root) if stack else "",
                    meta,
                )
            )
    return rows


def attribute_states(graph: _Graph, address: str, attr: str) -> list[tuple[str, str]]:
    """What one attribute of one entity holds: ("value", text), ("unresolved", reason) or ("unset", "").

    Values are the stored ones (secrets were already scrubbed at sync); this decides nothing about secrecy."""
    _node, ents, ent = _find_entity(graph, address)
    e = ent or (ents[0] if ents else None)
    if e is None:
        return [("unset", "")]
    segs = split_attr(attr)
    if segs[0] not in e.node.attrs:
        return [("unset", "")]
    out: list[tuple[str, str]] = []
    for cand in _candidates(graph, e, e.node.attrs[segs[0]], segs[1:]):
        if cand.unresolved:
            out.append(("unresolved", str(cand.reason)))
            continue
        for v in cand.values:
            items = v if isinstance(v, list) else [v]
            for item in items:
                text = _norm(item)
                out.append(("unset", "") if item is None and not isinstance(v, list) else ("value", text if text is not None else "<structure>"))
    return out or [("unset", "")]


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


def _stack_note(row: Row, single: bool) -> str:
    if not row.stack:
        return ""
    address = row.stack_address if single else _INDEX_RE.sub("", row.stack_address)
    return f"  [stack {safe_inline(row.stack)}{': ' + safe_inline(address) if address else ''}]"


def truncation_notes(rows: list[Row]) -> list[str]:
    return sorted({r.truncated for r in rows if r.truncated} | set(getattr(rows, "notes", ())))


def render_query(rows: list[Row], spec: QuerySpec, fmt: str = "markdown", count: bool = False) -> str:
    bases = len({r.base for r in rows})
    notes = truncation_notes(rows)
    if count and fmt == "json":
        payload = {
            "count": len(rows),
            "nodes": bases,
            "possible": sum(1 for r in rows if r.match == POSSIBLE),
            **({"truncated": notes, "lower_bound": True} if notes else {}),
        }
        return safe_json_dumps(payload, indent=2) + "\n"
    if count:
        suffix = f" ({bases} node{'s' if bases != 1 else ''})" if bases != len(rows) else ""
        cut = f"  [TRUNCATED, count is a lower bound: {safe_inline('; '.join(notes))}]" if notes else ""
        return f"{len(rows)}{suffix}{cut}\n"
    if fmt == "ids":
        return "".join(f"{safe_inline(r.address)}\n" for r in rows)
    if fmt == "json":
        payload = {
            "count": len(rows),
            "possible": sum(1 for r in rows if r.match == POSSIBLE),
            **({"truncated": notes} if notes else {}),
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
                    **({"stack": r.stack, "stack_address": r.stack_address} if r.stack else {}),
                    **(r.stack_meta or {}),
                }
                for r in rows
            ],
        }
        return safe_json_dumps(payload, indent=2) + "\n"
    possible = sum(1 for r in rows if r.match == POSSIBLE)
    head = f"{len(rows)} results" + (f" ({possible} possible)" if possible else "")
    lines = [head]
    lines.extend(f"TRUNCATED: {safe_inline(n)}" for n in notes)
    groups: dict[str, list[Row]] = {}
    for row in rows:
        groups.setdefault(row.base, []).append(row)
    for base, group in groups.items():
        first = group[0]
        loc = f"{first.file}:{first.line}"
        kind = first.kind if first.kind == first.type else f"{first.kind}/{first.type}"
        if first.stack:
            # inside a stack every instance is its own line: the stack address carries the instance key
            for row in group:
                rloc = f"{row.file}:{row.line}"
                lines.append(
                    f"{safe_inline(row.address)}  {safe_inline(kind)}  {safe_inline(rloc)}{_stack_note(row, True)}"
                    f"{_via_note(row, spec)}{safe_inline(_where_note(row))}"
                )
            continue
        where = _stack_note(first, len(group) == 1)
        if len(group) == 1:
            lines.append(f"{safe_inline(first.address)}  {safe_inline(kind)}  {safe_inline(loc)}{where}{_via_note(first, spec)}{safe_inline(_where_note(first))}")
            continue
        shown = []
        for row in group[:8]:
            tail = row.address[len(base) :] if row.address.startswith(base) else row.address
            shown.append(safe_inline(tail or row.address) + ("?" if row.match == POSSIBLE else ""))
        more = f", +{len(group) - 8} more" if len(group) > 8 else ""
        lines.append(
            f"{safe_inline(base)}  {safe_inline(kind)}  {safe_inline(loc)}  x{len(group)}: {', '.join(shown)}{more}"
            f"{where}{_via_note(first, spec)}"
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


def _flatten(graph: _Graph, e: Entity, raw: Any, prefix: str, out: list[tuple[str, Any, values.Resolution]]) -> None:
    if isinstance(raw, dict) and raw:
        for key, item in raw.items():
            if not str(key).startswith("__"):
                _flatten(graph, e, item, f"{prefix}.{key}" if prefix else str(key), out)
    elif isinstance(raw, list) and raw and all(isinstance(x, dict) for x in raw):
        for i, item in enumerate(raw):
            _flatten(graph, e, item, prefix if len(raw) == 1 else f"{prefix}[{i}]", out)
    else:
        out.append((prefix, raw, _attr_resolution(graph, e, prefix, raw)))


def _attr_resolution(graph: _Graph, e: Entity, path: str, raw: Any) -> values.Resolution:
    """How show and coverage read one attribute. A policy attribute is read by the IAM authority exposure uses
    (its statements, each field resolved as the rules resolve it) and is resolved only when no field of any
    statement is a hole; when that reader does not see the whole value, the value resolver answers as before."""
    if e.base.kind == "resource" and path in iam.POLICY_ATTRS.get(e.base.type, ()):
        with graph.resolver.module_envs(e.stack):
            pairs = graph.attribute_statements(e.node, path, e.env)
        if pairs is not None:
            for index, (written, read) in enumerate(pairs, 1):
                holes = read.holes()
                if holes:
                    return values.failed(_hole_reason(graph, e, index, written, read, holes))
            return values.Resolution((iam.PolicyReading(tuple(read for _, read in pairs)),))
    return _resolve(graph, e, raw)


def _hole_reason(graph: _Graph, e: Entity, index: int, written: iam.Statement, read: iam.Statement, holes: list[str]) -> str:
    """Why a policy attribute is unresolved: the first hole's own reason, attributed to what computes it."""
    where = f"(statement {index}: {', '.join(holes)})"
    if not read.unresolved_reason and "condition keys" in holes:
        return f"condition key not evaluated: {read.interpolated_condition_keys()[0]} {where}"
    reason = read.unresolved_reason or "unknown value"
    if reason == "unknown value":
        fields: dict[str, list[Any]] = {
            "effect": [written.effect], "actions": list(written.actions), "not_actions": list(written.not_actions),
            "resources": list(written.resources), "not_resources": list(written.not_resources),
            "principals": [x for pair in written.principals for x in pair],
            "not_principals": [x for pair in written.not_principals for x in pair],
            "conditions": [written.conditions],
        }
        by = _computed_by(graph, e, [v for hole in holes for v in fields.get(hole, [])])
        if by:
            reason = f"known after apply, from {by}"
    return f"{reason} {where}"


def _computed_by(graph: _Graph, e: Entity, raw: Any) -> str:
    for ref in extract_refs(raw):
        target = graph.by_id.get(values.qualified_ref(ref, e.base.module_path))
        if target is not None and target.kind in ("resource", "data"):
            return target.id
    return ""


def _stack_input_of(graph: _Graph, module_path: str, var: str, depth: int = 0) -> dict[str, Any] | None:
    """Provenance entry of the stack input that feeds `var.<var>` in module `module_path` (through module calls)."""
    mod = graph.by_id.get(module_path) if module_path else None
    if mod is None or depth > 8:
        return None
    meta = mod.attrs.get(terragrunt.STACK_KEY)
    if isinstance(meta, dict):
        for entry in meta.get("inputs_provenance") or []:
            if isinstance(entry, dict) and entry.get("input") == var:
                return {**entry, "stack": str(meta.get("path", ""))}
        return None
    raw = mod.attrs.get(var)
    for ref in extract_refs(raw) if raw is not None else []:
        if ref.startswith("var."):
            hit = _stack_input_of(graph, mod.module_path, ref.split(".")[1], depth + 1)
            if hit is not None:
                return hit
    return None


def _stack_inputs(graph: _Graph, e: Entity, raw: Any) -> list[dict[str, Any]]:
    if not terragrunt.stack_root_id(e.base):
        return []
    found: dict[str, dict[str, Any]] = {}
    for ref in extract_refs(raw):
        if ref.startswith("var."):
            name = ref.split(".")[1]
            hit = _stack_input_of(graph, e.base.module_path, name)
            if hit is not None:
                found.setdefault(str(hit.get("input")), hit)
    return list(found.values())


RAW_LIMIT = 250
# A trust policy is read for its conditions (the OIDC `sub`); cutting it at 250 characters hides them.
TRUST_RAW_LIMIT = 4000
TRUST_ATTRS = frozenset({"assume_role_policy"})


def _strip_expr(raw: Any) -> str:
    if isinstance(raw, str):
        whole = values.whole_template_body(raw)
        return whole if whole is not None else raw
    return json.dumps(raw, default=str, separators=(",", ":"))


def _raw_text(raw: Any, full: bool, limit: int = RAW_LIMIT) -> tuple[str, bool]:
    """The stored expression of an attribute and whether it was cut. What is stored was already run through
    the sensitivity closure at sync (a secret is a marker, a reference to one keeps the reference only), so
    this only shortens it."""
    text = _strip_expr(raw)
    if full or len(text) <= limit:
        return text, False
    return text[:limit] + f"... [truncated, {len(text) - limit} more chars; use --full-raw]", True


def _attr_line(graph: _Graph, e: Entity, path: str, raw: Any, res: values.Resolution, full_raw: bool = False) -> dict[str, Any]:
    line = _attr_base(graph, e, path, raw, res, full_raw)
    inputs = _stack_inputs(graph, e, raw)
    if inputs:
        line["stack_inputs"] = inputs  # the stack inputs this value comes from, with where each was written
    return line


def _present(value: Any) -> Any:
    """Plain, printable form of a resolved value: account-id placeholders show their source, not their repr."""
    if isinstance(value, values.AccountArn):
        return value.display()
    if isinstance(value, values.AccountIdHole):
        return f"${{{value.source}}}"
    if isinstance(value, list):
        return [_present(v) for v in value]
    if isinstance(value, dict):
        return {k: _present(v) for k, v in value.items()}
    return value


def _attr_base(graph: _Graph, e: Entity, path: str, raw: Any, res: values.Resolution, full_raw: bool = False) -> dict[str, Any]:
    if res.unresolved:
        by = _computed_by(graph, e, raw) if res.reason == "unknown value" else ""
        reason = f"known after apply, from {by}" if by else res.reason
        text, cut = _raw_text(raw, full_raw, TRUST_RAW_LIMIT if path in TRUST_ATTRS else RAW_LIMIT)
        return {"path": path, "unresolved": reason, "refs": extract_refs(raw), "raw": text, **({"raw_truncated": True} if cut else {})}
    if len(res.values) == 1 and isinstance(res.values[0], iam.PolicyReading):
        return {"path": path, "statements": [_statement_view(s, e.base.id) for s in res.values[0].statements]}
    if len(res.values) == 1:
        return {"path": path, "value": _present(res.values[0])}
    return {"path": path, "possible_values": [_present(v) for v in res.values]}


def _statement_view(s: iam.Statement, owner: str) -> dict[str, Any]:
    """One resolved statement as show prints it: only the fields it has; `source` names the policy document it
    came from; `possible` marks a field that holds one of several values."""
    view: dict[str, Any] = {"effect": s.effect}
    for key, items in (("actions", s.actions), ("not_actions", s.not_actions), ("resources", s.resources), ("not_resources", s.not_resources)):
        if items:
            view[key] = list(items)
    for key, pairs, arns in (("principals", s.principals, s.account_arns), ("not_principals", s.not_principals, s.not_principal_arns)):
        grouped: dict[str, list[str]] = {}
        for ptype, pid in [*pairs, *(("AWS", _present(a)) for a in arns)]:
            grouped.setdefault(str(ptype), []).append(str(pid))
        if grouped:
            view[key] = grouped
    if s.conditions:
        view["conditions"] = _present(s.conditions)
    if s.possible:
        view["possible"] = True
    if s.source_node and s.source_node != owner:
        view["source"] = s.source_node
    return view


def _entity_attrs(graph: _Graph, e: Entity, full_raw: bool = False) -> list[dict[str, Any]]:
    out: list[tuple[str, Any, values.Resolution]] = []
    _flatten(graph, e, e.node.attrs, "", out)
    return [_attr_line(graph, e, path, raw, res, full_raw) for path, raw, res in out]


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
    note = ents[0].truncated if ents else ""
    raise QueryError(f"no such instance: {address}" + (f" ({note}; the list is incomplete)" if note else ""), shown)


def _module_chain(graph: _Graph, node: NodeRecord) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    mid = ""
    for name in node.module_path.split(".")[1::2] if node.module_path else []:
        mid = values.join_id(mid, f"module.{name}")
        mod = graph.by_id.get(mid)
        if mod is not None:
            chain.append({"id": mid, "file": mod.file, "line": mod.start_line, "source": str(mod.attrs.get("source", ""))})
    return chain


def show(conn: sqlite3.Connection, address: str, full_raw: bool = False) -> dict[str, Any]:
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
    stack = terragrunt.stack_summary(node)
    from infragraph_slicer import coverage  # lazy: coverage reads through this module

    if stack is not None:
        payload["stack"] = stack  # the stack node itself: its Terragrunt summary
        payload["deployment"] = coverage.stack_deployments(conn, graph, only=node.id).get(node.id)
    else:
        root = terragrunt.stack_root_id(node)
        path = {sid: p for p, sid in terragrunt.stack_paths(conn).items()}.get(root, "") if root else ""
        if path:
            payload["stack"] = path
            payload["stack_address"] = terragrunt.stack_address(address, root)
            scope = deploy.resource_scope(node.type, node.attrs) if node.kind == "resource" else ""
            if scope:
                payload["scope"] = scope
                dep = coverage.stack_deployments(conn, graph, only=root).get(root) or {}
                payload["deployment"] = {
                    "account": dep.get("account"),
                    "region": {"value": "global"} if scope == deploy.GLOBAL else dep.get("region"),
                    **({"region_note": "S3 bucket names are global; the bucket itself lives in the provider region"} if scope == deploy.GLOBAL_NAME else {}),
                    "verification": dep.get("verification"),
                }
    if node.kind == "variable" and node.module_path:
        fed = _stack_input_of(graph, node.module_path, node.name)
        if fed is not None:
            payload["stack_input"] = fed
    if ent is None:
        payload["instances"] = [e.address for e in ents]
        if ents and ents[0].truncated:
            payload["truncated"] = ents[0].truncated
        attrs = _entity_attrs(graph, ents[0], full_raw) if ents else []
        for other in ents[1:]:
            theirs = {a["path"]: a for a in _entity_attrs(graph, other, full_raw)}
            for a in attrs:
                if theirs.get(a["path"]) != a:
                    a["varies"] = True
        payload["attributes"] = attrs
    else:
        payload["attributes"] = _entity_attrs(graph, ent, full_raw)
        if ent.repeated:
            payload["instance"] = ent.address
        if ent.possible:
            payload["possible"] = ent.possible
        if ent.truncated:
            payload["truncated"] = ent.truncated
    out: list[dict[str, Any]] = []
    inc: list[dict[str, Any]] = []
    edges = store.load_edges(conn)
    line_of: dict[str, int] = {}
    for edge in edges:
        if edge["src"] == node.id and int(edge["line"]):
            line_of[str(edge["attr"])] = min(int(edge["line"]), line_of.get(str(edge["attr"]), 1 << 30))
    for a in payload["attributes"]:
        if "unresolved" in a:  # where the expression sits, next to its stored text: the attribute's own line when a reference gave one
            a["file"] = node.file
            a["line"] = line_of.get(re.split(r"[.\[]", str(a["path"]), maxsplit=1)[0], node.start_line)
    for edge in edges:
        item = {"attr": str(edge["attr"]), "kind": str(edge["kind"]), "line": int(edge["line"])}
        if edge["src"] == node.id:
            out.append({**item, "node": str(edge["dst"])})
        if edge["dst"] == node.id:
            inc.append({**item, "node": str(edge["src"])})
    payload["refs_out"] = sorted(out, key=lambda r: (r["line"], r["attr"], r["node"]))
    payload["refs_in"] = sorted(inc, key=lambda r: (r["node"], r["attr"]))
    return payload


def _where_set(entry: dict[str, Any]) -> str:
    """`set at file:line [via chain]` for one provenance entry (several sources: `combined from ...`)."""
    si = safe_inline
    sources = [x for x in entry.get("sources") or [] if isinstance(x, dict)]
    parts = []
    for src in sources:
        via = src.get("via") or []
        parts.append(f"{si(src.get('file'))}:{src.get('line')}" + (f" [via {' > '.join(si(v) for v in via)}]" if via else ""))
    if not parts:
        parts = [f"{si(entry.get('file'))}:{entry.get('line')}"]
    text = ("set at " if len(parts) == 1 else f"combined from {len(parts)} places: ") + "; ".join(parts)
    if entry.get("unresolved"):
        text += f"  UNRESOLVED ({si(entry['unresolved'])})"
    return text


def _fmt_attr(a: dict[str, Any]) -> str:
    path = safe_inline(a["path"])
    if "unresolved" in a:
        refs = a.get("refs") or []
        text = f"{path} = UNRESOLVED ({safe_inline(a['unresolved'])})" + (f" at {safe_inline(a['file'])}:{a['line']}" if "file" in a else "") + (f": {safe_inline(a['raw'], limit=1 << 30)}" if "raw" in a else "")  # already bounded when it was cut
        if refs:
            text += f"  [via {', '.join(safe_inline(r) for r in refs)}]"
    elif "statements" in a:
        n = len(a["statements"])
        text = f"{path} = {n} statement{'' if n == 1 else 's'} (as exposure reads them)" + ("  (varies by instance)" if a.get("varies") else "")
        for st in a["statements"]:
            text += "\n      - " + safe_inline(json.dumps(st, ensure_ascii=False, separators=(",", ":"), default=str))
    elif "possible_values" in a:
        vals = " | ".join(safe_inline(_fmt_value(v)) for v in a["possible_values"])
        text = f"{path} = one of: {vals}"
    else:
        text = f"{path} = {safe_inline(_fmt_value(a['value']))}" + ("  (varies by instance)" if a.get("varies") else "")
    for fed in a.get("stack_inputs") or []:
        text += f"\n      value from stack input {safe_inline(fed.get('input'))} {_where_set(fed)}"
    return text


def _stack_lines(stack: dict[str, Any]) -> list[str]:
    si = safe_inline
    out = [f"terragrunt stack: {si(stack.get('path', ''))}"]
    raw = stack.get("source")
    kind = stack.get("source_kind", "")
    out.append(f"  source: {si(raw) if raw else si(kind)}")
    mapping = stack.get("mapping")
    if isinstance(mapping, dict):
        want = mapping.get("requested_ref")
        out.append(
            f"  mapped: {si(mapping.get('kind'))} checkout {si(stack.get('mapped_checkout'))}"
            f" (prefix {si(mapping.get('prefix'))}, requested ref {si(want) if want else '(none)'}"
            + (f", asserted ref {si(mapping['ref'])}" if mapping.get("ref") else "")
            + ")"
        )
    if stack.get("substitute"):
        out.append(f"  POSSIBLE: {si(stack['substitute'])}; every value and finding from this stack is possible, proofs withheld")
    for inc in stack.get("includes") or []:
        flags = ", ".join(x for x in (inc.get("merge_strategy"), "expose" if inc.get("expose") else "") if x)
        status = "" if inc.get("status") == "ok" else f" [{si(inc.get('status'))}]"
        out.append(f"  include {si(inc.get('name') or '(unnamed)')}: {si(inc.get('path') or '?')} ({si(flags)}){status}")
    for dep in stack.get("dependencies") or []:
        label = f"dependency {dep['name']}" if dep.get("kind") == "dependency" else "dependencies.paths"
        target = dep.get("target")
        out.append(f"  {si(label)}: {si(target) if target else 'UNRESOLVED ' + si(dep.get('unresolved') or '')}")
    for gen in stack.get("generates") or []:
        out.append(f"  generate {si(gen['label'])}: {si(gen['path'])} (contents not evaluated; findings from that file are possible)")
    if stack.get("var_overrides"):
        out.append("  variables set outside inputs (UNRESOLVED): " + ", ".join(si(v) for v in stack["var_overrides"]))
    remote = stack.get("remote_state")
    if isinstance(remote, dict):
        where = f" ({si(remote.get('file'))}:{remote.get('line')})" if remote.get("file") else ""
        out.append(f"  remote_state backend: {si(remote.get('backend'))}{where}")
        for key, val in (remote.get("config") or {}).items():
            out.append(f"    {si(key)} = {si(_fmt_value(val))}")
        if remote.get("config_unresolved"):
            out.append(f"    config UNRESOLVED ({si(remote['config_unresolved'])})")
    for prov in stack.get("providers") or []:
        if prov.get("unresolved"):
            out.append(f"  provider (generate {si(prov.get('generate'))}, {si(prov.get('file'))}:{prov.get('line')}): UNRESOLVED ({si(prov['unresolved'])})")
            continue
        fields = [f"{k} = {si(_fmt_value(prov[k]))}" for k in ("alias", "region", "allowed_account_ids", "forbidden_account_ids") if k in prov]
        if isinstance(prov.get("assume_role"), dict):
            fields.append(f"assume_role.role_arn = {si(_fmt_value(prov['assume_role'].get('role_arn')))}")
        if "default_tags" in prov:
            fields.append(f"default_tags keys = {si(_fmt_value(prov['default_tags']))}")
        out.append(
            f"  provider {si(prov.get('name'))} (generate {si(prov.get('generate'))}, {si(prov.get('file'))}:{prov.get('line')})"
            + (": " + ", ".join(fields) if fields else "")
        )
    sprov = stack.get("source_provenance")
    if isinstance(sprov, dict):
        out.append(f"  terraform.source {_where_set(sprov)}")
    provs = [p for p in stack.get("inputs_provenance") or [] if isinstance(p, dict)]
    if provs:
        out.append("  inputs:")
        for p in provs:
            note = f"  (ignored: {si(p['ignored'])})" if p.get("ignored") else ""
            out.append(f"    {si(p.get('input'))} {_where_set(p)}{note}")
    elif stack.get("inputs_provenance_unresolved"):
        out.append(f"  inputs UNRESOLVED as a whole ({si(stack['inputs_provenance_unresolved'])})")
    if stack.get("inputs_unbound"):
        out.append("  inputs not declared by the module (ignored): " + ", ".join(si(n) for n in stack["inputs_unbound"]))
    return out


def _fact_text(fact: Any) -> str:
    if not isinstance(fact, dict):
        return "?"
    where = f" (written at {safe_inline(fact['file'])}:{fact['line']}" if fact.get("file") else ""
    srcs = [f"{safe_inline(x.get('file'))}:{x.get('line')}" for x in (fact.get("sources") or [])[:3]]
    if where and srcs:
        where += "; from " + ", ".join(srcs)
    return safe_inline(deploy.short(fact)) + (where + ")" if where else "")


def _deployment_lines(dep: dict[str, Any]) -> list[str]:
    out = [f"  account: {_fact_text(dep.get('account'))}", f"  region: {_fact_text(dep.get('region'))}"]
    backend = dep.get("state_backend")
    if isinstance(backend, dict):
        if backend.get("unresolved"):
            out.append(f"  state backend: UNRESOLVED ({safe_inline(backend['unresolved'])})")
        else:
            out.append(f"  state backend: {safe_inline(backend.get('backend'))} bucket {_fact_text(backend.get('bucket'))}, region {_fact_text(backend.get('region'))} (where state lives, not where resources deploy)")
    for alias in dep.get("aliases") or []:
        out.append(f"  provider alias {safe_inline(alias['alias'])}: account {_fact_text(alias.get('account'))}, region {_fact_text(alias.get('region'))}")
    if isinstance(dep.get("verification"), dict):
        out.append(f"  not live-verified: {safe_inline(dep['verification'].get('note'))}")
    return out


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
    if isinstance(payload.get("stack"), dict):
        lines.extend(_stack_lines(payload["stack"]))
        if isinstance(payload.get("deployment"), dict):
            lines.append("deployment (static):")
            lines.extend(_deployment_lines(payload["deployment"]))
    elif payload.get("stack"):
        lines.append(f"stack: {safe_inline(payload['stack'])}" + (f"  stack address: {safe_inline(payload['stack_address'])}" if payload.get("stack_address") else ""))
    if payload.get("scope"):
        dep = payload.get("deployment") or {}
        lines.append(f"scope: {safe_inline(payload['scope'])}; account {_fact_text(dep.get('account'))}, region {_fact_text(dep.get('region'))}")
    if isinstance(payload.get("stack_input"), dict):
        fed = payload["stack_input"]
        lines.append(f"fed by stack input {safe_inline(fed.get('input'))} {_where_set(fed)}")
    if payload["module_chain"]:
        chain = " > ".join(
            f"{safe_inline(m['id'])} ({safe_inline(m['file'])}:{m['line']}, source {safe_inline(m['source'])})"
            for m in payload["module_chain"]
        )
        lines.append(f"module chain: {chain}")
    if "instances" in payload:
        insts = payload["instances"]
        lines.append(f"instances ({len(insts)}): " + ", ".join(safe_inline(i) for i in insts[:12]) + (f", +{len(insts) - 12} more" if len(insts) > 12 else ""))
    if payload.get("truncated"):
        lines.append(f"TRUNCATED: {safe_inline(payload['truncated'])}")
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
