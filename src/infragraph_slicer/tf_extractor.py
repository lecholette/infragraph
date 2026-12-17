"""Terraform/OpenTofu .tf extraction into graph nodes and edges."""

from __future__ import annotations

import contextvars
import json
from collections import deque
import os
import re
import sqlite3
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import hcl2
from lark.exceptions import LarkError

from infragraph_slicer import __version__
from infragraph_slicer import cli_extractor, confine, plan_ingest, store, values
from infragraph_slicer.refs import extract_refs_with_meta
from infragraph_slicer.store import (
    DiagnosticRecord,
    EdgeRecord,
    FileRecord,
    NodeRecord,
)

META_KEYS = frozenset({"__is_block__", "__start_line__", "__end_line__"})
NON_INPUT_ATTRS = frozenset(
    {"source", "version", "providers", "count", "for_each", "depends_on", "__stack__"}
)
SKIP_DIRS = frozenset({".terraform", ".infragraph", "__pycache__"})
SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|private_key|access_key|api_?key|credential|connection_string|(?:^|[_-])(?:pass|pwd)(?:$|[_-]))",
    re.IGNORECASE,
)
NON_SECRET_KEYS = frozenset({"http_tokens"})
REDACTED = "<redacted>"
SERIALIZATION_OPTIONS = hcl2.utils.SerializationOptions(
    with_meta=True, strip_string_quotes=True
)
DERIVED_CODES = (
    "UNRESOLVED_REF",
    "DYNAMIC_REF",
    "CLI_DYNAMIC_ARG",
    "CLI_UNRESOLVED_TARGET",
    "TG_DEPENDENCY_MISSING",
)


def safe_parse_message(exc: BaseException) -> str:
    """A parse-failure description that never quotes source text (it may sit next to a secret)."""
    if isinstance(exc, UnicodeDecodeError):
        return "file is not valid UTF-8"
    where = ""
    line = getattr(exc, "line", None)
    column = getattr(exc, "column", None)
    if isinstance(line, int) and line > 0:
        where = f" at line {line}" + (f", column {column}" if isinstance(column, int) and column > 0 else "")
    return f"syntax error ({type(exc).__name__}){where}"


def unquote_label(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _block_lines(body: dict[str, Any]) -> tuple[int, int]:
    start = int(body.get("__start_line__", 0) or 0)
    end = int(body.get("__end_line__", start) or start)
    return start, end


_SENSITIVE_FN_RE = re.compile(r"(?<![A-Za-z0-9_])sensitive\s*\(")


def redact_keeping_refs(value: Any) -> str:
    """The redaction marker for `value`; references it holds survive (as `${ref}`) so edges stay.

    Nothing literal from `value` is kept, so the marker can be stored and printed freely."""
    info = extract_refs_with_meta(value)
    parts = [f"${{{ref}}}" for ref in info.refs]
    if info.uses_each:
        parts.append("${each.key}")
    if info.uses_count:
        parts.append("${count.index}")
    return REDACTED + "".join(parts)


def is_redacted(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(REDACTED)


def _clean_value(value: Any) -> Any:
    if isinstance(value, dict):
        return _clean_dict(value)
    if isinstance(value, list):
        return [_clean_value(item) for item in value]
    if isinstance(value, str) and "${" in value and _SENSITIVE_FN_RE.search(value):
        return redact_keeping_refs(value)  # sensitive(...) wraps a secret: never persist it
    return value


_PLAIN_FLAG_RE = re.compile(r"^(?:\$\{)?\s*(?:true|false)\s*\}?$")


def _is_plain_flag(value: Any) -> bool:
    """A boolean is a switch, not a secret, whatever its attribute is called (numbers still redact)."""
    if isinstance(value, bool):
        return True
    return isinstance(value, str) and _PLAIN_FLAG_RE.match(value) is not None


def _clean_dict(body: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in body.items():
        if key in META_KEYS:
            continue
        if (
            isinstance(key, str)
            and key not in NON_SECRET_KEYS
            and SENSITIVE_KEY_RE.search(key)
            and not _is_plain_flag(value)
        ):
            out[unquote_label(key)] = redact_keeping_refs(value)
        else:
            out[str(key)] = _clean_value(value)
    return out


def _join(prefix: str, ident: str) -> str:
    return f"{prefix}.{ident}" if prefix else ident


def _skip_dir(name: str) -> bool:
    return name.startswith(".") or name in SKIP_DIRS


def _is_remote_source(source: str) -> bool:
    return not (
        source.startswith("./") or source.startswith("../") or source.startswith("/")
    )


def _make_node(
    node_id: str,
    kind: str,
    node_type: str,
    name: str,
    module_prefix: str,
    rel_path: str,
    body: dict[str, Any],
    attrs: dict[str, Any],
) -> NodeRecord:
    start, end = _block_lines(body)
    return NodeRecord(
        id=node_id,
        kind=kind,
        type=node_type,
        name=name,
        module_path=module_prefix,
        file=rel_path,
        start_line=start,
        end_line=end,
        attrs=attrs,
    )


def _collect_typed(
    blocks: list[dict[str, Any]] | None,
    kind: str,
    prefix: str,
    rel_path: str,
) -> list[NodeRecord]:
    nodes: list[NodeRecord] = []
    for block in blocks or []:
        for type_raw, named in block.items():
            if type_raw in META_KEYS or not isinstance(named, dict):
                continue
            node_type = unquote_label(str(type_raw))
            for name_raw, body in named.items():
                if name_raw in META_KEYS or not isinstance(body, dict):
                    continue
                name = unquote_label(str(name_raw))
                ident = f"{node_type}.{name}" if kind == "resource" else f"data.{node_type}.{name}"
                nodes.append(
                    _make_node(
                        _join(prefix, ident),
                        kind,
                        node_type,
                        name,
                        prefix,
                        rel_path,
                        body,
                        _clean_dict(body),
                    )
                )
    return nodes


def _collect_simple(
    blocks: list[dict[str, Any]] | None,
    kind: str,
    singular_type: str,
    prefix: str,
    rel_path: str,
) -> list[NodeRecord]:
    nodes: list[NodeRecord] = []
    for block in blocks or []:
        for name_raw, body in block.items():
            if name_raw in META_KEYS or not isinstance(body, dict):
                continue
            name = unquote_label(str(name_raw))
            attrs = _clean_dict(body)
            if singular_type == "variable" and attrs.get("sensitive") is True:
                if "default" in attrs:
                    attrs["default"] = REDACTED
            if singular_type == "output" and attrs.get("sensitive") is True and "value" in attrs:
                if not is_redacted(attrs["value"]):
                    attrs["value"] = redact_keeping_refs(attrs["value"])
            id_kind = "var" if kind == "variable" else kind
            nodes.append(
                _make_node(
                    _join(prefix, f"{id_kind}.{name}"),
                    kind,
                    singular_type,
                    name,
                    prefix,
                    rel_path,
                    body,
                    attrs,
                )
            )
    return nodes


def _collect_locals(
    blocks: list[dict[str, Any]] | None, prefix: str, rel_path: str
) -> list[NodeRecord]:
    nodes: list[NodeRecord] = []
    for block in blocks or []:
        for name_raw, value in block.items():
            if name_raw in META_KEYS:
                continue
            name = unquote_label(str(name_raw))
            nodes.append(
                _make_node(
                    _join(prefix, f"local.{name}"),
                    "local",
                    "local",
                    name,
                    prefix,
                    rel_path,
                    block,
                    {"value": _clean_value(value)},
                )
            )
    return nodes


def _collect_providers(
    blocks: list[dict[str, Any]] | None, prefix: str, rel_path: str
) -> list[NodeRecord]:
    nodes: list[NodeRecord] = []
    for block in blocks or []:
        for name_raw, body in block.items():
            if name_raw in META_KEYS or not isinstance(body, dict):
                continue
            pname = unquote_label(str(name_raw))
            attrs = _clean_dict(body)
            alias_raw = attrs.get("alias")
            alias = unquote_label(alias_raw) if isinstance(alias_raw, str) else None
            ident = f"provider.{pname}" + (f".{alias}" if alias else "")
            nodes.append(
                _make_node(
                    _join(prefix, ident),
                    "provider",
                    pname,
                    alias or pname,
                    prefix,
                    rel_path,
                    body,
                    attrs,
                )
            )
    return nodes


def _normalize_source(source: str) -> str:
    """Canonical form for comparing a .tf module source with a modules.json Source."""
    s = source.strip()
    for host in ("registry.terraform.io/", "registry.opentofu.org/"):
        if s.startswith(host):
            s = s[len(host) :]
    return s


def load_registry_modules(root_path: Path) -> dict[str, tuple[Path, str]]:
    """Map modules.json Key -> (absolute Dir, Source) (written by terraform/tofu init).

    Only entries whose Dir stays inside <root>/.terraform/modules are trusted, and the manifest
    and that directory must themselves resolve inside the sync boundary."""
    ctx = confine.current()
    boundary = ctx.boundary if ctx is not None else confine.sync_boundary(root_path)
    manifest = root_path / ".terraform" / "modules" / "modules.json"
    read = confine.read_confined(manifest, boundary)
    if read.data is None:
        return {}
    try:
        data = json.loads(read.data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}
    entries = data.get("Modules") if isinstance(data, dict) else None
    allowed = (root_path / ".terraform" / "modules").resolve()
    if not allowed.is_relative_to(boundary):
        return {}
    out: dict[str, tuple[Path, str]] = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not entry.get("Key") or not entry.get("Dir"):
            continue
        target = (root_path / str(entry["Dir"])).resolve()
        if target.is_dir() and target.is_relative_to(allowed):
            out[str(entry["Key"])] = (target, str(entry.get("Source") or ""))
    return out


def declared_variables(target_dir: Path) -> dict[str, bool]:
    """variable name -> declared `sensitive = true`, from a module directory's top-level .tf files.

    The one reader of a module's declarations (Terraform module calls and Terragrunt stacks alike):
    confined, read before the caller's node is stored, cached per directory for the sync."""
    ctx = confine.current()
    if ctx is not None and target_dir in ctx.declared_dirs:
        return ctx.declared_dirs[target_dir]
    boundary = ctx.boundary if ctx is not None else confine.sync_boundary(target_dir)
    found: dict[str, bool] = {}
    try:
        files = sorted(p for p in target_dir.iterdir() if p.suffix == ".tf" and not p.is_dir())
    except OSError:
        files = []
    for path in files:
        read = confine.read_confined(path, boundary, None, confine.extra_roots())
        if read.data is None:
            continue
        try:
            data = hcl2.loads(read.data.decode("utf-8"), serialization_options=SERIALIZATION_OPTIONS)
        except Exception:  # noqa: BLE001 - untrusted input must never raise
            continue
        for block in data.get("variable") or []:
            for name_raw, body in block.items():
                if name_raw in META_KEYS or not isinstance(body, dict):
                    continue
                name = unquote_label(str(name_raw))
                found[name] = found.get(name, False) or body.get("sensitive") is True
    if ctx is not None:
        ctx.declared_dirs[target_dir] = found
    return found


def _sensitive_input_names(target_dir: Path) -> frozenset[str]:
    """Names of the variables a module directory declares `sensitive = true`."""
    return frozenset(name for name, sensitive in declared_variables(target_dir).items() if sensitive)


def _module_key(node_id: str) -> str:
    return ".".join(node_id.split(".")[1::2])


def _collect_modules(
    blocks: list[dict[str, Any]] | None,
    prefix: str,
    rel_path: str,
    base_dir: Path,
    diagnostics: list[DiagnosticRecord],
    registry: dict[str, tuple[Path, str]] | None = None,
) -> list[NodeRecord]:
    nodes: list[NodeRecord] = []
    for block in blocks or []:
        for name_raw, body in block.items():
            if name_raw in META_KEYS or not isinstance(body, dict):
                continue
            name = unquote_label(str(name_raw))
            attrs = _clean_dict(body)
            source = attrs.get("source", "")
            source_str = source if isinstance(source, str) else str(source)
            attrs["source"] = source_str
            remote = _is_remote_source(source_str)
            mapped = (registry or {}).get(_module_key(_join(prefix, f"module.{name}")))
            if (
                remote
                and mapped is not None
                and _normalize_source(mapped[1]) == _normalize_source(source_str)
            ):
                attrs["registry_source"] = source_str
                rel_dir = os.path.relpath(mapped[0], base_dir)
                source_str = rel_dir if rel_dir.startswith("..") else f"./{rel_dir}"
                attrs["source"] = source_str
                remote = False
            attrs["remote"] = remote
            if not remote and not _outside_repo(base_dir, base_dir / source_str):
                for key in _sensitive_input_names((base_dir / source_str).resolve()):
                    if key in attrs and key not in NON_INPUT_ATTRS and not is_redacted(attrs[key]):
                        attrs[key] = redact_keeping_refs(attrs[key])  # bound to a sensitive variable
            node = _make_node(
                _join(prefix, f"module.{name}"),
                "module",
                "module",
                name,
                prefix,
                rel_path,
                body,
                attrs,
            )
            nodes.append(node)
            if remote:
                diagnostics.append(
                    DiagnosticRecord(
                        rel_path,
                        node.start_line,
                        "REMOTE_MODULE",
                        f"remote module source not fetched: {source_str}",
                    )
                )
            elif _outside_repo(base_dir, base_dir / source_str):
                diagnostics.append(
                    DiagnosticRecord(
                        rel_path,
                        node.start_line,
                        "MODULE_OUTSIDE_REPO",
                        f"module source outside the enclosing repository, not followed: {source_str}",
                    )
                )
            elif not (base_dir / source_str).resolve().is_dir():
                diagnostics.append(
                    DiagnosticRecord(
                        rel_path,
                        node.start_line,
                        "MODULE_NOT_FOUND",
                        f"module source directory not found: {source_str}",
                    )
                )
    return nodes


def parse_tf_file(
    path: Path,
    rel_path: str,
    module_prefix: str,
    registry: dict[str, tuple[Path, str]] | None = None,
) -> tuple[list[NodeRecord], list[DiagnosticRecord]]:
    """Parse one .tf file (read through the confinement helper) into nodes and diagnostics."""
    read = confine.read_sync(path)
    if read.data is None:
        return [], [DiagnosticRecord(rel_path, 0, read.code, read.message)]
    return parse_tf_bytes(read.data, path, rel_path, module_prefix, registry)


def parse_tf_bytes(
    raw: bytes,
    path: Path,
    rel_path: str,
    module_prefix: str,
    registry: dict[str, tuple[Path, str]] | None = None,
) -> tuple[list[NodeRecord], list[DiagnosticRecord]]:
    """Parse already-read .tf bytes into nodes and structural diagnostics."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [], [DiagnosticRecord(rel_path, 0, "PARSE_ERROR", safe_parse_message(exc))]
    return parse_tf_text(text, rel_path, module_prefix, path.parent, registry)


def parse_tf_text(
    text: str,
    rel_path: str,
    module_prefix: str,
    base_dir: Path,
    registry: dict[str, tuple[Path, str]] | None = None,
) -> tuple[list[NodeRecord], list[DiagnosticRecord]]:
    """Parse Terraform source text (a file, or a Terragrunt-generated file) into nodes."""
    try:
        data = hcl2.loads(text, serialization_options=SERIALIZATION_OPTIONS)
    except Exception as exc:  # noqa: BLE001 - untrusted input must never raise
        return [], [DiagnosticRecord(rel_path, 0, "PARSE_ERROR", safe_parse_message(exc))]
    diagnostics: list[DiagnosticRecord] = []
    nodes: list[NodeRecord] = []
    nodes += _collect_typed(data.get("resource"), "resource", module_prefix, rel_path)
    nodes += _collect_typed(data.get("data"), "data", module_prefix, rel_path)
    nodes += _collect_simple(
        data.get("variable"), "variable", "variable", module_prefix, rel_path
    )
    nodes += _collect_simple(
        data.get("output"), "output", "output", module_prefix, rel_path
    )
    nodes += _collect_locals(data.get("locals"), module_prefix, rel_path)
    nodes += _collect_providers(data.get("provider"), module_prefix, rel_path)
    nodes += _collect_modules(
        data.get("module"), module_prefix, rel_path, base_dir, diagnostics, registry
    )
    return nodes, diagnostics


def _strip_expr(value: str) -> str:
    text = value.strip()
    if text.startswith("${") and text.endswith("}"):
        text = text[2:-1]
    return unquote_label(text).strip()


def _resolve_ref(ref: str, prefix: str, node_ids: set[str]) -> str | None:
    candidate = _join(prefix, ref)
    if ref.startswith("module."):
        parts = ref.split(".")
        if len(parts) == 3:
            candidate = _join(prefix, f"module.{parts[1]}.output.{parts[2]}")
        elif len(parts) == 2:
            candidate = _join(prefix, ref)
    return candidate if candidate in node_ids else None


def _iter_attr_refs(
    node: NodeRecord, skip: frozenset[str]
) -> Iterator[tuple[str, list[str], bool]]:
    for attr, value in node.attrs.items():
        if attr in skip or attr in META_KEYS:
            continue
        info = extract_refs_with_meta(value)
        # each/count bound by this node's own for_each/count are expanded by the
        # value resolver; they never hide a reference (addresses are static).
        unbound = (info.uses_each and "for_each" not in node.attrs) or (
            info.uses_count and "count" not in node.attrs
        )
        if info.refs or unbound:
            yield attr, info.refs, unbound


def _attr_line(lines: list[str], node: NodeRecord, attr: str) -> int:
    if not attr:
        return node.start_line
    name = re.escape(attr)
    assign = re.compile(rf"^\s*{name}\s*=")
    nested = re.compile(rf"^\s*{name}\s*\{{")
    start = max(0, node.start_line - 1)
    end = min(len(lines), node.end_line)
    for idx in range(start, end):
        line = lines[idx]
        if assign.match(line) or nested.match(line):
            return idx + 1
    return node.start_line


def _line_resolver(
    root_path: Path | None,
) -> Any:
    cache: dict[str, list[str]] = {}

    def resolve(node: NodeRecord, attr: str) -> int:
        if root_path is None or not attr:
            return node.start_line
        if node.file not in cache:
            text = confine.read_text_confined(Path(root_path) / node.file)
            cache[node.file] = text.splitlines() if text is not None else []
        return _attr_line(cache[node.file], node, attr)

    return resolve


def _resolve_regular_node(
    node: NodeRecord, node_ids: set[str], line_for: Any
) -> tuple[list[EdgeRecord], list[DiagnosticRecord]]:
    edges: list[EdgeRecord] = []
    diags: list[DiagnosticRecord] = []
    for attr, refs, dynamic in _iter_attr_refs(node, frozenset({"provider", "source"})):
        if dynamic:
            diags.append(
                DiagnosticRecord(
                    node.file, node.start_line, "DYNAMIC_REF", f"{node.id}.{attr}"
                )
            )
        for ref in refs:
            resolved = _resolve_ref(ref, node.module_path, node_ids)
            if resolved is None:
                diags.append(
                    DiagnosticRecord(
                        node.file,
                        node.start_line,
                        "UNRESOLVED_REF",
                        f"{node.id}.{attr} -> {ref}",
                    )
                )
                continue
            kind = "DEPENDS_ON" if attr == "depends_on" else "REFERENCES"
            if ref.startswith("module.") and kind == "REFERENCES":
                kind = "MODULE_OUTPUT"
            edge_line = int(line_for(node, attr))
            edges.append(
                EdgeRecord(node.id, resolved, kind, attr, node.file, edge_line)
            )
    return edges, diags


def _resolve_module_node(
    node: NodeRecord, node_ids: set[str], line_for: Any
) -> tuple[list[EdgeRecord], list[DiagnosticRecord]]:
    if node.attrs.get("remote") is True:
        return [], []
    edges: list[EdgeRecord] = []
    diags: list[DiagnosticRecord] = []
    for attr, refs, dynamic in _iter_attr_refs(node, NON_INPUT_ATTRS):
        if dynamic:
            diags.append(
                DiagnosticRecord(
                    node.file, node.start_line, "DYNAMIC_REF", f"{node.id}.{attr}"
                )
            )
        input_id = f"{node.id}.var.{attr}"
        for ref in refs:
            resolved = _resolve_ref(ref, node.module_path, node_ids)
            if resolved is None or input_id not in node_ids:
                target = ref if resolved is None else input_id
                diags.append(
                    DiagnosticRecord(
                        node.file,
                        node.start_line,
                        "UNRESOLVED_REF",
                        f"{node.id}.{attr} -> {target}",
                    )
                )
                continue
            edge_line = int(line_for(node, attr))
            edges.append(
                EdgeRecord(
                    resolved, input_id, "MODULE_INPUT", attr, node.file, edge_line
                )
            )
            if ref.startswith("module."):
                edges.append(
                    EdgeRecord(
                        node.id, resolved, "MODULE_OUTPUT", attr, node.file, edge_line
                    )
                )
    return edges, diags


def _explicit_provider_id(node: NodeRecord) -> str | None:
    raw = node.attrs.get("provider")
    if not isinstance(raw, str):
        return None
    parts = _strip_expr(raw).split(".")
    if not parts[0]:
        return None
    suffix = parts[1] if len(parts) == 2 and parts[1] else None
    ident = f"provider.{parts[0]}" + (f".{suffix}" if suffix else "")
    return _join(node.module_path, ident)


def _provided_by_edges(node: NodeRecord, node_ids: set[str]) -> list[EdgeRecord]:
    if node.kind not in ("resource", "data"):
        return []
    pid = _explicit_provider_id(node)
    if pid is None:
        pname = node.type.split("_")[0] if "_" in node.type else node.type
        pid = _join(node.module_path, f"provider.{pname}")
    if pid not in node_ids:
        return []
    return [EdgeRecord(node.id, pid, "PROVIDED_BY", "", node.file, node.start_line)]


def resolve_graph(
    nodes: list[NodeRecord],
    root_path: Path | None = None,
) -> tuple[list[EdgeRecord], list[DiagnosticRecord]]:
    """Resolve references across all nodes into edges and diagnostics."""
    node_ids = {n.id for n in nodes}
    line_for = _line_resolver(root_path)
    edges: list[EdgeRecord] = []
    diags: list[DiagnosticRecord] = []
    from infragraph_slicer import terragrunt

    stack_edges, stack_diags = terragrunt.stack_graph_edges(nodes)
    edges.extend(stack_edges)
    diags.extend(stack_diags)
    for node in nodes:
        if node.kind == "module":
            e, d = _resolve_module_node(node, node_ids, line_for)
        elif node.kind == "cli_call":
            e, d = cli_extractor.resolve_cli_edges(node, nodes)
        elif node.kind == "provider":
            e, d = [], []
        else:
            e, d = _resolve_regular_node(node, node_ids, line_for)
        edges.extend(e)
        edges.extend(_provided_by_edges(node, node_ids))
        diags.extend(d)
    return edges, diags


def _recompute_graph(
    conn: sqlite3.Connection, root_path: Path | None = None
) -> None:
    rows = conn.execute(
        "SELECT id, kind, type, name, module_path, file, start_line, end_line, "
        "attrs_json FROM nodes ORDER BY id"
    ).fetchall()
    nodes: list[NodeRecord] = []
    for row in rows:
        node_id, kind, node_type, name, module_path, file_name, start, end, raw = row
        parsed: Any = json.loads(raw or "{}")
        nodes.append(
            NodeRecord(
                str(node_id),
                str(kind),
                str(node_type),
                str(name),
                str(module_path),
                str(file_name),
                int(start),
                int(end),
                parsed if isinstance(parsed, dict) else {},
            )
        )
    edges, diags = resolve_graph(nodes, root_path)
    placeholders = ", ".join("?" for _ in DERIVED_CODES)
    conn.execute(
        f"DELETE FROM diagnostics WHERE code IN ({placeholders})", DERIVED_CODES
    )
    store.replace_edges(conn, edges)
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message) VALUES(?, ?, ?, ?)",
        [(d.file, d.line, d.code, d.message) for d in diags],
    )
    conn.commit()


def _module_meta(raw: Any) -> tuple[str, bool]:
    if not isinstance(raw, dict):
        return "", False
    return str(raw.get("source", "")), bool(raw.get("remote"))


def _stored_modules(
    conn: sqlite3.Connection, rel_path: str, prefix: str
) -> list[tuple[str, str, bool]]:
    rows = conn.execute(
        "SELECT id, attrs_json FROM nodes "
        "WHERE file = ? AND module_path = ? AND kind = 'module'",
        (rel_path, prefix),
    ).fetchall()
    out: list[tuple[str, str, bool]] = []
    for row in rows:
        node_id, attrs_json = row[0], row[1]
        source, remote = _module_meta(json.loads(attrs_json or "{}"))
        out.append((str(node_id), source, remote))
    return out


def _module_refs_from_nodes(nodes: list[NodeRecord]) -> list[tuple[str, str, bool]]:
    return [
        (n.id, str(n.attrs.get("source", "")), bool(n.attrs.get("remote")))
        for n in nodes
        if n.kind == "module"
    ]


def _file_sha(path: Path) -> str:
    """Confined content digest (a refused file digests to its rejection marker)."""
    return confine.read_sync(path).digest()


def _reprefix(nodes: list[NodeRecord], prefix: str) -> list[NodeRecord]:
    if not prefix:
        return nodes
    return [
        replace(n, id=_join(prefix, n.id), module_path=_join(prefix, n.module_path) if n.module_path else prefix)
        for n in nodes
    ]


def _parse_cached(
    raw: bytes, path: Path, rel: str, sha: str, prefix: str, registry: dict[str, tuple[Path, str]]
) -> tuple[list[NodeRecord], list[DiagnosticRecord]]:
    """The same file under many module prefixes (500 stacks, one module) parses once."""
    cache = _RUN_CACHE.get()
    if cache is None or registry:
        return parse_tf_bytes(raw, path, rel, prefix, registry)
    key = (str(path), sha)
    hit = cache["parse"].get(key)
    if hit is None:
        hit = cache["parse"][key] = parse_tf_bytes(raw, path, rel, "", None)
    return _reprefix(hit[0], prefix), list(hit[1])


def _process_file(
    conn: sqlite3.Connection,
    root_path: Path,
    path: Path,
    prefix: str,
    stored_sha: dict[tuple[str, str], str],
    registry: dict[str, tuple[Path, str]],
) -> tuple[bool, list[tuple[str, str, bool]]]:
    rel = Path(os.path.relpath(path, root_path)).as_posix()  # modules may live above root (source = "../..")
    read = confine.read_sync(path)
    sha = read.digest()
    if stored_sha.get((rel, prefix)) == sha and not read.ok:
        _note_rejection(rel, read)
        return False, []
    if stored_sha.get((rel, prefix)) == sha:
        return False, _stored_modules(conn, rel, prefix)
    if read.data is None:
        _note_rejection(rel, read)
        store.replace_file(conn, FileRecord(rel, sha, False, read.message), [], [], [], module_path=prefix)
        return True, []
    nodes, diags = _parse_cached(read.data, path, rel, sha, prefix, registry)
    parse_error = next((d for d in diags if d.code == "PARSE_ERROR"), None)
    error = parse_error.message if parse_error is not None else None
    record = FileRecord(rel, sha, parse_error is None, error)
    store.replace_file(conn, record, nodes, [], diags, module_path=prefix)
    return True, _module_refs_from_nodes(nodes)


TFVARS_PARSE_ERROR = "TFVARS_PARSE_ERROR"


def _note_diagnostic(rel: str, code: str, message: str) -> None:
    ctx = confine.current()
    if ctx is not None:
        ctx.notes[rel] = (code, message)


def _note_rejection(rel: str, read: confine.ConfinedRead) -> None:
    ctx = confine.current()
    if ctx is not None:
        ctx.rejections[rel] = (read.code, read.message)


def _tf_files_in(dir_path: Path) -> list[Path]:
    return sorted(p for p in dir_path.iterdir() if p.suffix == ".tf" and not p.is_dir())


_SYNC_ROOT: contextvars.ContextVar[Path | None] = contextvars.ContextVar("_SYNC_ROOT", default=None)


_RUN_CACHE: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar("_RUN_CACHE", default=None)
_OVERRIDES: contextvars.ContextVar[dict[str, tuple[Path, frozenset[str]]]] = contextvars.ContextVar("_OVERRIDES", default={})


def _outside_repo(base_dir: Path, target: Path) -> bool:
    """Local module sources may climb above the synced root (examples/x -> ../..),
    but never out of the git repository that contains the calling module.
    Directories the user passed explicitly (--module-source) are always readable."""
    resolved_target = target.resolve()
    if any(resolved_target == d or resolved_target.is_relative_to(d) for d in confine.extra_roots()):
        return False
    base = base_dir.resolve()
    repo = next((d for d in (base, *base.parents) if (d / ".git").exists()), None)
    bound = repo or _SYNC_ROOT.get()  # fail closed: no repo means stay inside the synced root
    return bound is None or not target.resolve().is_relative_to(bound)


def _child_targets(
    dir_path: Path, stack: tuple[Path, ...], modules: list[tuple[str, str, bool]]
) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    for module_id, source, remote in modules:
        if remote:
            continue
        target = (dir_path / source).resolve()
        if target.is_dir() and target not in stack and not _outside_repo(dir_path, target):
            targets.append((target, module_id))
    return targets


def _scan_dir(
    conn: sqlite3.Connection,
    root_path: Path,
    dir_path: Path,
    prefix: str,
    stack: tuple[Path, ...],
    stored_sha: dict[tuple[str, str], str],
    seen: set[str],
    parsed: set[str],
    reached: set[tuple[str, str]],
    registry: dict[str, tuple[Path, str]],
) -> list[tuple[Path, str, tuple[Path, ...]]]:
    items: list[tuple[Path, str, tuple[Path, ...]]] = []
    override = _OVERRIDES.get().get(prefix)
    for path in _tf_files_in(dir_path):
        if override is not None and dir_path == override[0] and path.name in override[1]:
            # Terragrunt overwrites (or removes) this file: tracked for staleness, not parsed
            skipped_rel = Path(os.path.relpath(path, root_path)).as_posix()
            seen.add(skipped_rel)
            store.upsert_file(conn, FileRecord(skipped_rel, _file_sha(path), True, None))
            continue
        rel = Path(os.path.relpath(path, root_path)).as_posix()
        seen.add(rel)
        reached.add((rel, prefix))
        was_parsed, modules = _process_file(
            conn, root_path, path, prefix, stored_sha, registry
        )
        if was_parsed:
            parsed.add(rel)
        for target, module_id in _child_targets(dir_path, stack, modules):
            items.append((target, module_id, stack))
    return items


def _sync_stacks(
    conn: sqlite3.Connection,
    run: Any,
    stack_dirs: list[Path],
    force: bool,
    seen: set[str],
    reached: set[tuple[str, str]],
) -> tuple[list[tuple[Path, str, tuple[Path, ...]]], int, dict[str, tuple[Path, frozenset[str]]], list[Path]]:
    """Evaluate (or reuse) every Terragrunt stack; returns module dirs to scan, parsed count, overrides."""
    from infragraph_slicer import terragrunt

    existing: dict[str, dict[str, Any]] = {}
    for row in conn.execute(
        "SELECT id, attrs_json FROM nodes WHERE kind = 'module' AND module_path = '' AND attrs_json LIKE ?",
        (f'%"{terragrunt.STACK_KEY}"%',),
    ):
        try:
            existing[str(row[0])] = json.loads(row[1])
        except ValueError:
            continue
    items: list[tuple[Path, str, tuple[Path, ...]]] = []
    overrides: dict[str, tuple[Path, frozenset[str]]] = {}
    allowed: list[Path] = []
    parsed = 0
    for stack_dir in stack_dirs:
        rel = terragrunt.rel_posix(stack_dir, run.root)
        sid = run.stack_id(rel)
        hcl_rel = terragrunt.rel_posix(stack_dir / terragrunt.STACK_FILE, run.root)
        attrs = existing.get(sid)
        meta = attrs.get(terragrunt.STACK_KEY) if attrs else None
        module_dir: Path | None
        if (
            not force
            and isinstance(meta, dict)
            and run.reads_valid(meta.get("reads") or [], str(meta.get("options", "")))
        ):
            assert attrs is not None
            for key, _digest in meta.get("reads") or []:
                if str(key).startswith("f:"):
                    seen.add(str(key)[2:])
            gen_files = [str(f) for f in meta.get("gen_files") or []]
            module_dir = None
            if not attrs.get("remote"):
                module_dir = Path(os.path.normpath(stack_dir / str(attrs.get("source", ""))))
            ov = frozenset(str(n) for n in meta.get("overrides") or [])
            overlay = bool(meta.get("overlay"))
            checkout = meta.get("mapped_checkout")
            if checkout:
                allowed.append(Path(os.path.normpath(run.root / str(checkout))))
        else:
            build = terragrunt.build_stack_safe(run, stack_dir)
            parsed += 1
            parsed_ok = run.parse(stack_dir / terragrunt.STACK_FILE).data is not None
            err = None if parsed_ok else run.parse(stack_dir / terragrunt.STACK_FILE).error
            conn.execute(
                "DELETE FROM diagnostics WHERE module_path = ? AND file LIKE '%.hcl'", (sid,)
            )
            store.replace_file(
                conn,
                FileRecord(hcl_rel, run.digest(f"f:{hcl_rel}"), parsed_ok, err),
                [build.node],
                [],
                [],
                module_path="",
            )
            for fname, ok in build.read_files.items():
                if fname != hcl_rel:
                    store.upsert_file(conn, FileRecord(fname, run.digest(f"f:{fname}"), ok, None))
            gen_nodes, gen_diags = terragrunt.parse_generated(run, build, sid)
            gen_files = []
            for fname, nodes in gen_nodes:
                store.upsert_file(conn, FileRecord(fname, run.digest(f"f:{fname}"), True, None))
                store.replace_file(
                    conn, FileRecord(fname, run.digest(f"f:{fname}"), True, None), nodes, [], [], module_path=sid
                )
                gen_files.append(fname)
            conn.executemany(
                "INSERT INTO diagnostics(file, line, code, message, module_path) VALUES(?, ?, ?, ?, ?)",
                [(d.file, d.line, d.code, d.message, sid) for d in [*build.diags, *gen_diags]],
            )
            conn.commit()
            seen.update(build.read_files)
            module_dir = build.module_dir
            ov = frozenset(build.overrides)
            overlay = bool(build.node.attrs[terragrunt.STACK_KEY].get("overlay"))
            if build.allowed_dir is not None:
                allowed.append(build.allowed_dir)
        seen.add(hcl_rel)
        reached.add((hcl_rel, ""))
        for fname in gen_files:
            reached.add((fname, sid))
        if module_dir is not None:
            resolved = module_dir.resolve()
            items.append((resolved, sid, ()))
            if ov:
                overrides[sid] = (resolved, ov)
        if overlay:
            items.append((stack_dir.resolve(), sid, ()))
    return items, parsed, overrides, allowed


def _discover_and_parse(
    conn: sqlite3.Connection,
    root_path: Path,
    registry: dict[str, tuple[Path, str]],
    run: Any = None,
    stack_dirs: list[Path] | None = None,
    force: bool = False,
) -> tuple[set[str], int, int]:
    stored_pairs = store.get_file_prefixes(conn)
    stored_sha = dict(stored_pairs)
    if force or store.get_meta(conn, "modules_json") != _registry_fingerprint(registry):
        stored_sha = {}  # module resolution changed: reparse everything
        force = True
    seen: set[str] = set()
    parsed: set[str] = set()
    reached: set[tuple[str, str]] = set()
    walked: set[tuple[Path, str]] = set()
    initial: list[tuple[Path, str, tuple[Path, ...]]] = [] if stack_dirs and root_path in stack_dirs else [(root_path, "", ())]
    stack_parsed = 0
    if run is not None and stack_dirs:
        items, stack_parsed, overrides, extra_allowed = _sync_stacks(conn, run, stack_dirs, force, seen, reached)
        _OVERRIDES.set(overrides)
        confine.add_extra_roots(extra_allowed)
        initial.extend(items)
    queue: deque[tuple[Path, str, tuple[Path, ...]]] = deque(initial)
    while queue:
        dir_path, prefix, stack = queue.popleft()
        if dir_path in stack or (dir_path, prefix) in walked:
            continue
        walked.add((dir_path, prefix))
        stack = stack + (dir_path,)
        queue.extend(
            _scan_dir(
                conn, root_path, dir_path, prefix, stack, stored_sha, seen, parsed, reached, registry
            )
        )
    unreached = [pair for pair in stored_pairs if pair not in reached]
    if unreached:
        store.delete_file_prefixes(conn, unreached)  # module call removed or dir unreachable
    return seen, len(parsed) + stack_parsed, len(seen - parsed) - stack_parsed


def _registry_fingerprint(registry: dict[str, tuple[Path, str]]) -> str:
    return json.dumps({k: [str(v[0]), v[1]] for k, v in sorted(registry.items())})


def _reset_if_outdated(conn: sqlite3.Connection) -> None:
    current = store.get_meta(conn, "schema_version")
    if current is None or current == str(store.SCHEMA_VERSION):
        return
    conn.execute("DELETE FROM files")
    conn.execute("DELETE FROM nodes")
    conn.execute("DELETE FROM edges")
    conn.execute("DROP TABLE IF EXISTS diagnostics")  # column set changed between versions
    conn.execute("DROP TABLE IF EXISTS file_prefixes")
    conn.execute("DELETE FROM plan_data")
    conn.commit()
    store.ensure_schema(conn)


def tfvars_files(root_path: Path) -> list[Path]:
    """Root-module variable files Terraform loads automatically, in precedence order."""
    files = [
        root_path / n
        for n in ("terraform.tfvars", "terraform.tfvars.json")
        if os.path.lexists(root_path / n) and not (root_path / n).is_dir()
    ]
    files += sorted(
        p
        for p in root_path.glob("*.auto.tfvars*")
        if p.name.endswith((".auto.tfvars", ".auto.tfvars.json")) and not p.is_dir()
    )
    return files


def tfvars_digests(root_path: Path) -> dict[str, str]:
    """Confined content digest of every root tfvars file (no sync budget: used for staleness)."""
    boundary = confine.sync_boundary(root_path)
    return {
        path.name: confine.read_confined(path, boundary).digest()
        for path in tfvars_files(root_path)
    }


def sensitive_variable_ids(nodes: list[NodeRecord]) -> set[str]:
    return {n.id for n in nodes if n.kind == "variable" and n.attrs.get("sensitive") is True}


def _root_tfvars(root_path: Path, sensitive_names: frozenset[str] = frozenset()) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for path in tfvars_files(root_path):
        read = confine.read_sync(path)
        if read.data is None:
            _note_rejection(path.name, read)
            continue
        try:
            text = read.data.decode("utf-8")
            data = json.loads(text) if path.suffix == ".json" else hcl2.loads(text, serialization_options=SERIALIZATION_OPTIONS)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, LarkError) as exc:
            _note_diagnostic(path.name, TFVARS_PARSE_ERROR, f"{path.name}: {safe_parse_message(exc)}")
            merged[values.TFVARS_UNREADABLE] = True  # which variables it set is unknown
            continue
        if isinstance(data, dict):
            merged.update(_clean_dict(data))
        else:
            _note_diagnostic(path.name, TFVARS_PARSE_ERROR, f"{path.name}: not a map of variable values")
            merged[values.TFVARS_UNREADABLE] = True
    for name in sensitive_names:
        if name in merged:
            merged[name] = redact_keeping_refs(merged[name])  # declared sensitive: never persisted
    return merged


def _redact_sensitive_inputs(conn: sqlite3.Connection) -> frozenset[str]:
    """Replace every value that feeds a sensitive variable with the redaction marker.

    A module-call input bound to a sensitive child variable is redacted, and so is whatever
    feeds it: a variable it references is marked sensitive too (so its default and tfvars value
    are redacted), and a `for_each` whose key or value reaches the input is redacted so no
    instance label carries the secret. Taint is followed to a fixed point up the module tree.
    Runs before the graph is recomputed so none of it persists in the clear."""
    rows = conn.execute(
        "SELECT id, kind, module_path, attrs_json FROM nodes WHERE kind IN ('variable', 'module')"
    ).fetchall()
    attrs_by_id: dict[str, dict[str, Any]] = {}
    kinds: dict[str, str] = {}
    mod_path: dict[str, str] = {}
    for node_id, kind, module_path, raw in rows:
        parsed: Any = json.loads(raw or "{}")
        attrs_by_id[str(node_id)] = parsed if isinstance(parsed, dict) else {}
        kinds[str(node_id)] = str(kind)
        mod_path[str(node_id)] = str(module_path or "")
    dirty: set[str] = set()
    sensitive_ids = {i for i, k in kinds.items() if k == "variable" and attrs_by_id[i].get("sensitive") is True}
    modules = [i for i, k in kinds.items() if k == "module"]
    changed = True
    while changed:
        changed = False
        for mid in modules:
            attrs = attrs_by_id[mid]
            parent = mod_path[mid]
            for key in list(attrs):
                if key in NON_INPUT_ATTRS or key in ("remote", "registry_source"):
                    continue
                if f"{mid}.var.{key}" not in sensitive_ids:
                    continue
                info = extract_refs_with_meta(attrs[key])
                targets = [f"var.{r.split('.', 2)[1]}" for r in info.refs if r.startswith("var.") and r.count(".") >= 1]
                if info.uses_each and "for_each" in attrs and not is_redacted(attrs["for_each"]):
                    for r in extract_refs_with_meta(attrs["for_each"]).refs:
                        if r.startswith("var."):
                            targets.append(f"var.{r.split('.', 2)[1]}")
                    attrs["for_each"] = redact_keeping_refs(attrs["for_each"])
                    dirty.add(mid)
                if not is_redacted(attrs[key]):
                    attrs[key] = redact_keeping_refs(attrs[key])
                    dirty.add(mid)
                for target in targets:
                    vid = f"{parent}.{target}" if parent else target
                    if kinds.get(vid) == "variable" and vid not in sensitive_ids:
                        sensitive_ids.add(vid)
                        attrs_by_id[vid]["sensitive"] = True
                        attrs_by_id[vid]["sensitive_inferred"] = True
                        dirty.add(vid)
                        changed = True
    for vid in sensitive_ids:
        attrs = attrs_by_id[vid]
        if "default" in attrs and not is_redacted(attrs["default"]):
            attrs["default"] = redact_keeping_refs(attrs["default"])
            dirty.add(vid)
    for node_id in dirty:
        conn.execute("UPDATE nodes SET attrs_json = ? WHERE id = ?", (json.dumps(attrs_by_id[node_id]), node_id))
    conn.commit()
    return frozenset(
        n.split(".", 1)[1] for n in sensitive_ids if n.startswith("var.")
    )


def _sensitive_fingerprint(conn: sqlite3.Connection) -> str:
    rows = conn.execute(
        "SELECT id, attrs_json FROM nodes WHERE kind = 'variable'"
    ).fetchall()
    ids = sorted(str(r[0]) for r in rows if json.loads(r[1] or "{}").get("sensitive") is True)
    return json.dumps(ids)


def _record_confinement(conn: sqlite3.Connection, ctx: confine.SyncContext) -> None:
    codes = ", ".join(f"'{c}'" for c in confine.CONFINEMENT_CODES)
    conn.execute(f"DELETE FROM diagnostics WHERE code IN ({codes}, '{TFVARS_PARSE_ERROR}')")
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message) VALUES(?, ?, ?, ?)",
        [(rel, 0, code, message) for rel, (code, message) in sorted({**ctx.rejections, **ctx.notes}.items())],
    )
    conn.commit()
    store.set_meta(conn, "incomplete", json.dumps(sorted({code for code, _ in ctx.rejections.values()})))


def _drop_orphan_stack_diags(conn: sqlite3.Connection, run: Any, stack_dirs: list[Path], root_path: Path) -> None:
    from infragraph_slicer import terragrunt

    live = {run.stack_id(terragrunt.rel_posix(d, root_path)) for d in stack_dirs} if run is not None else set()
    rows = conn.execute(
        "SELECT DISTINCT module_path FROM diagnostics WHERE file LIKE '%.hcl' AND module_path LIKE 'module.stack_%'"
    ).fetchall()
    for (mp,) in rows:
        if mp not in live:
            conn.execute("DELETE FROM diagnostics WHERE module_path = ? AND file LIKE '%.hcl'", (mp,))


def sync_root(
    root: str | Path,
    db_path: str | Path,
    plan_path: str | Path | None = None,
    state_path: str | Path | None = None,
    module_sources: list[str] | tuple[str, ...] | None = None,
    tg_env: list[str] | tuple[str, ...] | None = None,
) -> dict[str, int]:
    """Index a Terraform root (and Terragrunt stacks) into SQLite, incrementally.

    `module_sources` are PREFIX=LOCAL_DIR pairs mapping remote module sources to local
    checkouts (those directories become readable); `tg_env` are NAME=VALUE pairs answering
    Terragrunt's get_env()."""
    from infragraph_slicer import terragrunt

    root_path = Path(root).resolve()
    options = terragrunt.TgOptions(
        terragrunt.parse_module_sources(list(module_sources or ())),
        terragrunt.parse_tg_env(list(tg_env or ())),
    )
    conn = store.connect(db_path)
    ctx = confine.SyncContext(
        boundary=confine.sync_boundary(root_path),
        extra_roots=[d for _p, d in options.module_sources],
    )
    ctx_token = confine.set_context(ctx)
    tokens = [
        (_SYNC_ROOT, _SYNC_ROOT.set(root_path)),
        (_RUN_CACHE, _RUN_CACHE.set({"parse": {}})),
        (_OVERRIDES, _OVERRIDES.set({})),
    ]
    try:
        _reset_if_outdated(conn)
        registry = load_registry_modules(root_path)
        stack_dirs, stack_files = terragrunt.discover_stack_dirs(root_path)
        run = terragrunt.TgRun(root_path, options) if stack_dirs or stack_files else None
        if run is not None:
            run.register_stacks(stack_dirs)
        seen, parsed, skipped = _discover_and_parse(conn, root_path, registry, run, stack_dirs)
        fingerprint = _sensitive_fingerprint(conn)
        previous = store.get_meta(conn, "sensitive_vars")
        if previous is not None and previous != fingerprint:
            # a variable gained or lost `sensitive = true`: module-call inputs stored earlier
            # may be redacted (or not) under the old declaration, so rebuild from source
            ctx.rejections.clear()
            ctx.notes.clear()
            ctx.budget = confine.SyncBudget()
            ctx.reads.clear()
            ctx.declared_dirs.clear()
            _RUN_CACHE.set({"parse": {}})
            if run is not None:
                run = terragrunt.TgRun(root_path, options)
                run.register_stacks(stack_dirs)
            seen, parsed, skipped = _discover_and_parse(conn, root_path, registry, run, stack_dirs, force=True)
        _drop_orphan_stack_diags(conn, run, stack_dirs, root_path)
        for unsupported in stack_files:
            rel = terragrunt.rel_posix(unsupported, root_path)
            conn.execute("DELETE FROM diagnostics WHERE file = ? AND code = 'TG_UNSUPPORTED'", (rel,))
            conn.execute(
                "INSERT INTO diagnostics(file, line, code, message, module_path) VALUES(?, 1, 'TG_UNSUPPORTED', ?, '')",
                (rel, "terragrunt.stack.hcl (Terragrunt stacks feature) is not supported; its units are not expanded"),
            )
        conn.commit()
        script_seen, script_parsed, script_skipped = cli_extractor.sync_scripts(
            conn, root_path, store.get_files(conn)
        )
        seen |= script_seen
        parsed += script_parsed
        skipped += script_skipped
        stored = store.get_files(conn)
        stale = [rel for rel in stored if rel not in seen]
        if stale:
            store.delete_stale_files(conn, stale)
        sensitive_names = _redact_sensitive_inputs(conn)
        _recompute_graph(conn, root_path)
        plan_ingest.reset_ingest(conn)
        if plan_path is not None:
            plan_ingest.ingest_plan(conn, plan_path)
        if state_path is not None:
            plan_ingest.ingest_state(conn, state_path)
        store.set_meta(conn, "schema_version", str(store.SCHEMA_VERSION))
        store.set_meta(conn, "root", str(root_path))
        store.set_meta(conn, "modules_json", _registry_fingerprint(registry))
        store.set_meta(conn, "sensitive_vars", _sensitive_fingerprint(conn))
        store.set_meta(conn, "tg_options", options.fingerprint())
        store.set_meta(
            conn,
            "root_tfvars",
            json.dumps(_root_tfvars(root_path, sensitive_names), sort_keys=True),
        )
        store.set_meta(conn, "tfvars_digests", json.dumps(tfvars_digests(root_path), sort_keys=True))
        _record_confinement(conn, ctx)
        store.set_meta(
            conn, "synced_at", datetime.now(timezone.utc).isoformat(timespec="seconds")
        )
        store.set_meta(conn, "tool_version", __version__)
        conn.commit()
        return {
            "files_total": len(seen),
            "files_parsed": parsed,
            "files_skipped_unchanged": skipped,
            "nodes": store.count_nodes(conn),
            "edges": store.count_edges(conn),
            "diagnostics": store.count_diagnostics(conn),
            "stacks": len(stack_dirs),
        }
    finally:
        for var, token in reversed(tokens):
            var.reset(token)
        confine.reset_context(ctx_token)
        conn.close()
