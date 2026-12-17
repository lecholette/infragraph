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
from infragraph_slicer import cli_extractor, confine, plan_ingest, progress, sensitivity, store, tg_source, values
from infragraph_slicer.refs import extract_refs_with_meta
from infragraph_slicer.store import (
    DiagnosticRecord,
    EdgeRecord,
    FileRecord,
    NodeRecord,
)

META_KEYS = sensitivity.META_KEYS
NON_INPUT_ATTRS = sensitivity.NON_INPUT_ATTRS
SKIP_DIRS = frozenset({".terraform", ".infragraph", "__pycache__"})
SENSITIVE_KEY_RE = sensitivity.SENSITIVE_KEY_RE
NON_SECRET_KEYS = sensitivity.NON_SECRET_KEYS
REDACTED = sensitivity.REDACTED
SERIALIZATION_OPTIONS = hcl2.utils.SerializationOptions(
    with_meta=True, strip_string_quotes=True
)
PARSE_ERROR_MESSAGE = "file could not be parsed (syntax error)"


def parse_error_line(exc: BaseException) -> int:
    """The line a parse failure points at (0 when unknown). Never any source text."""
    line = getattr(exc, "line", None)
    return line if isinstance(line, int) and line > 0 else 0


def safe_parse_message(exc: BaseException) -> str:
    """A parse-failure description that is fixed text: source next to a secret is never quoted."""
    if isinstance(exc, UnicodeDecodeError):
        return "file is not valid UTF-8"
    return PARSE_ERROR_MESSAGE


def unquote_label(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _block_lines(body: dict[str, Any]) -> tuple[int, int]:
    start = int(body.get("__start_line__", 0) or 0)
    end = int(body.get("__end_line__", start) or start)
    return start, end


def strip_meta(value: Any) -> Any:
    """Parsed HCL without the parser's bookkeeping keys. Values are kept verbatim: the
    sensitivity closure (sensitivity.compute) decides what may be persisted."""
    if isinstance(value, dict):
        return {str(k): strip_meta(v) for k, v in value.items() if k not in META_KEYS}
    if isinstance(value, list):
        return [strip_meta(item) for item in value]
    return value


def _join(prefix: str, ident: str) -> str:
    return sensitivity.join_id(prefix, ident)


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
                        strip_meta(body),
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
            attrs = strip_meta(body)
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
                    {"value": strip_meta(value)},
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
            attrs = strip_meta(body)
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
    read = confine.read_sync(manifest, boundary)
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


def declared_variables(target_dir: Path, skip: frozenset[str] = frozenset()) -> dict[str, bool]:
    """variable name -> declared `sensitive = true`, from a module directory's top-level .tf files.

`skip` names files that do not take part (a stack directory's own files replace same-named module files).

    The one reader of a module's declarations (Terraform module calls and Terragrunt stacks alike):
    confined, read before the caller's node is stored, cached per directory for the sync."""
    ctx = confine.current()
    key = (target_dir, skip)
    if ctx is not None and key in ctx.declared_dirs:
        return ctx.declared_dirs[key]
    boundary = ctx.boundary if ctx is not None else confine.sync_boundary(target_dir)
    found: dict[str, bool] = {}
    try:
        files = sorted(p for p in target_dir.iterdir() if p.suffix == ".tf" and not p.is_dir() and p.name not in skip)
    except OSError:
        files = []
    for path in files:
        read = confine.read_sync(path, boundary)
        if read.data is None:
            _note_rejection(_rel_to_sync_root(path), read)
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
        ctx.declared_dirs[key] = found
    return found


def _rel_to_sync_root(path: Path) -> str:
    root = _SYNC_ROOT.get()
    return Path(os.path.relpath(path, root)).as_posix() if root is not None else path.name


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
            attrs = strip_meta(body)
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
                attrs["registry_source"] = tg_source.display_of(source_str)
                rel_dir = os.path.relpath(mapped[0], base_dir)
                source_str = rel_dir if rel_dir.startswith("..") else f"./{rel_dir}"
                attrs["source"] = source_str
                remote = False
            attrs["remote"] = remote
            if remote:
                source_str = tg_source.display_of(source_str)  # only allowlisted source text is persisted or printed
                attrs["source"] = source_str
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
        return [], [DiagnosticRecord(rel_path, parse_error_line(exc), "PARSE_ERROR", safe_parse_message(exc))]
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
    return sensitivity.resolve_ref(ref, prefix, node_ids)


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
            read = confine.read_sync(Path(root_path) / node.file)
            cache[node.file] = read.data.decode("utf-8", errors="replace").splitlines() if read.data is not None else []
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
        elif node.kind == "provider":
            e, d = [], []
        else:
            e, d = _resolve_regular_node(node, node_ids, line_for)
        edges.extend(e)
        edges.extend(_provided_by_edges(node, node_ids))
        diags.extend(d)
    return edges, diags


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


Ledger = dict[tuple[str, str], str]


def _process_file(
    col: store.Collector,
    root_path: Path,
    path: Path,
    prefix: str,
    ledger: Ledger,
    registry: dict[str, tuple[Path, str]],
) -> tuple[bool, list[tuple[str, str, bool]]]:
    """Parse one file instance into `col` (memory only). Returns (changed since the last sync, module calls)."""
    rel = Path(os.path.relpath(path, root_path)).as_posix()  # modules may live above root (source = "../..")
    read = confine.read_sync(path)
    sha = read.digest()
    changed = ledger.get((rel, prefix)) != sha
    if read.data is None:
        _note_rejection(rel, read)
        col.add_file(FileRecord(rel, sha, False, read.message), [], [], prefix)
        return changed, []
    nodes, diags = _parse_cached(read.data, path, rel, sha, prefix, registry)
    parse_error = next((d for d in diags if d.code == "PARSE_ERROR"), None)
    error = parse_error.message if parse_error is not None else None
    col.add_file(FileRecord(rel, sha, parse_error is None, error), nodes, diags, prefix)
    return changed, _module_refs_from_nodes(nodes)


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
        if not _outside_repo(dir_path, target) and target not in stack and target.is_dir():  # boundary first: nothing outside is stat'ed
            targets.append((target, module_id))
    return targets


def _scan_dir(
    col: store.Collector,
    root_path: Path,
    dir_path: Path,
    prefix: str,
    stack: tuple[Path, ...],
    ledger: Ledger,
    seen: set[str],
    parsed: set[str],
    registry: dict[str, tuple[Path, str]],
) -> list[tuple[Path, str, tuple[Path, ...]]]:
    items: list[tuple[Path, str, tuple[Path, ...]]] = []
    override = _OVERRIDES.get().get(prefix)
    for path in _tf_files_in(dir_path):
        if override is not None and dir_path == override[0] and path.name in override[1]:
            # Terragrunt overwrites (or removes) this file: tracked for staleness, not parsed
            skipped_rel = Path(os.path.relpath(path, root_path)).as_posix()
            seen.add(skipped_rel)
            col.track_file(FileRecord(skipped_rel, _file_sha(path), True, None))
            continue
        rel = Path(os.path.relpath(path, root_path)).as_posix()
        seen.add(rel)
        changed, modules = _process_file(col, root_path, path, prefix, ledger, registry)
        if changed:
            parsed.add(rel)
        for target, module_id in _child_targets(dir_path, stack, modules):
            items.append((target, module_id, stack))
    return items


def _sync_stacks(
    col: store.Collector,
    run: Any,
    stack_dirs: list[Path],
    previous: dict[str, dict[str, Any]],
    seen: set[str],
) -> tuple[list[tuple[Path, str, tuple[Path, ...]]], int, dict[str, tuple[Path, frozenset[str]]], list[Path]]:
    """Evaluate every Terragrunt stack into `col`; returns module dirs to scan, changed count, overrides.

    A stack is always re-evaluated; `previous` (the last snapshot's stack nodes) only decides whether
    it counts as changed."""
    from infragraph_slicer import terragrunt

    items: list[tuple[Path, str, tuple[Path, ...]]] = []
    overrides: dict[str, tuple[Path, frozenset[str]]] = {}
    allowed: list[Path] = []
    changed = 0
    total_stacks = len(stack_dirs)
    progress.phase("terragrunt evaluate", f"{total_stacks} stacks")
    for index, stack_dir in enumerate(stack_dirs, 1):
        progress.step("terragrunt evaluate", index - 1, total_stacks, "stacks")
        rel = terragrunt.rel_posix(stack_dir, run.root)
        sid = run.stack_id(rel)
        hcl_rel = terragrunt.rel_posix(stack_dir / terragrunt.STACK_FILE, run.root)
        attrs = previous.get(sid)
        meta = attrs.get(terragrunt.STACK_KEY) if attrs else None
        unchanged = isinstance(meta, dict) and run.reads_valid(meta.get("reads") or [], str(meta.get("options", "")))
        build = terragrunt.build_stack_safe(run, stack_dir)
        if not unchanged:
            changed += 1
        parsed_ok = run.parse(stack_dir / terragrunt.STACK_FILE).data is not None
        err = None if parsed_ok else run.parse(stack_dir / terragrunt.STACK_FILE).error
        col.add_file(FileRecord(hcl_rel, run.digest(f"f:{hcl_rel}"), parsed_ok, err), [build.node], [], "")
        for fname, ok in build.read_files.items():
            if fname != hcl_rel:
                col.track_file(FileRecord(fname, run.digest(f"f:{fname}"), ok, None))
        col.add_diagnostics(build.diags, sid)
        seen.update(build.read_files)
        ov = frozenset(build.overrides)
        overlay = bool(build.node.attrs[terragrunt.STACK_KEY].get("overlay"))
        if build.allowed_dir is not None:
            allowed.append(build.allowed_dir)
        seen.add(hcl_rel)
        if build.module_dir is not None:
            resolved = build.module_dir.resolve()
            items.append((resolved, sid, ()))
            if ov:
                overrides[sid] = (resolved, ov)
        if overlay:
            items.append((stack_dir.resolve(), sid, ()))
    progress.step("terragrunt evaluate", total_stacks, total_stacks, "stacks")
    return items, changed, overrides, allowed


def _discover_and_parse(
    col: store.Collector,
    root_path: Path,
    registry: dict[str, tuple[Path, str]],
    ledger: Ledger,
    previous_stacks: dict[str, dict[str, Any]],
    run: Any = None,
    stack_dirs: list[Path] | None = None,
) -> tuple[set[str], int, int]:
    seen: set[str] = set()
    parsed: set[str] = set()
    walked: set[tuple[Path, str]] = set()
    initial: list[tuple[Path, str, tuple[Path, ...]]] = [] if stack_dirs and root_path in stack_dirs else [(root_path, "", ())]
    stack_parsed = 0
    if run is not None and stack_dirs:
        items, stack_parsed, overrides, extra_allowed = _sync_stacks(col, run, stack_dirs, previous_stacks, seen)
        _OVERRIDES.set(overrides)
        confine.add_extra_roots(extra_allowed)
        initial.extend(items)
    queue: deque[tuple[Path, str, tuple[Path, ...]]] = deque(initial)
    progress.phase("parse", "module directories")
    scanned = 0
    while queue:
        progress.step("parse", scanned, None, f"directories scanned, {len(queue)} queued")
        scanned += 1
        dir_path, prefix, stack = queue.popleft()
        if dir_path in stack or (dir_path, prefix) in walked:
            continue
        walked.add((dir_path, prefix))
        stack = stack + (dir_path,)
        queue.extend(_scan_dir(col, root_path, dir_path, prefix, stack, ledger, seen, parsed, registry))
    return seen, len(parsed) + stack_parsed, len(seen - parsed) - stack_parsed


def _registry_fingerprint(registry: dict[str, tuple[Path, str]]) -> str:
    return json.dumps({k: [str(v[0]), v[1]] for k, v in sorted(registry.items())})


def _previous_snapshot(db_path: Path, registry: dict[str, tuple[Path, str]]) -> tuple[Ledger, dict[str, dict[str, Any]], dict[str, str]]:
    """What the last sync recorded about file digests and stack evaluations (statistics only: a sync
    always re-evaluates everything). Unreadable or outdated snapshots count as empty."""
    if not db_path.is_file():
        return {}, {}, {}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error:
        return {}, {}, {}
    try:
        version = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        fingerprint = conn.execute("SELECT value FROM meta WHERE key = 'modules_json'").fetchone()
        if version is None or str(version[0]) != str(store.SCHEMA_VERSION):
            return {}, {}, {}
        if fingerprint is None or str(fingerprint[0]) != _registry_fingerprint(registry):
            return {}, {}, {}  # module resolution changed: everything counts as changed
        ledger = {(str(r[0]), str(r[1])): str(r[2]) for r in conn.execute("SELECT path, module_path, sha256 FROM file_prefixes")}
        files = {str(r[0]): str(r[1]) for r in conn.execute("SELECT path, sha256 FROM files")}
        stacks: dict[str, dict[str, Any]] = {}
        for node_id, raw in conn.execute(
            "SELECT id, attrs_json FROM nodes WHERE kind = 'module' AND module_path = '' AND attrs_json LIKE ?",
            ('%"__stack__"%',),
        ):
            try:
                parsed = json.loads(raw)
            except ValueError:
                continue
            if isinstance(parsed, dict):
                stacks[str(node_id)] = parsed
        return ledger, stacks, files
    except sqlite3.Error:
        return {}, {}, {}
    finally:
        conn.close()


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
    """Confined content digest of every root tfvars file, through the shared sync reader."""
    boundary = confine.sync_boundary(root_path)
    def one(path: Path) -> str:
        fast = confine.digest_trusted(path)
        return fast if fast is not None else confine.read_sync(path, boundary).digest()

    return {path.name: one(path) for path in tfvars_files(root_path)}


def _root_tfvars(root_path: Path) -> dict[str, Any]:
    """Merged root tfvars exactly as written (in memory only: the closure scrubs them before persistence)."""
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
            merged.update(strip_meta(data))
        else:
            _note_diagnostic(path.name, TFVARS_PARSE_ERROR, f"{path.name}: not a map of variable values")
            merged[values.TFVARS_UNREADABLE] = True
    return merged


def _record_confinement(conn: sqlite3.Connection, ctx: confine.SyncContext) -> None:
    codes = ", ".join(f"'{c}'" for c in confine.CONFINEMENT_CODES)
    conn.execute(f"DELETE FROM diagnostics WHERE code IN ({codes}, '{TFVARS_PARSE_ERROR}')")
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message) VALUES(?, ?, ?, ?)",
        [(rel, 0, code, message) for rel, (code, message) in sorted({**ctx.rejections, **ctx.notes}.items())],
    )
    conn.commit()
    store.set_meta(conn, "incomplete", json.dumps(sorted({code for code, _ in ctx.rejections.values()})))


def _link_scripts(conn: sqlite3.Connection) -> None:
    """aws-cli call nodes (scripts) -> the Terraform resources they name. Reads the persisted,
    already-scrubbed Terraform nodes."""
    rows = store.load_nodes(conn)
    nodes: list[NodeRecord] = []
    for row in rows:
        parsed: Any = json.loads(row["attrs_json"] or "{}")
        nodes.append(
            NodeRecord(
                str(row["id"]), str(row["kind"]), str(row["type"]), str(row["name"]), str(row["module_path"]),
                str(row["file"]), int(row["start_line"]), int(row["end_line"]), parsed if isinstance(parsed, dict) else {},
            )
        )
    edges: list[EdgeRecord] = []
    diags: list[DiagnosticRecord] = []
    for node in nodes:
        if node.kind == "cli_call":
            e, d = cli_extractor.resolve_cli_edges(node, nodes)
            edges.extend(e)
            diags.extend(d)
    conn.executemany(
        "INSERT INTO edges(src, dst, kind, attr, file, line) VALUES(?, ?, ?, ?, ?, ?)",
        [(e.src, e.dst, e.kind, e.attr, e.file, e.line) for e in edges],
    )
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message) VALUES(?, ?, ?, ?)",
        [(d.file, d.line, d.code, d.message) for d in diags],
    )
    conn.commit()


def _cleanup_sidecars(path: Path) -> None:
    for suffix in ("", "-journal", "-wal", "-shm"):
        try:
            Path(str(path) + suffix).unlink()
        except FileNotFoundError:
            pass


def sync_root(
    root: str | Path,
    db_path: str | Path,
    plan_path: str | Path | None = None,
    state_path: str | Path | None = None,
    module_sources: list[str] | tuple[str, ...] | None = None,
    tg_env: list[str] | tuple[str, ...] | None = None,
) -> dict[str, int]:
    """Index a Terraform root (and Terragrunt stacks) into SQLite.

    Compute then persist: every file, module instance and Terragrunt stack is parsed and evaluated in
    memory, the sensitivity closure runs over the whole graph, and only then is anything written, into
    a fresh database that replaces the old one atomically. `module_sources` are PREFIX=LOCAL_DIR pairs
    mapping remote module sources to local checkouts (those directories become readable); `tg_env`
    are NAME=VALUE pairs answering Terragrunt's get_env(). `plan_path` / `state_path` are plan and
    state JSON files the caller explicitly authorized."""
    from infragraph_slicer import terragrunt

    root_path = Path(root).resolve()
    final_path = Path(db_path)
    work_path = final_path.with_name(final_path.name + ".sync-tmp")
    options = terragrunt.TgOptions(
        terragrunt.parse_module_sources(list(module_sources or ())),
        terragrunt.parse_tg_env(list(tg_env or ())),
    )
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
    _cleanup_sidecars(work_path)
    try:
        progress.phase("discover")
        registry = load_registry_modules(root_path)
        ledger, previous_stacks, previous_files = _previous_snapshot(final_path, registry)
        stack_dirs, stack_files = terragrunt.discover_stack_dirs(root_path)
        run = terragrunt.TgRun(root_path, options) if stack_dirs or stack_files else None
        if run is not None:
            stack_dirs = run.select_stacks(stack_dirs)
            run.register_stacks(stack_dirs)
        col = store.Collector()
        # phase 1: parse and evaluate everything in memory
        seen, parsed, skipped = _discover_and_parse(col, root_path, registry, ledger, previous_stacks, run, stack_dirs)
        raw_nodes = sorted(col.nodes.values(), key=lambda n: n.id)
        tfvars_raw = _root_tfvars(root_path)
        progress.phase("resolve", f"{len(raw_nodes)} nodes")
        edges, derived = resolve_graph(raw_nodes, root_path)  # references become edges before values are scrubbed
        # phase 2: the sensitivity closure over the whole graph
        progress.phase("sensitivity")
        closure = sensitivity.compute(raw_nodes, tfvars_raw)
        del raw_nodes, tfvars_raw
        # phase 3: persist only what survived
        progress.phase("persist")
        _cleanup_sidecars(work_path)
        conn = store.connect(work_path)
        try:
            col.add_diagnostics(
                [
                    DiagnosticRecord(
                        terragrunt.rel_posix(unsupported, root_path),
                        1,
                        "TG_UNSUPPORTED",
                        "terragrunt.stack.hcl (Terragrunt stacks feature) is not supported; its units are not expanded",
                    )
                    for unsupported in stack_files
                ]
            )
            store.write_snapshot(conn, col, closure.nodes, edges, derived)
            script_seen, _script_parsed, _script_skipped = cli_extractor.sync_scripts(conn, root_path, {})
            current_files = store.get_files(conn)
            for rel in script_seen:
                if previous_files.get(rel) == current_files.get(rel):
                    skipped += 1
                else:
                    parsed += 1
            seen |= script_seen
            _link_scripts(conn)
            if plan_path is not None:
                plan_ingest.ingest_plan(conn, plan_path, closure)
            if state_path is not None:
                plan_ingest.ingest_state(conn, state_path, closure)
            store.set_meta(conn, "schema_version", str(store.SCHEMA_VERSION))
            store.set_meta(conn, "root", str(root_path))
            store.set_meta(conn, "modules_json", _registry_fingerprint(registry))
            store.set_meta(conn, "tg_options", options.fingerprint())
            store.set_meta(conn, "root_tfvars", json.dumps(closure.tfvars, sort_keys=True))
            store.set_meta(conn, "tfvars_digests", json.dumps(tfvars_digests(root_path), sort_keys=True))
            _record_confinement(conn, ctx)
            store.write_file_stats(conn, ctx.reads)
            store.set_meta(conn, "synced_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
            store.set_meta(conn, "tool_version", __version__)
            conn.commit()
            summary = {
                "files_total": len(seen),
                "files_parsed": parsed,
                "files_skipped_unchanged": skipped,
                "nodes": store.count_nodes(conn),
                "edges": store.count_edges(conn),
                "diagnostics": store.count_diagnostics(conn),
                "stacks": len(stack_dirs),
            }
        finally:
            conn.close()
        os.replace(work_path, final_path)
        _cleanup_sidecars(work_path)
        return summary
    except BaseException:
        _cleanup_sidecars(work_path)
        raise
    finally:
        for var, token in reversed(tokens):
            var.reset(token)
        confine.reset_context(ctx_token)
