"""SQLite graph store: schema, snapshot metadata, staleness check."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Sequence

if TYPE_CHECKING:
    from infragraph_slicer import confine

SCHEMA_VERSION = 7
SCRIPT_SUFFIXES = frozenset({".sh", ".bash", ".mk", ".yml", ".yaml"})


def is_script_name(name: str) -> bool:
    return (
        name in ("Makefile", "Dockerfile")
        or name.startswith("Dockerfile.")
        or Path(name).suffix in SCRIPT_SUFFIXES
    )


class StaleSnapshotError(Exception):
    """Raised when indexed files changed since the snapshot was synced."""

    def __init__(self, changed: list[str], root: str) -> None:
        self.changed = changed
        self.root = root
        super().__init__(f"{len(changed)} file(s) changed since sync: {', '.join(changed)}")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    parsed_ok INTEGER NOT NULL DEFAULT 1,
    error TEXT
);
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    type TEXT NOT NULL,
    name TEXT NOT NULL,
    module_path TEXT NOT NULL DEFAULT '',
    file TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    attrs_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS edges (
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    kind TEXT NOT NULL,
    attr TEXT NOT NULL DEFAULT '',
    file TEXT NOT NULL DEFAULT '',
    line INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS diagnostics (
    file TEXT NOT NULL,
    line INTEGER NOT NULL DEFAULT 0,
    code TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    module_path TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS file_prefixes (
    path TEXT NOT NULL,
    module_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (path, module_path)
);
CREATE TABLE IF NOT EXISTS file_stats (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ino INTEGER NOT NULL,
    at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_file ON nodes(file);
CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst);
CREATE INDEX IF NOT EXISTS idx_edges_file ON edges(file);
CREATE INDEX IF NOT EXISTS idx_diag_file ON diagnostics(file);
CREATE TABLE IF NOT EXISTS plan_data (
    node_id TEXT NOT NULL,
    instance TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '',
    plan_actions_json TEXT NOT NULL DEFAULT '[]',
    planned_json TEXT NOT NULL DEFAULT 'null',
    state_values_json TEXT NOT NULL DEFAULT 'null',
    PRIMARY KEY (node_id, instance)
);
"""


@dataclass(frozen=True)
class NodeRecord:
    id: str
    kind: str
    type: str
    name: str
    module_path: str
    file: str
    start_line: int
    end_line: int
    attrs: dict[str, Any]


@dataclass(frozen=True)
class EdgeRecord:
    src: str
    dst: str
    kind: str
    attr: str
    file: str
    line: int


@dataclass(frozen=True)
class DiagnosticRecord:
    file: str
    line: int
    code: str
    message: str


@dataclass(frozen=True)
class FileRecord:
    path: str
    sha256: str
    parsed_ok: bool
    error: str | None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA secure_delete = ON")  # freed pages are zeroed: a replaced value leaves no copy
    ensure_schema(conn)
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def get_meta(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return None if row is None else str(row["value"])


def get_files(conn: sqlite3.Connection) -> dict[str, str]:
    """Return stored file path -> sha256."""
    rows = conn.execute("SELECT path, sha256 FROM files").fetchall()
    return {str(r["path"]): str(r["sha256"]) for r in rows}


@dataclass
class Collector:
    """Everything one sync parsed, held in memory until the sensitivity closure has run.

    Nothing here is written to disk: `write_snapshot` persists the scrubbed result in one pass."""

    files: dict[str, FileRecord] = field(default_factory=dict)
    prefixes: dict[tuple[str, str], str] = field(default_factory=dict)
    nodes: dict[str, NodeRecord] = field(default_factory=dict)
    diagnostics: list[tuple[str, int, str, str, str]] = field(default_factory=list)  # file, line, code, message, module_path

    def add_file(
        self,
        record: FileRecord,
        nodes: Sequence[NodeRecord],
        diagnostics: Sequence[DiagnosticRecord],
        module_path: str,
    ) -> None:
        self.prefixes[(record.path, module_path)] = record.sha256
        self.files[record.path] = record
        for node in nodes:
            self.nodes[node.id] = node
        self.diagnostics.extend((d.file, d.line, d.code, d.message, module_path) for d in diagnostics)

    def track_file(self, record: FileRecord) -> None:
        """A file that yields no nodes of its own (a Terragrunt include or read config)."""
        self.files[record.path] = record

    def add_diagnostics(self, diagnostics: Sequence[DiagnosticRecord], module_path: str = "") -> None:
        self.diagnostics.extend((d.file, d.line, d.code, d.message, module_path) for d in diagnostics)


def write_snapshot(
    conn: sqlite3.Connection,
    collector: Collector,
    nodes: Sequence[NodeRecord],
    edges: Sequence[EdgeRecord],
    diagnostics: Sequence[DiagnosticRecord],
) -> None:
    """Persist a finished sync into an empty database. `nodes` are already scrubbed."""
    conn.executemany(
        "INSERT INTO files(path, sha256, parsed_ok, error) VALUES(?, ?, ?, ?)",
        [(r.path, r.sha256, 1 if r.parsed_ok else 0, r.error) for r in collector.files.values()],
    )
    conn.executemany(
        "INSERT INTO file_prefixes(path, module_path, sha256) VALUES(?, ?, ?)",
        [(path, prefix, sha) for (path, prefix), sha in collector.prefixes.items()],
    )
    conn.executemany(
        "INSERT OR REPLACE INTO nodes(id, kind, type, name, module_path, file, "
        "start_line, end_line, attrs_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (n.id, n.kind, n.type, n.name, n.module_path, n.file, n.start_line, n.end_line,
             json.dumps(n.attrs, sort_keys=True, default=str))
            for n in nodes
        ],
    )
    conn.executemany(
        "INSERT INTO edges(src, dst, kind, attr, file, line) VALUES(?, ?, ?, ?, ?, ?)",
        [(e.src, e.dst, e.kind, e.attr, e.file, e.line) for e in edges],
    )
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message, module_path) VALUES(?, ?, ?, ?, ?)",
        [*collector.diagnostics, *[(d.file, d.line, d.code, d.message, "") for d in diagnostics]],
    )
    conn.commit()


def write_file_stats(conn: sqlite3.Connection, reads: dict[Path, Any]) -> None:
    """Record the stat fingerprint of every file this sync read, so a later freshness check can skip
    hashing files whose size, mtime and inode are unchanged."""
    rows = [
        (str(path), read.digest(), read.seen.size, read.seen.mtime_ns, read.seen.ino, read.seen.at_ns)
        for path, read in reads.items()
        if read.data is not None and read.seen is not None
    ]
    conn.execute("DELETE FROM file_stats")
    conn.executemany(
        "INSERT OR REPLACE INTO file_stats(path, sha256, size, mtime_ns, ino, at_ns) VALUES(?, ?, ?, ?, ?, ?)", rows
    )


def load_trusted_stats(conn: sqlite3.Connection, boundary: Path, extra: Sequence[Path]) -> "confine.TrustedStats":
    from infragraph_slicer import confine  # lazy: confine is independent of the store

    try:
        rows = conn.execute("SELECT path, sha256, size, mtime_ns, ino, at_ns FROM file_stats").fetchall()
    except sqlite3.Error:
        rows = []
    return confine.TrustedStats(
        boundary,
        tuple(extra),
        {str(r[0]): (str(r[1]), confine.FileSeen(int(r[2]), int(r[3]), int(r[4]), int(r[5]))) for r in rows},
    )


def replace_file(
    conn: sqlite3.Connection,
    file_record: FileRecord,
    nodes: Sequence[NodeRecord],
    edges: Sequence[EdgeRecord],
    diagnostics: Sequence[DiagnosticRecord],
    module_path: str | None = None,
) -> None:
    """Replace stored rows belonging to one file.

    With ``module_path`` set, only the rows of that (file, module_path) instance
    are replaced, so one directory instantiated by several module calls keeps
    every call's rows. ``None`` replaces every row of the file (scripts).
    """
    path = file_record.path
    if module_path is None:
        conn.execute("DELETE FROM nodes WHERE file = ?", (path,))
        conn.execute("DELETE FROM edges WHERE file = ?", (path,))
        conn.execute("DELETE FROM diagnostics WHERE file = ?", (path,))
    else:
        conn.execute(
            "DELETE FROM nodes WHERE file = ? AND module_path = ?", (path, module_path)
        )
        conn.execute(
            "DELETE FROM diagnostics WHERE file = ? AND module_path = ?",
            (path, module_path),
        )
        conn.execute(
            "INSERT INTO file_prefixes(path, module_path, sha256) VALUES(?, ?, ?) "
            "ON CONFLICT(path, module_path) DO UPDATE SET sha256 = excluded.sha256",
            (path, module_path, file_record.sha256),
        )
    conn.execute(
        "INSERT INTO files(path, sha256, parsed_ok, error) VALUES(?, ?, ?, ?) "
        "ON CONFLICT(path) DO UPDATE SET sha256 = excluded.sha256, "
        "parsed_ok = excluded.parsed_ok, error = excluded.error",
        (path, file_record.sha256, 1 if file_record.parsed_ok else 0, file_record.error),
    )
    conn.executemany(
        "INSERT OR REPLACE INTO nodes(id, kind, type, name, module_path, file, "
        "start_line, end_line, attrs_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                n.id,
                n.kind,
                n.type,
                n.name,
                n.module_path,
                n.file,
                n.start_line,
                n.end_line,
                json.dumps(n.attrs, sort_keys=True, default=str),
            )
            for n in nodes
        ],
    )
    conn.executemany(
        "INSERT INTO edges(src, dst, kind, attr, file, line) VALUES(?, ?, ?, ?, ?, ?)",
        [(e.src, e.dst, e.kind, e.attr, e.file, e.line) for e in edges],
    )
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message, module_path) "
        "VALUES(?, ?, ?, ?, ?)",
        [(d.file, d.line, d.code, d.message, module_path or "") for d in diagnostics],
    )
    conn.commit()


def upsert_file(conn: sqlite3.Connection, record: FileRecord) -> None:
    """Track a file that yields no nodes of its own (a Terragrunt include or read config)."""
    conn.execute(
        "INSERT INTO files(path, sha256, parsed_ok, error) VALUES(?, ?, ?, ?) "
        "ON CONFLICT(path) DO UPDATE SET sha256 = excluded.sha256, "
        "parsed_ok = excluded.parsed_ok, error = excluded.error",
        (record.path, record.sha256, 1 if record.parsed_ok else 0, record.error),
    )


def get_file_prefixes(conn: sqlite3.Connection) -> dict[tuple[str, str], str]:
    """Return stored (file, module_path) -> sha256 of the content last parsed."""
    rows = conn.execute("SELECT path, module_path, sha256 FROM file_prefixes").fetchall()
    return {(str(r["path"]), str(r["module_path"])): str(r["sha256"]) for r in rows}


def delete_file_prefixes(
    conn: sqlite3.Connection, pairs: Iterable[tuple[str, str]]
) -> None:
    """Drop the rows of (file, module_path) instances no longer reached."""
    for path, module_path in pairs:
        conn.execute(
            "DELETE FROM nodes WHERE file = ? AND module_path = ?", (path, module_path)
        )
        conn.execute(
            "DELETE FROM diagnostics WHERE file = ? AND module_path = ?",
            (path, module_path),
        )
        conn.execute(
            "DELETE FROM file_prefixes WHERE path = ? AND module_path = ?",
            (path, module_path),
        )
    conn.commit()


def delete_stale_files(conn: sqlite3.Connection, removed: Iterable[str]) -> None:
    for path in removed:
        conn.execute("DELETE FROM files WHERE path = ?", (path,))
        conn.execute("DELETE FROM nodes WHERE file = ?", (path,))
        conn.execute("DELETE FROM edges WHERE file = ?", (path,))
        conn.execute("DELETE FROM diagnostics WHERE file = ?", (path,))
        conn.execute("DELETE FROM file_prefixes WHERE path = ?", (path,))
    conn.commit()


def replace_edges(conn: sqlite3.Connection, edges: Sequence[EdgeRecord]) -> None:
    """Rewrite the full edge table (after a global re-resolution pass)."""
    conn.execute("DELETE FROM edges")
    conn.executemany(
        "INSERT INTO edges(src, dst, kind, attr, file, line) VALUES(?, ?, ?, ?, ?, ?)",
        [(e.src, e.dst, e.kind, e.attr, e.file, e.line) for e in edges],
    )
    conn.commit()


def incomplete_codes(conn: sqlite3.Connection) -> list[str]:
    """Confinement/budget refusals that left files out of the snapshot (empty when complete)."""
    raw = get_meta(conn, "incomplete")
    try:
        data = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [str(c) for c in data] if isinstance(data, list) else []


def _mapped_checkouts(raw: str | None) -> list[Path]:
    """Directories the last sync was told to read (--module-source), from its recorded options."""
    try:
        data = json.loads(raw) if raw else {}
        pairs = data.get("ms") if isinstance(data, dict) else None
        return [Path(str(p[1])) for p in pairs or [] if isinstance(p, list) and len(p) == 2]
    except ValueError:
        return []


def is_stale(conn: sqlite3.Connection, root: str | Path) -> list[str]:
    """Compare file hashes on disk against the snapshot; return changed paths.

    Every read goes through the same confinement helper as sync, so a symlink or special file
    hashes to the same refusal marker it was stored with. A file whose size, mtime and inode still
    match what sync recorded is not read again (any mismatch hashes it); each path is resolved
    once per check."""
    from infragraph_slicer import confine, tf_extractor  # lazy: tf_extractor imports store

    with confine.realpath_cache():
        root_path = Path(root).resolve()
        boundary = confine.sync_boundary(root_path)
        extra = _mapped_checkouts(get_meta(conn, "tg_options"))
        with confine.trust_stats(load_trusted_stats(conn, boundary, extra)):
            return _is_stale(conn, root_path, boundary, extra)


def _is_stale(conn: sqlite3.Connection, root_path: Path, boundary: Path, extra: list[Path]) -> list[str]:
    from infragraph_slicer import confine, tf_extractor

    budget_marker = f"{confine.REJECTED_PREFIX}{confine.SYNC_BUDGET_EXCEEDED}"
    stored = get_files(conn)
    changed: set[str] = set()
    seen: set[str] = set()

    def digest(path: Path) -> str:
        fast = confine.digest_trusted(path)
        return fast if fast is not None else confine.read_confined(path, boundary, None, extra).digest()

    recorded = get_meta(conn, "modules_json")
    if recorded is not None and recorded != tf_extractor._registry_fingerprint(
        tf_extractor.load_registry_modules(root_path)
    ):
        changed.add(".terraform/modules/modules.json")
    recorded_vars = get_meta(conn, "tfvars_digests")
    if recorded_vars is not None:
        try:
            before = json.loads(recorded_vars)
        except ValueError:
            before = {}
        now = tf_extractor.tfvars_digests(root_path)
        for name in sorted(set(before) | set(now)):
            if before.get(name) == budget_marker:
                continue  # the sync budget was spent before this file; it was never read
            if before.get(name) != now.get(name):
                changed.add(name)
    from infragraph_slicer import terragrunt

    changed.update(terragrunt.stale_reads(conn, root_path, extra))
    tracked_dirs = {
        Path(rel).parent.as_posix() for rel in stored if rel.endswith(".tf")
    } | {"."}  # only parsed .tf marks a module dir: scripts are collected from every dir, .tf only from module dirs
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [
            d
            for d in dirnames
            if not d.startswith(".")
            and d not in (".terraform", ".infragraph", "__pycache__")
        ]
        for name in filenames:
            if not (name.endswith(".tf") or name == "terragrunt.hcl" or is_script_name(name)):
                continue
            full = Path(dirpath) / name
            rel = full.relative_to(root_path).as_posix()
            seen.add(rel)
            if rel not in stored and name.endswith(".tf") and Path(rel).parent.as_posix() not in tracked_dirs:
                continue  # e.g. examples/: sync never parses unreferenced module dirs
            if stored.get(rel) == budget_marker:
                continue  # sync-wide budget was spent before this file; it was never indexed
            if stored.get(rel) != digest(full):
                changed.add(rel)
    for rel, stored_digest in stored.items():
        if rel in seen:
            continue
        outside = root_path / rel  # module files above root or under .terraform are not walked; hash them directly
        if stored_digest == budget_marker:
            continue
        if not (os.path.lexists(outside) and digest(outside) == stored_digest):
            changed.add(rel)
    return sorted(changed)


def load_nodes(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM nodes ORDER BY id").fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        out.append(dict(r))
    return out


def load_edges(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM edges").fetchall()
    return [dict(r) for r in rows]


def load_diagnostics(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM diagnostics WHERE rowid IN "
        "(SELECT MIN(rowid) FROM diagnostics GROUP BY file, line, code, message)"
    ).fetchall()
    return [dict(r) for r in rows]


def count_edges(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0])


def count_nodes(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0])


def count_diagnostics(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COUNT(*) FROM (SELECT DISTINCT file, line, code, message "
        "FROM diagnostics)"
    ).fetchone()
    return int(row[0])


def node_exists(conn: sqlite3.Connection, node_id: str) -> bool:
    row = conn.execute("SELECT 1 FROM nodes WHERE id = ?", (node_id,)).fetchone()
    return row is not None


def _json_value(raw: Any, fallback: Any) -> Any:
    try:
        return json.loads(str(raw))
    except (ValueError, TypeError):
        return fallback


def load_plan_data(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Return ingested plan/state data keyed by node id, with per-instance rows."""
    rows = conn.execute(
        "SELECT node_id, instance, address, plan_actions_json, planned_json, "
        "state_values_json FROM plan_data ORDER BY node_id, instance"
    ).fetchall()
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        node_id = str(row["node_id"])
        raw_actions = _json_value(row["plan_actions_json"], [])
        actions = (
            [str(item) for item in raw_actions]
            if isinstance(raw_actions, list)
            else []
        )
        entry: dict[str, Any] = {
            "instance": str(row["instance"]),
            "address": str(row["address"]),
            "plan_actions": actions,
            "planned": _json_value(row["planned_json"], None),
            "state_values": _json_value(row["state_values_json"], None),
        }
        grouped.setdefault(node_id, []).append(entry)
    out: dict[str, dict[str, Any]] = {}
    for node_id, entries in grouped.items():
        out[node_id] = _merge_plan_entries(entries)
    return out


def _merge_plan_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    first = entries[0]
    merged: dict[str, Any] = {
        "instance": first["instance"],
        "address": first["address"],
        "plan_actions": list(first["plan_actions"]),
        "planned": first["planned"],
        "state_values": first["state_values"],
        "instances": [dict(entry) for entry in entries],
    }
    for entry in entries[1:]:
        if merged["planned"] is None and entry["planned"] is not None:
            merged["planned"] = entry["planned"]
        if merged["state_values"] is None and entry["state_values"] is not None:
            merged["state_values"] = entry["state_values"]
        for action in entry["plan_actions"]:
            if action not in merged["plan_actions"]:
                merged["plan_actions"].append(action)
    return merged
