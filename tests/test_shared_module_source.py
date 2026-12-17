from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from infragraph_slicer import store, values
from infragraph_slicer.tf_extractor import sync_root

SHARED = 'resource "aws_x" "y" {\n  size = var.size\n}\n\nvariable "size" {}\n'


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _call(name: str, src: str, size: str, extra: str = "") -> str:
    return f'module "{name}" {{\n  source = "{src}"\n  size = "{size}"\n{extra}}}\n'


def _ids(db: Path) -> set[str]:
    conn = store.connect(db)
    try:
        return {r["id"] for r in store.load_nodes(conn)}
    finally:
        conn.close()


def _sync(root: Path, tmp_path: Path) -> tuple[Path, dict[str, int]]:
    db = tmp_path / "g.db"
    return db, sync_root(root, db)


def _basic(root: Path) -> None:
    _write(root / "main.tf", _call("a", "./m", "small") + _call("b", "./m", "large"))
    _write(root / "m" / "main.tf", SHARED)


def test_fresh_sync_keeps_both_calls_with_own_values(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _basic(root)
    db, _ = _sync(root, tmp_path)
    assert {"module.a.aws_x.y", "module.b.aws_x.y"} <= _ids(db)
    conn = store.connect(db)
    try:
        records = {
            r["id"]: store.NodeRecord(
                r["id"], r["kind"], r["type"], r["name"], r["module_path"],
                r["file"], r["start_line"], r["end_line"],
                json.loads(r["attrs_json"]),
            )
            for r in store.load_nodes(conn)
        }
    finally:
        conn.close()
    resolver = values.ValueResolver(records)
    got = {}
    for mod in ("a", "b"):
        node = records[f"module.{mod}.aws_x.y"]
        assert node.module_path == f"module.{mod}"
        res = resolver.resolve(node, node.attrs["size"])
        got[mod] = res.values
    assert got == {"a": ("small",), "b": ("large",)}


def test_resync_no_change_is_stable_and_skips(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _basic(root)
    db, first = _sync(root, tmp_path)
    second = sync_root(root, db)
    assert second["nodes"] == first["nodes"]
    assert second["edges"] == first["edges"]
    assert second["files_parsed"] == 0
    assert {"module.a.aws_x.y", "module.b.aws_x.y"} <= _ids(db)


def test_edit_shared_file_updates_every_call(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _basic(root)
    db, _ = _sync(root, tmp_path)
    _write(root / "m" / "main.tf", SHARED + 'resource "aws_x" "z" {}\n')
    sync_root(root, db)
    ids = _ids(db)
    assert {"module.a.aws_x.z", "module.b.aws_x.z"} <= ids
    assert {"module.a.aws_x.y", "module.b.aws_x.y"} <= ids
    _write(root / "m" / "main.tf", SHARED)  # remove again: both prefixes drop it
    sync_root(root, db)
    ids = _ids(db)
    assert "module.a.aws_x.z" not in ids and "module.b.aws_x.z" not in ids


def test_removing_one_call_drops_its_nodes_only(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _basic(root)
    db, _ = _sync(root, tmp_path)
    _write(root / "main.tf", _call("a", "./m", "small"))
    sync_root(root, db)
    ids = _ids(db)
    assert "module.a.aws_x.y" in ids
    assert not any(i.startswith("module.b") for i in ids)
    conn = store.connect(db)
    try:
        assert {p for _, p in store.get_file_prefixes(conn)} == {"", "module.a"}
        assert store.is_stale(conn, root) == []
    finally:
        conn.close()


def test_adding_call_to_existing_dir(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _write(root / "main.tf", _call("a", "./m", "small"))
    _write(root / "m" / "main.tf", SHARED)
    db, _ = _sync(root, tmp_path)
    assert "module.b.aws_x.y" not in _ids(db)
    _write(root / "main.tf", _call("a", "./m", "small") + _call("b", "./m", "large"))
    sync_root(root, db)
    assert {"module.a.aws_x.y", "module.b.aws_x.y"} <= _ids(db)


def test_for_each_module_plus_second_call(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _write(
        root / "main.tf",
        _call("a", "./m", "s", '  for_each = toset(["x", "y"])\n') + _call("b", "./m", "l"),
    )
    _write(root / "m" / "main.tf", SHARED)
    db, _ = _sync(root, tmp_path)
    assert {"module.a.aws_x.y", "module.b.aws_x.y"} <= _ids(db)


def test_nested_shared_dirs(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _write(root / "main.tf", _call("n1", "./net", "1") + _call("n2", "./net", "2"))
    _write(
        root / "net" / "main.tf",
        'variable "size" {}\nmodule "inner" {\n  source = "../inner"\n  size = var.size\n}\n',
    )
    _write(root / "inner" / "main.tf", SHARED)
    db, _ = _sync(root, tmp_path)
    expected = {"module.n1.module.inner.aws_x.y", "module.n2.module.inner.aws_x.y"}
    assert expected <= _ids(db)
    sync_root(root, db)
    assert expected <= _ids(db)
    _write(root / "main.tf", _call("n1", "./net", "1"))
    sync_root(root, db)
    ids = _ids(db)
    assert "module.n1.module.inner.aws_x.y" in ids
    assert not any(i.startswith("module.n2") for i in ids)


def _stored_diags(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM diagnostics WHERE code = 'MODULE_NOT_FOUND'"
    ).fetchall()


def test_shared_dir_diagnostics_are_per_call(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _write(root / "main.tf", _call("a", "./m", "s") + _call("b", "./m", "l"))
    _write(
        root / "m" / "main.tf",
        'module "gone" {\n  source = "./nope"\n}\n',
    )
    db, _ = _sync(root, tmp_path)
    conn = store.connect(db)
    try:
        rows = _stored_diags(conn)
        assert {d["module_path"] for d in rows} == {"module.a", "module.b"}
        assert len([d for d in store.load_diagnostics(conn) if d["code"] == "MODULE_NOT_FOUND"]) == 1
    finally:
        conn.close()
    _write(root / "main.tf", _call("a", "./m", "s"))
    sync_root(root, db)
    conn = store.connect(db)
    try:
        rows = _stored_diags(conn)
        assert {d["module_path"] for d in rows} == {"module.a"}
    finally:
        conn.close()
