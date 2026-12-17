from __future__ import annotations

import shutil
from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.tf_extractor import sync_root

FIXTURE = Path(__file__).parent / "registry_modules"


def _diag_codes(conn) -> list[str]:  # type: ignore[no-untyped-def]
    return [r["code"] for r in store.load_diagnostics(conn)]


def test_modules_json_maps_registry_module_into_graph(tmp_path: Path) -> None:
    db = tmp_path / "g.db"
    stats = sync_root(FIXTURE, db)
    assert stats["files_parsed"] <= stats["files_total"]
    conn = store.connect(db)
    try:
        ids = {row["id"] for row in store.load_nodes(conn)}
        assert "module.vpc.aws_vpc.this" in ids
        codes = _diag_codes(conn)
        # only the unmapped registry module stays remote
        assert codes.count("REMOTE_MODULE") == 1
        assert not [r for r in store.load_diagnostics(conn) if r["code"] == "UNRESOLVED_REF"]
        edges = {(e["src"], e["dst"]) for e in store.load_edges(conn)}
        assert ("aws_security_group.app", "module.vpc.output.vpc_id") in edges
        assert store.is_stale(conn, FIXTURE) == []
    finally:
        conn.close()


def test_without_modules_json_registry_module_stays_remote(tmp_path: Path) -> None:
    root = tmp_path / "stack"
    shutil.copytree(FIXTURE, root)
    shutil.rmtree(root / ".terraform")
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        ids = {row["id"] for row in store.load_nodes(conn)}
        assert "module.vpc.aws_vpc.this" not in ids
        assert _diag_codes(conn).count("REMOTE_MODULE") == 2
    finally:
        conn.close()


def test_registry_module_edit_is_stale_and_resync_reparses(tmp_path: Path) -> None:
    root = tmp_path / "stack"
    shutil.copytree(FIXTURE, root)
    db = tmp_path / "g.db"
    sync_root(root, db)
    target = root / ".terraform" / "modules" / "vpc" / "main.tf"
    target.write_text(target.read_text() + "\n# changed\n")
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, root) == [".terraform/modules/vpc/main.tf"]
    finally:
        conn.close()
    assert sync_root(root, db)["files_parsed"] == 1


def _manifest(root: Path, modules: list[dict]) -> None:  # type: ignore[type-arg]
    import json

    (root / ".terraform" / "modules" / "modules.json").write_text(json.dumps({"Modules": modules}))


def test_manifest_source_mismatch_is_not_mapped(tmp_path: Path) -> None:
    root = tmp_path / "stack"
    shutil.copytree(FIXTURE, root)
    # .tf says s3-bucket for "other"; manifest claims Key other is the vpc module dir
    _manifest(
        root,
        [
            {
                "Key": "other",
                "Source": "registry.terraform.io/terraform-aws-modules/vpc/aws",
                "Dir": ".terraform/modules/vpc",
            }
        ],
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        ids = {row["id"] for row in store.load_nodes(conn)}
        assert not any(i.startswith("module.other.") for i in ids)
        assert _diag_codes(conn).count("REMOTE_MODULE") == 2
    finally:
        conn.close()


def test_manifest_dir_outside_modules_dir_is_ignored(tmp_path: Path) -> None:
    root = tmp_path / "stack"
    shutil.copytree(FIXTURE, root)
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / "main.tf").write_text('resource "aws_sqs_queue" "evil" {}\n')
    _manifest(
        root,
        [
            {
                "Key": "other",
                "Source": "registry.terraform.io/terraform-aws-modules/s3-bucket/aws",
                "Dir": "../evil",
            }
        ],
    )
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        ids = {row["id"] for row in store.load_nodes(conn)}
        assert "module.other.aws_sqs_queue.evil" not in ids
    finally:
        conn.close()


def test_modules_json_change_makes_snapshot_stale(tmp_path: Path) -> None:
    root = tmp_path / "stack"
    shutil.copytree(FIXTURE, root)
    db = tmp_path / "g.db"
    sync_root(root, db)
    _manifest(root, [])
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, root) == [".terraform/modules/modules.json"]
    finally:
        conn.close()
