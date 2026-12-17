from __future__ import annotations

from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.tf_extractor import sync_root

FIXTURE = Path(__file__).parent / "fixtures" / "module_above_root"


def test_module_sourced_from_above_root_syncs_and_is_not_stale(tmp_path: Path) -> None:
    # Module repos keep examples under examples/<name> with source = "../.."
    root = FIXTURE / "examples" / "basic"
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        ids = {row["id"] for row in store.load_nodes(conn)}
        assert "module.queue.aws_sqs_queue.this" in ids
        assert "../../main.tf" in store.get_files(conn)
        assert store.is_stale(conn, root) == []
    finally:
        conn.close()


def test_unreferenced_example_dirs_do_not_make_module_root_stale(tmp_path: Path) -> None:
    db = tmp_path / "g.db"
    sync_root(FIXTURE, db)
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, FIXTURE) == []
    finally:
        conn.close()


def test_new_tf_file_in_parsed_dir_is_still_stale(tmp_path: Path) -> None:
    import shutil

    root = tmp_path / "stack"
    shutil.copytree(FIXTURE, root)
    db = tmp_path / "g.db"
    sync_root(root, db)
    (root / "extra.tf").write_text('resource "aws_sqs_queue" "x" {}\n')
    conn = store.connect(db)
    try:
        assert store.is_stale(conn, root) == ["extra.tf"]
    finally:
        conn.close()


def test_module_source_outside_git_repo_is_not_followed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "main.tf").write_text('module "x" {\n  source = "../outside"\n}\n')
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "main.tf").write_text('resource "aws_sqs_queue" "leak" {}\n')
    db = tmp_path / "g.db"
    sync_root(repo, db)
    conn = store.connect(db)
    try:
        ids = {row["id"] for row in store.load_nodes(conn)}
        codes = {row["code"] for row in store.load_diagnostics(conn)}
        assert "module.x.aws_sqs_queue.leak" not in ids
        assert "MODULE_OUTSIDE_REPO" in codes
    finally:
        conn.close()


def test_without_git_repo_module_sources_stay_inside_synced_root(tmp_path: Path) -> None:
    root = tmp_path / "stack"
    root.mkdir()
    (root / "main.tf").write_text('module "x" {\n  source = "../outside"\n}\n')
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "main.tf").write_text('resource "aws_sqs_queue" "leak" {}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        ids = {row["id"] for row in store.load_nodes(conn)}
        codes = {row["code"] for row in store.load_diagnostics(conn)}
        assert "module.x.aws_sqs_queue.leak" not in ids
        assert "MODULE_OUTSIDE_REPO" in codes
    finally:
        conn.close()
