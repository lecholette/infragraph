import json
import shutil
from pathlib import Path

from infragraph_slicer.cli import main
from infragraph_slicer.mapper import render_map
from infragraph_slicer import store

FIXTURES = Path(__file__).parent / "fixtures"


def _copy_fixture(fixture: str, tmp_path: Path) -> Path:
    dest = tmp_path / fixture
    shutil.copytree(FIXTURES / fixture, dest)
    return dest


def test_incremental_sync_reparses_only_changed_files(tmp_path, capsys):
    root = _copy_fixture("open_sg_rds", tmp_path)
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["files_parsed"] == 1

    assert main(["sync", str(root), "--db", str(db)]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["files_parsed"] == 0
    assert second["files_skipped_unchanged"] == 1

    main_file = root / "main.tf"
    main_file.write_text(main_file.read_text() + "\n")
    assert main(["sync", str(root), "--db", str(db)]) == 0
    third = json.loads(capsys.readouterr().out)
    assert third["files_parsed"] == 1
    assert third["files_skipped_unchanged"] == 0


def test_map_fails_when_snapshot_is_stale(tmp_path, capsys):
    root = _copy_fixture("open_sg_rds", tmp_path)
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()

    assert main(["map", "--db", str(db)]) == 0
    capsys.readouterr()

    main_file = root / "main.tf"
    main_file.write_text(main_file.read_text() + "\n")
    assert main(["map", "--db", str(db)]) == 2
    err = capsys.readouterr().err
    assert "StaleSnapshotError" in err
    assert "hint: rerun infragraph-slicer sync" in err


def test_map_json_for_module_chain(tmp_path, capsys):
    root = FIXTURES / "module_chain"
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()

    assert main(["map", "--db", str(db), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    counts = payload["resource_counts"]
    assert counts["aws_lb"] == 1
    assert counts["aws_vpc"] == 1
    assert counts["aws_internet_gateway"] == 1
    assert isinstance(payload["recommend_workflow"]["bypass_slicer"], bool)
    assert payload["diagnostics"]["total"] >= 0


def test_render_map_markdown_and_truncation(tmp_path, capsys):
    root = FIXTURES / "open_sg_rds"
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    conn = store.connect(db)
    try:
        full = render_map(conn, "markdown", None)
        assert "Resources by type" in full
        assert "Workflow recommendation" in full
        small = render_map(conn, "markdown", 10)
        assert "... " in small and " more" in small
    finally:
        conn.close()
