from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.delta import delta
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"


def _db_for(root: Path, db: Path) -> Path:
    sync_root(root, db)
    return db


def _fixture_db(fixture: str, tmp_path: Path, name: str) -> Path:
    return _db_for(FIXTURES / fixture, tmp_path / name)


def _delta_payload(base_db: Path, head_db: Path) -> dict[str, Any]:
    base_conn = store.connect(base_db)
    head_conn = store.connect(head_db)
    try:
        return delta(base_conn, head_conn)
    finally:
        base_conn.close()
        head_conn.close()


def _rule_ids(findings: list[dict[str, Any]]) -> set[str]:
    return {str(finding["rule_id"]) for finding in findings}


def _delta_cli(base_db: Path, head_db: Path, *extra: str) -> int:
    return main(
        [
            "delta",
            "--base-db",
            str(base_db),
            "--head-db",
            str(head_db),
            *extra,
        ]
    )


def test_hardened_to_vulnerable_is_widening(tmp_path: Path, capsys) -> None:
    base_db = _fixture_db("open_sg_rds_hardened", tmp_path, "base.db")
    head_db = _fixture_db("open_sg_rds", tmp_path, "head.db")
    payload = _delta_payload(base_db, head_db)
    assert "EXP001" in _rule_ids(payload["findings_new"])
    assert payload["widening"] is True
    assert _delta_cli(base_db, head_db, "--fail-on", "widening") == 1
    out = capsys.readouterr().out
    assert json.loads(out)["widening"] is True


def test_vulnerable_to_hardened_resolves_findings(tmp_path: Path, capsys) -> None:
    base_db = _fixture_db("open_sg_rds", tmp_path, "base.db")
    head_db = _fixture_db("open_sg_rds_hardened", tmp_path, "head.db")
    payload = _delta_payload(base_db, head_db)
    assert "EXP001" in _rule_ids(payload["findings_resolved"])
    assert payload["widening"] is False
    assert _delta_cli(base_db, head_db, "--fail-on", "widening") == 0
    capsys.readouterr()


def test_tag_only_change_is_not_widening(tmp_path: Path, capsys) -> None:
    base_root = tmp_path / "base"
    head_root = tmp_path / "head"
    shutil.copytree(FIXTURES / "open_sg_rds_hardened", base_root)
    shutil.copytree(FIXTURES / "open_sg_rds_hardened", head_root)
    head_tf = head_root / "main.tf"
    head_tf.write_text(
        head_tf.read_text(encoding="utf-8").replace(
            'Name = "acme-main"', 'Name = "acme-main-renamed"', 1
        ),
        encoding="utf-8",
    )
    base_db = _db_for(base_root, tmp_path / "base.db")
    head_db = _db_for(head_root, tmp_path / "head.db")
    payload = _delta_payload(base_db, head_db)
    assert payload["widening"] is False
    changed = {
        item["id"]: {change["attr"] for change in item["changes"]}
        for item in payload["nodes_changed"]
    }
    assert "aws_vpc.main" in changed
    assert "tags" in changed["aws_vpc.main"]
    assert _delta_cli(base_db, head_db, "--fail-on", "widening") == 0
    out = capsys.readouterr().out
    assert json.loads(out)["widening"] is False


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=Test User",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_git_base_mode_detects_widening(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copy(
        FIXTURES / "open_sg_rds_hardened" / "main.tf", repo / "main.tf"
    )
    _git(repo, "init", "-q")
    _git(repo, "add", "main.tf")
    _git(repo, "commit", "-q", "-m", "hardened")
    shutil.copy(FIXTURES / "open_sg_rds" / "main.tf", repo / "main.tf")
    assert (
        main(
            [
                "delta",
                "--root",
                str(repo),
                "--git-base",
                "HEAD",
                "--fail-on",
                "widening",
            ]
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert "EXP001" in _rule_ids(payload["findings_new"])
    assert payload["widening"] is True


def test_delta_refuses_stale_db(tmp_path: Path, capsys) -> None:
    base_root = tmp_path / "base_root"
    shutil.copytree(FIXTURES / "open_sg_rds_hardened", base_root)
    head_root = tmp_path / "head_root"
    shutil.copytree(FIXTURES / "open_sg_rds", head_root)
    base_db = _db_for(base_root, tmp_path / "base.db")
    head_db = _db_for(head_root, tmp_path / "head.db")
    main_tf = base_root / "main.tf"
    main_tf.write_text(
        main_tf.read_text(encoding="utf-8") + "\n", encoding="utf-8"
    )
    assert _delta_cli(base_db, head_db) == 2
    err = capsys.readouterr().err
    assert "StaleSnapshotError" in err
    assert "hint: rerun infragraph-slicer sync" in err
