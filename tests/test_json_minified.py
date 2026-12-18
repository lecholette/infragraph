"""JSON output is minified by default (agents read it; indentation is ~24% of the tokens); --pretty restores indent."""
from __future__ import annotations

import json
from pathlib import Path

from infragraph_slicer.cli import main
from infragraph_slicer.tf_extractor import sync_root


def _db(tmp_path: Path) -> Path:
    root = tmp_path / "tf"
    root.mkdir()
    (root / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n')
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _run(capsys, *argv: str) -> str:
    assert main(list(argv)) in (0, 1)
    return capsys.readouterr().out


def test_json_is_minified_by_default(tmp_path, capsys):
    db = _db(tmp_path)
    out = _run(capsys, "query", "--db", str(db), "--type", "aws_s3_bucket", "--format", "json")
    assert json.loads(out)
    assert "\n  " not in out and ": " not in out and ", " not in out


def test_exposure_json_is_minified_by_default(tmp_path, capsys):
    db = _db(tmp_path)
    out = _run(capsys, "exposure", "--db", str(db), "--format", "json", "--fail-on", "none")
    assert json.loads(out) is not None
    assert "\n  " not in out


def test_pretty_flag_restores_indent(tmp_path, capsys):
    db = _db(tmp_path)
    out = _run(capsys, "--pretty", "query", "--db", str(db), "--type", "aws_s3_bucket", "--format", "json")
    assert "\n  " in out
