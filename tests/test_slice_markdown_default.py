"""A5: slice defaults to markdown (smaller), loses nothing the xml carries, and xml stays selectable."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from infragraph_slicer.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def _sync_fixture(fixture: str, tmp_path: Path) -> Path:
    db = tmp_path / "graph.db"
    assert main(["sync", str(FIXTURES / fixture), "--db", str(db)]) == 0
    return db


def _slice(capsys, db: Path, *extra: str) -> str:
    assert main(["slice", "--db", str(db), "module.app.aws_lb_listener.https", "--depth", "2", *extra]) == 0
    return capsys.readouterr().out


def test_default_is_markdown_and_smaller_than_xml(tmp_path, capsys) -> None:
    db = _sync_fixture("module_chain", tmp_path)
    capsys.readouterr()
    default = _slice(capsys, db)
    xml = _slice(capsys, db, "--format", "xml")
    assert default.startswith("# Slice") and xml.startswith("<?xml")
    assert len(default) < len(xml)


def test_markdown_keeps_every_node_location_the_xml_has(tmp_path, capsys) -> None:
    db = _sync_fixture("module_chain", tmp_path)
    capsys.readouterr()
    md = _slice(capsys, db)
    root = ET.fromstring(_slice(capsys, db, "--format", "xml"))
    nodes = [n for n in root.iter("node") if n.get("file")]  # coverage entries are bare ids
    assert nodes
    for node in nodes:
        assert str(node.get("id")) in md
        assert f"{node.get('file')}:{node.get('lines')}" in md
        assert f"{node.get('edge_file')}:{node.get('edge_line')}" in md
