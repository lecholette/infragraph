from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"


def _attr_line(text: str, attr: str) -> int:
    for index, line in enumerate(text.splitlines(), start=1):
        key, sep, _rest = line.strip().partition("=")
        if sep and key.strip() == attr:
            return index
    raise AssertionError(f"attribute {attr} not found")


def _sync(fixture: str, tmp_path: Path) -> Path:
    db = tmp_path / "graph.db"
    sync_root(FIXTURES / fixture, db)
    return db


def test_reference_edge_uses_attribute_line(tmp_path: Path) -> None:
    fixture_text = (FIXTURES / "open_sg_rds" / "main.tf").read_text(encoding="utf-8")
    expected = _attr_line(fixture_text, "vpc_security_group_ids")
    conn = store.connect(_sync("open_sg_rds", tmp_path))
    try:
        row = conn.execute(
            "SELECT line FROM edges WHERE src = ? AND dst = ? "
            "AND kind = 'REFERENCES' AND attr = ?",
            (
                "aws_db_instance.main",
                "aws_security_group.db",
                "vpc_security_group_ids",
            ),
        ).fetchone()
        assert row is not None
        assert int(row["line"]) == expected
    finally:
        conn.close()
