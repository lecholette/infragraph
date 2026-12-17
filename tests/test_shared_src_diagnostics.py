from pathlib import Path

from infragraph_slicer import mapper, store
from infragraph_slicer.tf_extractor import sync_root


def test_shared_source_diagnostics_not_duplicated(tmp_path: Path) -> None:
    root = tmp_path / "r"
    (root / "m").mkdir(parents=True)
    calls = "".join(f'module "{n}" {{\n  source = "./m"\n}}\n' for n in "abc")
    (root / "main.tf").write_text(calls)
    (root / "m" / "main.tf").write_text('resource "bad" {\n')
    db = tmp_path / "x.db"
    summary = sync_root(root, db)
    conn = store.connect(db)
    rows = store.load_diagnostics(conn)
    assert len(rows) == 1
    assert summary["diagnostics"] == 1
    assert store.count_diagnostics(conn) == 1
    assert mapper._diagnostic_summary(conn)["total"] == 1
