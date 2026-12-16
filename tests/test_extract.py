import json
import sqlite3
from pathlib import Path

from infragraph_slicer.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def _sync(fixture: str, tmp_path: Path) -> Path:
    db = tmp_path / "graph.db"
    assert main(["sync", str(FIXTURES / fixture), "--db", str(db)]) == 0
    return db


def _connect(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    return conn


def test_open_sg_rds_references_security_group(tmp_path):
    conn = _connect(_sync("open_sg_rds", tmp_path))
    node = conn.execute(
        "SELECT start_line, end_line FROM nodes WHERE id = 'aws_db_instance.main'"
    ).fetchone()
    assert node is not None
    edges = conn.execute(
        "SELECT kind, attr, line FROM edges "
        "WHERE src = 'aws_db_instance.main' AND dst = 'aws_security_group.db'"
    ).fetchall()
    assert any(
        e["kind"] == "REFERENCES"
        and e["attr"] == "vpc_security_group_ids"
        and node["start_line"] <= e["line"] <= node["end_line"]
        for e in edges
    )


def test_open_sg_rds_password_redacted(tmp_path):
    conn = _connect(_sync("open_sg_rds", tmp_path))
    row = conn.execute(
        "SELECT attrs_json FROM nodes WHERE id = 'aws_db_instance.main'"
    ).fetchone()
    attrs = json.loads(row["attrs_json"])
    assert attrs["password"] == "<redacted>"


def test_module_chain_nodes_and_edges(tmp_path):
    conn = _connect(_sync("module_chain", tmp_path))
    node = conn.execute(
        "SELECT 1 FROM nodes WHERE id = 'module.network.aws_internet_gateway.main'"
    ).fetchone()
    assert node is not None
    edge = conn.execute(
        "SELECT 1 FROM edges WHERE src = 'var.vpc_cidr' "
        "AND dst = 'module.network.var.vpc_cidr' AND kind = 'MODULE_INPUT'"
    ).fetchone()
    assert edge is not None
    edge = conn.execute(
        "SELECT 1 FROM edges WHERE src = 'module.app' "
        "AND dst = 'module.network.output.vpc_id' AND kind = 'MODULE_OUTPUT'"
    ).fetchone()
    assert edge is not None


def test_cross_account_trust_role_references_policy_data(tmp_path):
    conn = _connect(_sync("cross_account_trust", tmp_path))
    edge = conn.execute(
        "SELECT 1 FROM edges WHERE src = 'aws_iam_role.deployer' "
        "AND dst = 'data.aws_iam_policy_document.deployer_assume' "
        "AND kind = 'REFERENCES'"
    ).fetchone()
    assert edge is not None


def test_unparseable_file_records_parse_error(tmp_path):
    root = tmp_path / "broken_root"
    root.mkdir()
    (root / "main.tf").write_text('resource "aws_vpc" "main" {\n  cidr_block =\n')
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    conn = _connect(db)
    diag = conn.execute(
        "SELECT code FROM diagnostics WHERE code = 'PARSE_ERROR'"
    ).fetchone()
    assert diag is not None
    row = conn.execute("SELECT parsed_ok FROM files WHERE path = 'main.tf'").fetchone()
    assert row["parsed_ok"] == 0
