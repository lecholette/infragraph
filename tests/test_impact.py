from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.impact import impact
from infragraph_slicer.slicer import AnchorError
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"


def _connect(fixture: str, tmp_path: Path) -> sqlite3.Connection:
    db = tmp_path / f"{fixture}.db"
    sync_root(FIXTURES / fixture, db)
    return store.connect(db)


def _nodes_by_id(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {node["id"]: node for node in payload["nodes"]}


def test_vpc_impact_reaches_db_instance(tmp_path: Path) -> None:
    conn = _connect("open_sg_rds", tmp_path)
    try:
        payload = impact(conn, "aws_vpc.main")
    finally:
        conn.close()
    nodes = _nodes_by_id(payload)
    assert "aws_db_instance.main" in nodes
    db_node = nodes["aws_db_instance.main"]
    assert db_node["depth"] >= 2
    path = db_node["witness_path"]
    assert path
    assert {"src", "dst", "attr", "file", "line"} == set(path[0])


def test_impact_crosses_module_boundary(tmp_path: Path) -> None:
    conn = _connect("module_chain", tmp_path)
    try:
        payload = impact(conn, "module.network.aws_vpc.main")
    finally:
        conn.close()
    nodes = _nodes_by_id(payload)
    app_resources = [
        node_id
        for node_id in nodes
        if node_id.startswith("module.app.") and ".var." not in node_id
    ]
    assert app_resources
    assert "module.app.aws_lb.main" in nodes
    assert nodes["module.app.aws_lb.main"]["depth"] >= 2


def test_replacement_risk_for_db_instance(tmp_path: Path) -> None:
    conn = _connect("open_sg_rds", tmp_path)
    try:
        payload = impact(conn, "aws_db_instance.main")
    finally:
        conn.close()
    risk = payload["replacement_risk"]
    assert "storage_encrypted" in risk["attributes"]
    assert risk["source"] == "curated; confirm with a plan"


def test_security_findings_include_exp001_for_sg(tmp_path: Path) -> None:
    conn = _connect("open_sg_rds", tmp_path)
    try:
        payload = impact(conn, "aws_security_group.db")
    finally:
        conn.close()
    rule_ids = {finding["rule_id"] for finding in payload["security_findings"]}
    assert "EXP001" in rule_ids


def test_max_nodes_truncates(tmp_path: Path) -> None:
    conn = _connect("open_sg_rds", tmp_path)
    try:
        payload = impact(conn, "aws_vpc.main", max_nodes=1)
    finally:
        conn.close()
    assert payload["truncated"] is True
    assert len(payload["nodes"]) == 1
    assert payload["counts"]["omitted"] >= 1


def test_unknown_anchor_raises(tmp_path: Path) -> None:
    conn = _connect("open_sg_rds", tmp_path)
    try:
        with pytest.raises(AnchorError):
            impact(conn, "aws_vpc.missing")
    finally:
        conn.close()


def test_impact_cli_formats_and_stale_refusal(tmp_path: Path, capsys) -> None:
    db = tmp_path / "graph.db"
    assert main(["sync", str(FIXTURES / "open_sg_rds"), "--db", str(db)]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "impact",
                "--db",
                str(db),
                "aws_vpc.main",
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert "aws_db_instance.main" in _nodes_by_id(payload)
    assert (
        main(
            [
                "impact",
                "--db",
                str(db),
                "aws_vpc.main",
                "--format",
                "hybrid",
            ]
        )
        == 0
    )
    hybrid = capsys.readouterr().out.splitlines()
    assert hybrid
    assert all(len(line.split("\t")) == 4 for line in hybrid)
    assert main(["impact", "--db", str(db), "aws_vpc.missing"]) == 2
    capsys.readouterr()
