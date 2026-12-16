from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from infragraph_slicer import plan_ingest, store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.impact import impact
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = FIXTURES / "plan_ingest"
PLAN = ROOT / "plan.json"
SECRET = "pl4n-secret"


def test_unknown_var_without_plan_reports_coverage(tmp_path: Path) -> None:
    db = tmp_path / "no_plan.db"
    sync_root(ROOT, db)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    assert "EXP001" not in {finding.rule_id for finding in result.findings}
    assert any(
        "allowed_cidrs" in entry["why"] for entry in result.unknown_values
    )


def test_plan_resolves_cidrs_and_redacts_secrets(tmp_path: Path, capsys) -> None:
    db = tmp_path / "with_plan.db"
    assert (
        main(
            [
                "sync",
                str(ROOT),
                "--db",
                str(db),
                "--plan",
                str(PLAN),
            ]
        )
        == 0
    )
    capsys.readouterr()
    conn = store.connect(db)
    try:
        result = evaluate(conn)
        plan_entry = store.load_plan_data(conn)["aws_db_instance.main"]
        assert plan_entry["planned"]["password"] == "<redacted>"
        assert plan_entry["planned"]["endpoint"] == "<unknown after apply>"
        payload = impact(conn, "aws_db_instance.main")
        conn.commit()
    finally:
        conn.close()
    exp001 = [f for f in result.findings if f.rule_id == "EXP001"]
    assert exp001
    why_text = " ".join(hop.why.lower() for hop in exp001[0].path)
    assert "plan" in why_text
    assert payload.get("plan_replace") is True
    assert assert_secret_absent(db) == []


def assert_secret_absent(db: Path) -> list[str]:
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    hits: list[str] = []
    try:
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        for table_row in tables:
            table = table_row["name"]
            if table.startswith("sqlite_"):
                continue
            cols = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
            for col_row in cols:
                col = col_row["name"]
                rows = conn.execute(
                    f'SELECT CAST("{col}" AS TEXT) AS v FROM "{table}"'
                ).fetchall()
                for row in rows:
                    if row["v"] and SECRET in row["v"]:
                        hits.append(f"{table}.{col}")
    finally:
        conn.close()
    return hits


def test_secret_not_in_exposure_or_impact_output(
    tmp_path: Path, capsys
) -> None:
    db = tmp_path / "outputs.db"
    assert (
        main(["sync", str(ROOT), "--db", str(db), "--plan", str(PLAN)]) == 0
    )
    capsys.readouterr()
    for args in (
        ["exposure", "--db", str(db), "--format", "json"],
        ["exposure", "--db", str(db)],
        ["impact", "--db", str(db), "aws_db_instance.main", "--format", "json"],
    ):
        main(args)
        out = capsys.readouterr().out
        assert SECRET not in out
    assert main(
        ["impact", "--db", str(db), "aws_db_instance.main", "--format", "json"]
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload.get("plan_replace") is True


def test_unmatched_plan_address_diagnostic(tmp_path: Path) -> None:
    plan = tmp_path / "unmatched.json"
    plan.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "resource_changes": [
                    {
                        "address": "aws_s3_bucket.orphan",
                        "change": {
                            "actions": ["create"],
                            "after": {"bucket": "orphan"},
                            "after_unknown": {},
                            "after_sensitive": {},
                        },
                    }
                ],
            }
        )
    )
    db = tmp_path / "unmatched.db"
    sync_root(ROOT, db, plan_path=plan)
    conn = store.connect(db)
    try:
        diagnostics = store.load_diagnostics(conn)
    finally:
        conn.close()
    unmatched = [d for d in diagnostics if d["code"] == "PLAN_UNMATCHED"]
    assert unmatched
    assert any("aws_s3_bucket.orphan" in d["message"] for d in unmatched)


def test_strip_instance_keys_and_module_prefix() -> None:
    node_id, instance = plan_ingest.strip_instance_keys(
        'module.a.module.b["x"].aws_instance.web[0]'
    )
    assert node_id == "module.a.module.b.aws_instance.web"
    assert instance == "0"


def test_state_ingest_redacts_sensitive_values(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text(
        json.dumps(
            {
                "values": {
                    "root_module": {
                        "resources": [],
                        "child_modules": [
                            {
                                "address": "module.network",
                                "resources": [
                                    {
                                        "address": "module.network.aws_vpc.main",
                                        "type": "aws_vpc",
                                        "name": "main",
                                        "values": {
                                            "cidr_block": "10.0.0.0/16",
                                            "password": "state-secret",
                                        },
                                        "sensitive_values": {
                                            "password": True
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                }
            }
        )
    )
    db = tmp_path / "state.db"
    sync_root(FIXTURES / "module_chain", db, state_path=state)
    conn = store.connect(db)
    try:
        data = store.load_plan_data(conn)
    finally:
        conn.close()
    module_entry = data.get("module.network.aws_vpc.main")
    assert module_entry is not None
    assert module_entry["state_values"]["cidr_block"] == "10.0.0.0/16"
    assert module_entry["state_values"]["password"] == "<redacted>"
    assert assert_secret_absent(db) == []
    assert "state-secret" not in json.dumps(data)
