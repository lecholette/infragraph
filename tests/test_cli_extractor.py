from __future__ import annotations

import json
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"


def _sync(fixture: str, tmp_path: Path) -> Path:
    db = tmp_path / f"{fixture}.db"
    sync_root(FIXTURES / fixture, db)
    return db


def test_cli_script_links_invokes_edges(tmp_path: Path) -> None:
    db = _sync("cli_script", tmp_path)
    conn = store.connect(db)
    try:
        nodes = {row["id"]: row for row in store.load_nodes(conn)}
        edges = [
            edge
            for edge in store.load_edges(conn)
            if edge["kind"] == "INVOKES"
        ]
    finally:
        conn.close()
    s3_node = nodes["cli.deploy.sh:4"]
    attrs = json.loads(s3_node["attrs_json"])
    assert attrs["service"] == "s3"
    assert attrs["operation"] == "cp"
    assert s3_node["kind"] == "cli_call"
    by_src = {(edge["src"], edge["dst"]): edge for edge in edges}
    s3_edge = by_src[("cli.deploy.sh:4", "aws_s3_bucket.logs")]
    assert s3_edge["file"] == "deploy.sh"
    assert s3_edge["line"] == 4
    lambda_edge = by_src[("cli.deploy.sh:5", "aws_lambda_function.ingest")]
    assert lambda_edge["file"] == "deploy.sh"
    assert lambda_edge["line"] == 5


def test_cli_risky_rules_and_dynamic_argument(tmp_path: Path) -> None:
    db = _sync("cli_risky", tmp_path)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
        diagnostics = store.load_diagnostics(conn)
        edges = [
            edge
            for edge in store.load_edges(conn)
            if edge["kind"] == "INVOKES"
        ]
    finally:
        conn.close()
    rule_ids = {finding.rule_id for finding in result.findings}
    assert {"CLI001", "CLI002", "CLI003", "CLI006"} <= rule_ids
    cli001 = [f for f in result.findings if f.rule_id == "CLI001"]
    assert cli001
    assert cli001[0].anchor == "cli.risky.sh:4"
    assert all(hop.node.startswith("cli.") for hop in cli001[0].path)
    cli002 = [f for f in result.findings if f.rule_id == "CLI002"]
    assert cli002[0].anchor == "cli.risky.sh:5"
    cli003 = [f for f in result.findings if f.rule_id == "CLI003"]
    assert cli003[0].anchor == "cli.risky.sh:6"
    dynamic = [d for d in diagnostics if d["code"] == "CLI_DYNAMIC_ARG"]
    assert dynamic
    assert any("cli.risky.sh:7" in d["message"] for d in dynamic)
    assert all(edge["src"] != "cli.risky.sh:7" for edge in edges)


def test_cli_call_sliced_through_normal_anchor(tmp_path: Path, capsys) -> None:
    db = _sync("cli_script", tmp_path)
    assert main(["slice", "--db", str(db), "cli.deploy.sh:4", "--format", "xml"]) == 0
    out = capsys.readouterr().out
    root = ET.fromstring(out)
    target = root.find("target")
    assert target is not None
    assert target.get("id") == "cli.deploy.sh:4"


def test_script_formats_continuations_and_redaction(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "main.tf").write_text(
        'resource "aws_secretsmanager_secret" "db" {\n'
        '  name = "prod/db"\n'
        "}\n"
        'resource "aws_kms_key" "main" {\n'
        '  description = "main key"\n'
        "}\n"
    )
    (root / "Makefile").write_text(
        "deploy:\n"
        "\taws secretsmanager put-secret-value \\\n"
        "\t\t--secret-id prod/db \\\n"
        "\t\t--secret-string super-secret-value\n"
    )
    (root / "Dockerfile").write_text(
        "FROM alpine\n"
        "RUN aws kms disable-key --key-id alias/main; echo done\n"
    )
    (root / "ci.yml").write_text(
        "jobs:\n"
        "  deploy:\n"
        "    steps:\n"
        "      - run: aws s3 ls --bucket prod-db\n"
    )
    (root / ".hidden").mkdir()
    (root / ".hidden" / "skip.sh").write_text(
        "aws s3 cp x s3://prod-db/y\n"
    )
    db = tmp_path / "formats.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        nodes = store.load_nodes(conn)
        edges = [
            edge
            for edge in store.load_edges(conn)
            if edge["kind"] == "INVOKES"
        ]
    finally:
        conn.close()
    ids = {row["id"] for row in nodes}
    assert "cli.Makefile:2" in ids
    assert "cli.Dockerfile:2" in ids
    assert "cli.ci.yml:4" in ids
    assert not any(node_id.startswith("cli..hidden") for node_id in ids)
    make_node = next(row for row in nodes if row["id"] == "cli.Makefile:2")
    attrs = json.loads(make_node["attrs_json"])
    assert attrs["service"] == "secretsmanager"
    assert attrs["operation"] == "put-secret-value"
    assert "super-secret-value" not in make_node["attrs_json"]
    assert "<redacted>" in attrs["args"]
    assert ("cli.Makefile:2", "aws_secretsmanager_secret.db") in {
        (edge["src"], edge["dst"]) for edge in edges
    }
    assert ("cli.Dockerfile:2", "aws_kms_key.main") in {
        (edge["src"], edge["dst"]) for edge in edges
    }


CLI_SECRETS = tuple(f"Hunter2Literal{suffix}" for suffix in "ABCDE")


def _all_table_text(db: Path) -> str:
    conn = sqlite3.connect(db)
    try:
        chunks: list[str] = []
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        for (table,) in tables:
            rows = conn.execute(f'SELECT * FROM "{table}"').fetchall()
            for row in rows:
                for cell in row:
                    if cell is not None:
                        chunks.append(str(cell))
        return "\n".join(chunks)
    finally:
        conn.close()


def test_cli_secrets_not_persisted_or_emitted(
    tmp_path: Path, capsys
) -> None:
    db = _sync("sec_regressions/cli_secrets", tmp_path)
    table_text = _all_table_text(db)
    for secret in CLI_SECRETS:
        assert secret not in table_text
    for line in range(1, 6):
        for fmt in ("xml", "json", "markdown"):
            assert (
                main(
                    [
                        "slice",
                        "--db",
                        str(db),
                        f"cli.deploy.sh:{line}",
                        "--format",
                        fmt,
                    ]
                )
                == 0
            )
            out = capsys.readouterr().out
            for secret in CLI_SECRETS:
                assert secret not in out
    for fmt in ("markdown", "json", "sarif"):
        main(["exposure", "--db", str(db), "--format", fmt])
        out = capsys.readouterr().out
        for secret in CLI_SECRETS:
            assert secret not in out


def test_ip_permissions_structured_cidrs_trigger_cli001(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "deploy.sh").write_text(
        "aws ec2 authorize-security-group-ingress --group-id sg-1 "
        "--ip-permissions '[{\"IpProtocol\":\"tcp\",\"FromPort\":22,"
        "\"ToPort\":22,\"IpRanges\":[{\"CidrIp\":\"0.0.0.0/0\","
        "\"Description\":\"tok=abc\"}]}]'\n"
    )
    db = tmp_path / "ip_perms.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
        nodes = store.load_nodes(conn)
    finally:
        conn.close()
    assert "CLI001" in {finding.rule_id for finding in result.findings}
    text = _all_table_text(db)
    assert "tok=abc" not in text
    assert "Description" not in text
    cli = next(node for node in nodes if node["kind"] == "cli_call")
    attrs = json.loads(cli["attrs_json"])
    assert attrs["ip_permissions"] == [
        {"from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]}
    ]
    assert "tok=abc" not in cli["attrs_json"]
    assert "Description" not in cli["attrs_json"]


DASH_SECRETS = ("DashLeakLiteral1", "DashLeakLiteral2")


def test_cli_dash_prefixed_secrets_not_persisted_or_emitted(
    tmp_path: Path, capsys
) -> None:
    db = _sync("sec_regressions/cli_dash_secrets", tmp_path)
    table_text = _all_table_text(db)
    for secret in DASH_SECRETS:
        assert secret not in table_text
    for line in range(1, 3):
        for fmt in ("xml", "json", "markdown"):
            assert (
                main(
                    [
                        "slice",
                        "--db",
                        str(db),
                        f"cli.deploy.sh:{line}",
                        "--format",
                        fmt,
                    ]
                )
                == 0
            )
            out = capsys.readouterr().out
            for secret in DASH_SECRETS:
                assert secret not in out
    for fmt in ("markdown", "json", "sarif"):
        main(["exposure", "--db", str(db), "--format", fmt])
        out = capsys.readouterr().out
        for secret in DASH_SECRETS:
            assert secret not in out
