import json
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from infragraph_slicer import slicer as slicer_mod, store
from infragraph_slicer.cli import main
from infragraph_slicer.slicer import (
    AnchorError,
    BudgetOverflow,
    build_slice,
    resolve_anchor,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _sync_fixture(fixture: str, tmp_path: Path, db_name: str = "graph.db") -> Path:
    db = tmp_path / db_name
    assert main(["sync", str(FIXTURES / fixture), "--db", str(db)]) == 0
    return db


def target_cost_of(db: Path, node_id: str) -> int:
    conn = store.connect(db)
    try:
        node = slicer_mod._node_map(conn)[node_id]
        return slicer_mod.token_cost(slicer_mod.render_body(node))
    finally:
        conn.close()


def _copy_fixture(fixture: str, tmp_path: Path) -> Path:
    dest = tmp_path / fixture
    shutil.copytree(FIXTURES / fixture, dest)
    return dest


def test_slice_db_instance_includes_sg_and_subnet_group(tmp_path, capsys):
    db = _sync_fixture("open_sg_rds", tmp_path)
    capsys.readouterr()
    assert main(["slice", "--db", str(db), "aws_db_instance.main", "--format", "xml"]) == 0
    out = capsys.readouterr().out
    root = ET.fromstring(out)
    target = root.find("target")
    assert target is not None
    assert target.get("id") == "aws_db_instance.main"
    # the body is rebuilt from the stored attributes (no source file is read)
    target_source = target.findtext("source") or ""
    assert "publicly_accessible" in target_source
    assert target.get("file") == "main.tf" and "-" in (target.get("lines") or "")
    uses = {node.get("id"): node for node in target.findall("./uses/node")}
    assert "aws_security_group.db" in uses
    assert "aws_db_subnet_group.main" in uses
    assert "0.0.0.0/0" in (uses["aws_security_group.db"].findtext("source") or "")
    assert uses["aws_security_group.db"].get("edge_line")


def test_slice_never_carries_a_secret_in_any_format(tmp_path, capsys):
    root = _copy_fixture("open_sg_rds", tmp_path)
    main_tf = root / "main.tf"
    main_tf.write_text(
        main_tf.read_text().replace(
            "example-not-a-real-password", "hunter2-secret"
        )
    )
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    for fmt in ("xml", "markdown", "json"):
        assert (
            main(
                [
                    "slice",
                    "--db",
                    str(db),
                    "aws_db_instance.main",
                    "--format",
                    fmt,
                ]
            )
            == 0
        )
        out = capsys.readouterr().out
        assert "hunter2-secret" not in out
        assert "example-not-a-real-password" not in out
        assert "<redacted>" in out  # the body is there, with the secret scrubbed at sync


def test_sensitive_variable_default_is_redacted(tmp_path, capsys):
    root = tmp_path / "stack"
    root.mkdir()
    (root / "main.tf").write_text(
        'variable "db_password" {\n'
        "  type      = string\n"
        "  sensitive = true\n"
        '  default   = "top-secret-value"\n'
        "}\n"
    )
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["slice", "--db", str(db), "var.db_password"]) == 0
    out = capsys.readouterr().out
    assert "top-secret-value" not in out
    assert "<redacted>" in out


def test_file_line_anchor_resolves_to_resource(tmp_path, capsys):
    db = _sync_fixture("open_sg_rds", tmp_path)
    capsys.readouterr()
    conn = store.connect(db)
    try:
        row = conn.execute(
            "SELECT start_line FROM nodes WHERE id = ?", ("aws_security_group.db",)
        ).fetchone()
        assert row is not None
        start_line = int(row[0])
        assert resolve_anchor(conn, f"main.tf:{start_line}") == [
            "aws_security_group.db"
        ]
        assert resolve_anchor(conn, "main.tf:aws_db_instance.main") == [
            "aws_db_instance.main"
        ]
    finally:
        conn.close()
    assert main(["slice", "--db", str(db), f"main.tf:{start_line}", "--format", "xml"]) == 0
    root = ET.fromstring(capsys.readouterr().out)
    target = root.find("target")
    assert target is not None
    assert target.get("id") == "aws_security_group.db"


def test_unknown_anchor_exits_2_with_suggestion(tmp_path, capsys):
    db = _sync_fixture("open_sg_rds", tmp_path)
    capsys.readouterr()
    assert main(["slice", "--db", str(db), "aws_db_instanse.main"]) == 2
    err = capsys.readouterr().err
    assert "did you mean: aws_db_instance.main" in err
    conn = store.connect(db)
    try:
        try:
            resolve_anchor(conn, "aws_db_instanse.main")
            raise AssertionError("expected AnchorError")
        except AnchorError as exc:
            assert "aws_db_instance.main" in exc.suggestions
    finally:
        conn.close()


def test_budget_drops_neighbors_but_keeps_target(tmp_path, capsys):
    db = _sync_fixture("open_sg_rds", tmp_path)
    capsys.readouterr()
    assert (
        main(
            [
                "slice",
                "--db",
                str(db),
                "aws_db_instance.main",
                "--format",
                "json",
                "--max-tokens",
                "100000",
            ]
        )
        == 0
    )
    full = json.loads(capsys.readouterr().out)
    assert "source" in full["targets"][0]
    target_cost = target_cost_of(db, "aws_db_instance.main")
    assert (
        main(
            [
                "slice",
                "--db",
                str(db),
                "aws_db_instance.main",
                "--format",
                "json",
                "--max-tokens",
                str(target_cost),
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    coverage = payload["coverage"]
    assert coverage["budget"]["dropped"]
    assert coverage["next"]


def test_budget_too_small_for_target_exits_2(tmp_path, capsys):
    db = _sync_fixture("open_sg_rds", tmp_path)
    capsys.readouterr()
    assert main(["slice", "--db", str(db), "aws_db_instance.main"]) == 0
    capsys.readouterr()
    conn = store.connect(db)
    try:
        target_cost = target_cost_of(db, "aws_db_instance.main")
    finally:
        conn.close()
    assert (
        main(
            [
                "slice",
                "--db",
                str(db),
                "aws_db_instance.main",
                "--max-tokens",
                str(max(0, target_cost - 1)),
                "--strict-budget",
            ]
        )
        == 2
    )
    err = capsys.readouterr().err
    assert "rerun: infragraph-slicer slice" in err
    assert "--max-tokens" in err
    conn = store.connect(db)
    try:
        try:
            build_slice(conn, FIXTURES / "open_sg_rds", ["aws_db_instance.main"], max_tokens=1, strict_budget=True)
            raise AssertionError("expected BudgetOverflow")
        except BudgetOverflow as exc:
            assert exc.needed > 1
    finally:
        conn.close()


def test_slice_module_chain_listener_xml_parses(tmp_path, capsys):
    db = _sync_fixture("module_chain", tmp_path)
    capsys.readouterr()
    anchor = "module.app.aws_lb_listener.https"
    assert main(["slice", "--db", str(db), anchor, "--format", "xml"]) == 0
    out = capsys.readouterr().out
    root = ET.fromstring(out)
    target = root.find("target")
    assert target is not None
    assert target.get("id") == anchor
    assert "module.app.var.certificate_arn" in out or "ssl_policy" in out
    uses_ids = {node.get("id") for node in target.findall("./uses/node")}
    assert "module.app.var.certificate_arn" in uses_ids


def test_slice_and_route_refuse_stale_snapshot(tmp_path, capsys):
    root = _copy_fixture("open_sg_rds", tmp_path)
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    main_tf = root / "main.tf"
    main_tf.write_text(main_tf.read_text() + "\n")
    assert main(["slice", "--db", str(db), "aws_db_instance.main"]) == 2
    err = capsys.readouterr().err
    assert "StaleSnapshotError" in err
    assert "hint: rerun infragraph-slicer sync" in err
    assert main(["route", "--db", str(db), "--prompt", "open the bucket"]) == 2
    err = capsys.readouterr().err
    assert "StaleSnapshotError" in err
    assert "hint: rerun infragraph-slicer sync" in err


def _overflow_db(tmp_path):
    root = tmp_path / "big"
    root.mkdir()
    body = "\n".join(f'    key_{i} = "value number {i} padding padding padding"' for i in range(120))
    (root / "main.tf").write_text(
        'resource "aws_s3_bucket" "big" {\n  bucket = "b"\n  tags = {\n' + body + "\n  }\n}\n"
    )
    db = tmp_path / "big.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    return db, target_cost_of(db, "aws_s3_bucket.big")


def test_slice_over_budget_degrades_to_stubs_with_truncated_note(tmp_path, capsys):
    db, cost = _overflow_db(tmp_path)
    capsys.readouterr()
    for fmt, marker in (("xml", "<truncated"), ("markdown", "truncated"), ("json", '"truncated"')):
        rc = main(["slice", "--db", str(db), "aws_s3_bucket.big", "--max-tokens", "1500",
                   "--format", fmt])
        captured = capsys.readouterr()
        assert rc == 0, fmt
        assert marker in captured.out, fmt
        assert "aws_s3_bucket.big" in captured.out
        assert "rerun:" in captured.err
        assert "--max-tokens" in captured.err
    assert cost > 1500


def test_slice_strict_budget_keeps_overflow_error(tmp_path, capsys):
    db, _cost = _overflow_db(tmp_path)
    capsys.readouterr()
    rc = main(["slice", "--db", str(db), "aws_s3_bucket.big", "--max-tokens", "1500",
               "--strict-budget"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "rerun:" in captured.err


def test_slice_stubs_that_do_not_fit_exit_2(tmp_path, capsys):
    db, _cost = _overflow_db(tmp_path)
    capsys.readouterr()
    rc = main(["slice", "--db", str(db), "aws_s3_bucket.big", "--max-tokens", "1"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "aws_s3_bucket.big" in captured.out  # stubs still printed, never dropped silently
    assert "truncated" in captured.out
