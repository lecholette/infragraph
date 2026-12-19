from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import ExposureResult, evaluate, render_exposure
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"


def _evaluate_fixture(fixture: str, tmp_path: Path) -> ExposureResult:
    db = tmp_path / f"{fixture}.db"
    sync_root(FIXTURES / fixture, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _rule_ids(result: ExposureResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def _findings(result: ExposureResult, rule_id: str) -> list[dict[str, Any]]:
    return [
        finding.to_dict()
        for finding in result.findings
        if finding.rule_id == rule_id
    ]


def test_public_s3_findings_and_anchor(tmp_path: Path) -> None:
    result = _evaluate_fixture("public_s3", tmp_path)
    ids = _rule_ids(result)
    assert {"EXP002", "HRD001"} <= ids
    exp = _findings(result, "EXP002")
    assert exp
    assert exp[0]["anchor"] == "aws_s3_bucket.data"
    path_nodes = [hop["node"] for hop in exp[0]["path"]]
    assert path_nodes[0] == "aws_s3_bucket_policy.data"
    assert "aws_s3_bucket.data" in path_nodes
    assert any(
        finding.rule_id == "HRD001"
        and finding.anchor == "aws_s3_bucket.data"
        for finding in result.findings
    )


def test_open_sg_rds_findings_and_path(tmp_path: Path) -> None:
    result = _evaluate_fixture("open_sg_rds", tmp_path)
    ids = _rule_ids(result)
    assert {"EXP001", "HRD002", "HRD003"} <= ids
    exp = _findings(result, "EXP001")
    assert exp
    path_nodes = [hop["node"] for hop in exp[0]["path"]]
    assert "aws_security_group.db" in path_nodes
    assert "aws_db_instance.main" in path_nodes
    assert path_nodes.index("aws_security_group.db") < path_nodes.index(
        "aws_db_instance.main"
    )


def test_wildcard_iam_findings(tmp_path: Path) -> None:
    result = _evaluate_fixture("wildcard_iam", tmp_path)
    ids = _rule_ids(result)
    assert {"EXP004", "HRD004"} <= ids
    exp = _findings(result, "EXP004")
    assert exp
    assert exp[0]["anchor"] == "aws_iam_role.worker"
    path_nodes = [hop["node"] for hop in exp[0]["path"]]
    assert "aws_iam_role.worker" in path_nodes
    assert "aws_instance.worker" in path_nodes


def test_cross_account_trust_findings(tmp_path: Path) -> None:
    result = _evaluate_fixture("cross_account_trust", tmp_path)
    ids = _rule_ids(result)
    assert {"EXP003", "EXP005"} <= ids
    exp = _findings(result, "EXP003")
    assert exp
    assert exp[0]["anchor"] == "aws_iam_role.deployer"
    assert exp[0]["path"][0]["file"] == "main.tf"
    assert any(
        finding.anchor == "aws_iam_role_policy.deployer"
        for finding in result.findings
        if finding.rule_id == "EXP005"
    )


def test_module_chain_listener_hardening(tmp_path: Path) -> None:
    result = _evaluate_fixture("module_chain", tmp_path)
    hrd = _findings(result, "HRD005")
    assert hrd
    assert any(
        finding["anchor"] == "module.app.aws_lb_listener.https"
        for finding in hrd
    )


PAIRS = {
    "public_s3": ("EXP002", "HRD001"),
    "open_sg_rds": ("EXP001", "HRD002", "HRD003"),
    "wildcard_iam": ("EXP004", "HRD004"),
    "cross_account_trust": ("EXP003", "EXP005"),
    "module_chain": ("HRD005",),
}


def test_hardened_twins_do_not_fire_twin_rules(tmp_path: Path) -> None:
    for vulnerable, rules in PAIRS.items():
        hardened = _evaluate_fixture(f"{vulnerable}_hardened", tmp_path)
        ids = _rule_ids(hardened)
        for rule_id in rules:
            assert rule_id not in ids, f"{rule_id} fired on {vulnerable}_hardened"


def test_every_hop_cites_existing_file_and_line(tmp_path: Path) -> None:
    for fixture in [*PAIRS, "public_s3_hardened", "open_sg_rds_hardened"]:
        result = _evaluate_fixture(fixture, tmp_path)
        assert result.findings
        root = FIXTURES / fixture
        for finding in result.findings:
            for hop in finding.path:
                path = root / hop.file
                assert path.is_file(), f"{fixture}: missing {hop.file}"
                line_count = len(path.read_text(encoding="utf-8").splitlines())
                assert 1 <= hop.line <= line_count, (
                    f"{fixture} {finding.rule_id} {hop.node} {hop.file}:{hop.line}"
                )


def _sync_cli(fixture: str, tmp_path: Path, db_name: str = "graph.db") -> Path:
    db = tmp_path / db_name
    assert main(["sync", str(FIXTURES / fixture), "--db", str(db)]) == 0
    return db


def test_fail_on_high_exit_codes(tmp_path: Path, capsys) -> None:
    db = _sync_cli("open_sg_rds", tmp_path)
    capsys.readouterr()
    assert main(["exposure", "--db", str(db), "--fail-on", "high"]) == 1
    capsys.readouterr()
    hard_db = _sync_cli("open_sg_rds_hardened", tmp_path, "hardened.db")
    capsys.readouterr()
    assert (
        main(["exposure", "--db", str(hard_db), "--fail-on", "high"]) == 0
    )


def test_sarif_output(tmp_path: Path, capsys) -> None:
    db = _sync_cli("open_sg_rds", tmp_path)
    capsys.readouterr()
    assert main(["exposure", "--db", str(db), "--format", "json"]) == 0
    json_findings = json.loads(capsys.readouterr().out)["findings"]
    assert main(["exposure", "--db", str(db), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == len(json_findings)
    assert all(result["locations"] for result in results)


def test_spec_disables_rule(tmp_path: Path, capsys) -> None:
    db = _sync_cli("open_sg_rds", tmp_path)
    capsys.readouterr()
    spec = tmp_path / "spec.json"
    spec.write_text(
        json.dumps({"rules": [{"id": "EXP001", "enabled": False}]}),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "exposure",
                "--db",
                str(db),
                "--spec",
                str(spec),
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    rule_ids = {finding["rule_id"] for finding in payload["findings"]}
    assert "EXP001" not in rule_ids


def test_exposure_refuses_stale_snapshot(tmp_path: Path, capsys) -> None:
    root = tmp_path / "open_sg_rds"
    shutil.copytree(FIXTURES / "open_sg_rds", root)
    db = tmp_path / "graph.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    capsys.readouterr()
    main_tf = root / "main.tf"
    main_tf.write_text(main_tf.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert main(["exposure", "--db", str(db)]) == 2
    err = capsys.readouterr().err
    assert "StaleSnapshotError" in err
    assert "hint: rerun infragraph-slicer sync" in err


def test_mutation_guard_sg_cidr(tmp_path: Path) -> None:
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "main.tf").write_text(
        'resource "aws_security_group" "db" {\n'
        "  ingress {\n"
        "    from_port   = 5432\n"
        "    to_port     = 5432\n"
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n"
        'resource "aws_db_instance" "main" {\n'
        "  publicly_accessible    = false\n"
        "  storage_encrypted      = true\n"
        "  vpc_security_group_ids = [aws_security_group.db.id]\n"
        "}\n",
        encoding="utf-8",
    )
    db = tmp_path / "open.db"
    sync_root(stack, db)
    conn = store.connect(db)
    try:
        assert "EXP001" in {f.rule_id for f in evaluate(conn).findings}
    finally:
        conn.close()
    (stack / "main.tf").write_text(
        (stack / "main.tf").read_text(encoding="utf-8").replace(
            "0.0.0.0/0", "10.0.0.0/8"
        ),
        encoding="utf-8",
    )
    db2 = tmp_path / "closed.db"
    sync_root(stack, db2)
    conn = store.connect(db2)
    try:
        assert "EXP001" not in {f.rule_id for f in evaluate(conn).findings}
    finally:
        conn.close()


def test_render_exposure_all_formats(tmp_path: Path) -> None:
    result = _evaluate_fixture("public_s3", tmp_path)
    assert "EXP002" in render_exposure(result, "markdown")
    assert json.loads(render_exposure(result, "json"))["findings"]
    sarif = json.loads(render_exposure(result, "sarif"))
    assert sarif["version"] == "2.1.0"


def _all_fixture_findings(tmp_path: Path, tag: str) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    for fixture in sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()):
        out += [(fixture, f.to_dict()) for f in _evaluate_fixture(fixture, tmp_path / tag).findings]
    return out


def test_every_possible_finding_states_its_reason_in_json(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    found = _all_fixture_findings(tmp_path, "a")
    possible = [d for _, d in found if d["confidence"] == "possible"]
    assert possible, "fixtures must contain possible findings for this test to mean anything"
    assert all(isinstance(d["possible_reason"], str) and d["possible_reason"].strip() for d in possible)
    assert all(d["possible_reason"] == "" for _, d in found if d["confidence"] == "confirmed")


def test_finding_id_is_stable_across_syncs_and_unique(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = _all_fixture_findings(tmp_path, "a")
    second = _all_fixture_findings(tmp_path, "b")
    assert [(n, d["id"]) for n, d in first] == [(n, d["id"]) for n, d in second]
    assert all(len(d["id"]) == 12 and set(d["id"]) <= set("0123456789abcdef") for _, d in first)
    keys = {(n, d["rule_id"], d["anchor"], d["title"], json.dumps(d["path"], sort_keys=True)) for n, d in first}
    assert len({(n, d["id"]) for n, d in first}) == len(keys)


def test_repeat_expansion_possible_has_a_specific_reason(tmp_path: Path) -> None:
    src = tmp_path / "rep"
    src.mkdir()
    (src / "main.tf").write_text(
        'variable "n" {}\n'
        'resource "aws_security_group" "web" {\n  count = var.n\n  ingress {\n    from_port = 22\n    to_port = 22\n'
        '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        'resource "aws_instance" "i" {\n  vpc_security_group_ids = [aws_security_group.web[0].id]\n}\n'
    )
    db = tmp_path / "rep.db"
    sync_root(src, db)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    possible = [f.to_dict() for f in result.findings if f.confidence == "possible"]
    assert possible
    assert {d["possible_reason"] for d in possible} == {"count var.n has no value (no default; no caller or input passes it)"}
