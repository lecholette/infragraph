from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.netcheck import classify_cidr, union_is_internet
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"
REGRESSIONS = FIXTURES / "sec_regressions"


def _evaluate_path(root: Path, db: Path) -> ExposureResult:
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _evaluate_fixture(name: str, tmp_path: Path) -> ExposureResult:
    return _evaluate_path(REGRESSIONS / name, tmp_path / f"{name}.db")


def _rule_ids(result: ExposureResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def _exp001(result: ExposureResult) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == "EXP001"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0.0.0.0/0", "internet"),
        ("0.0.0.0/1", "internet"),
        ("128.0.0.0/1", "internet"),
        ("0.0.0.0/00", "internet"),
        ("::/0", "internet"),
        ("::/1", "internet"),
        ("8.0.0.0/8", "public"),
        ("10.1.0.0/16", "private"),
        ("100.64.0.0/10", "private"),
        ("172.16.0.0/12", "private"),
        ("192.168.0.0/16", "private"),
        ("127.0.0.0/8", "private"),
        ("169.254.0.0/16", "private"),
        ("fc00::/7", "private"),
        ("${var.x}", "unknown"),
        ("garbage", "unknown"),
    ],
)
def test_classify_cidr(value: str, expected: str) -> None:
    assert classify_cidr(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.0.0/2", "public"),
        ("0.0.0.0/2", "public"),
        ("10.0.0.0/7", "public"),
        ("2000::/3", "public"),
        ("172.16.5.0/24", "private"),
        ("fd00::/8", "private"),
    ],
)
def test_classify_cidr_explicit_containment(value: str, expected: str) -> None:
    assert classify_cidr(value) == expected


def test_union_is_internet_halves() -> None:
    assert union_is_internet(["0.0.0.0/1", "128.0.0.0/1"])
    assert union_is_internet(["::/1", "8000::/1"])
    assert not union_is_internet(["0.0.0.0/1"])
    assert not union_is_internet(["10.0.0.0/8"])


def test_ingress_rule_resource_exp001_high_with_cidr_line(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("ingress_rule_resource", tmp_path)
    findings = _exp001(result)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    nodes = [hop.node for hop in findings[0].path]
    assert nodes == [
        "aws_vpc_security_group_ingress_rule.pg",
        "aws_security_group.db",
        "aws_db_instance.main",
    ]
    text = (REGRESSIONS / "ingress_rule_resource" / "main.tf").read_text(
        encoding="utf-8"
    ).splitlines()
    cidr_line = next(
        index
        for index, line in enumerate(text, start=1)
        if "cidr_ipv4" in line
    )
    assert findings[0].path[0].line == cidr_line


def test_sg_rule_resource_exp001(tmp_path: Path) -> None:
    result = _evaluate_fixture("sg_rule_resource", tmp_path)
    assert "EXP001" in _rule_ids(result)
    assert _exp001(result)[0].severity == "high"


def test_split_internet_exp001_high(tmp_path: Path) -> None:
    result = _evaluate_fixture("split_internet", tmp_path)
    findings = _exp001(result)
    assert findings
    assert findings[0].severity == "high"


def test_split_across_rules_exp001_high(tmp_path: Path) -> None:
    result = _evaluate_fixture("split_across_rules", tmp_path)
    findings = _exp001(result)
    assert findings
    assert findings[0].severity == "high"


def test_private_rule_no_exp001(tmp_path: Path) -> None:
    result = _evaluate_fixture("private_rule", tmp_path)
    assert "EXP001" not in _rule_ids(result)


def _delta_cli(base_db: Path, head_db: Path) -> int:
    return main(
        [
            "delta",
            "--base-db",
            str(base_db),
            "--head-db",
            str(head_db),
            "--fail-on",
            "widening",
        ]
    )


def _db_for(root: Path, db: Path) -> Path:
    sync_root(root, db)
    return db


def test_delta_closed_to_ingress_rule_is_widening(
    tmp_path: Path, capsys: Any
) -> None:
    base = _db_for(REGRESSIONS / "closed_sg", tmp_path / "base.db")
    head = _db_for(REGRESSIONS / "ingress_rule_resource", tmp_path / "head.db")
    assert _delta_cli(base, head) == 1
    capsys.readouterr()


def test_delta_private_to_split_internet_is_widening(
    tmp_path: Path, capsys: Any
) -> None:
    base = _db_for(REGRESSIONS / "private_rule", tmp_path / "base.db")
    head = _db_for(REGRESSIONS / "split_internet", tmp_path / "head.db")
    assert _delta_cli(base, head) == 1
    capsys.readouterr()


def test_delta_private_to_private_is_not_widening(
    tmp_path: Path, capsys: Any
) -> None:
    base = _db_for(REGRESSIONS / "private_rule", tmp_path / "base.db")
    head = _db_for(REGRESSIONS / "private_rule", tmp_path / "head.db")
    assert _delta_cli(base, head) == 0
    capsys.readouterr()


def test_delta_external_sg_rule_is_widening(
    tmp_path: Path, capsys: Any
) -> None:
    base = _db_for(REGRESSIONS / "external_sg_base", tmp_path / "base.db")
    head = _db_for(REGRESSIONS / "external_sg_rule", tmp_path / "head.db")
    assert _delta_cli(base, head) == 1
    capsys.readouterr()
    assert (
        main(
            [
                "delta",
                "--base-db",
                str(base),
                "--head-db",
                str(head),
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["widening"] is True
    assert payload["unresolved_sg_rules"]
    assert payload["unresolved_sg_rules"][0]["sg"] == (
        "external:sg-0123456789abcdef0"
    )


def test_data_sg_rule_exp007_and_widening(
    tmp_path: Path, capsys: Any
) -> None:
    result = _evaluate_fixture("data_sg_rule", tmp_path)
    findings = [f for f in result.findings if f.rule_id == "EXP007"]
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert (
        findings[0].title
        == "Internet ingress rule on a security group outside this stack"
    )
    assert len(findings[0].path) == 1
    assert findings[0].path[0].node == "aws_vpc_security_group_ingress_rule.pg"
    base = _db_for(REGRESSIONS / "data_sg_base", tmp_path / "base.db")
    head = _db_for(REGRESSIONS / "data_sg_rule", tmp_path / "head.db")
    assert _delta_cli(base, head) == 1
    capsys.readouterr()


def test_data_sg_single_open_exp007_high(tmp_path: Path) -> None:
    result = _evaluate_fixture("data_sg_single_open", tmp_path)
    findings = [f for f in result.findings if f.rule_id == "EXP007"]
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_exp007_spec_override_high_on_broad_public(tmp_path: Path) -> None:
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "main.tf").write_text(
        'data "aws_security_group" "shared" { name = "shared" }\n'
        'resource "aws_vpc_security_group_ingress_rule" "r" {\n'
        '  security_group_id = data.aws_security_group.shared.id\n'
        '  cidr_ipv4         = "192.0.0.0/12"\n'
        "  from_port         = 22\n"
        "  to_port           = 22\n"
        '  ip_protocol       = "tcp"\n'
        "}\n",
        encoding="utf-8",
    )
    db = tmp_path / "broad.db"
    sync_root(stack, db)
    spec = tmp_path / "spec.json"
    spec.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "id": "EXP007",
                        "severity": "high",
                        "title": "exposed",
                        "remediation": "restrict",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    conn = store.connect(db)
    try:
        default_result = evaluate(conn)
        override_result = evaluate(conn, spec_path=spec)
    finally:
        conn.close()
    default_findings = [
        f for f in default_result.findings if f.rule_id == "EXP007"
    ]
    assert default_findings
    assert default_findings[0].severity == "medium"
    override_findings = [
        f for f in override_result.findings if f.rule_id == "EXP007"
    ]
    assert override_findings
    assert override_findings[0].severity == "high"


EXPECTED_FIXTURE_RULES = {
    "public_s3": {"EXP002", "HRD001", "HRD006", "HRD007"},
    "public_s3_hardened": {"HRD007"},
    "open_sg_rds": {"EXP001", "HRD002", "HRD003", "HRD007"},
    "open_sg_rds_hardened": {"HRD007"},
    "wildcard_iam": {"ACC001", "EXP004", "HRD004", "HRD007"},
    "wildcard_iam_hardened": {"HRD007"},
    "cross_account_trust": {"EXP003", "EXP005", "HRD007"},
    "cross_account_trust_hardened": {"HRD007"},
    "module_chain": {"HRD005", "HRD007"},
    "module_chain_hardened": {"HRD007"},
    "cli_script": {"CLI006", "HRD001", "HRD006", "HRD007"},
    "cli_risky": {
        "CLI001",
        "CLI002",
        "CLI003",
        "CLI006",
        "HRD001",
        "HRD006",
        "HRD007",
    },
    "plan_ingest": {"EXP001", "HRD007"},
    "blind_gaps": set(),
    "hashseed_witness": {"ACC001", "EXP004", "HRD007"},
}


def test_existing_fixtures_keep_exact_findings(tmp_path: Path) -> None:
    names = {
        path.name
        for path in FIXTURES.iterdir()
        if path.is_dir() and path.name not in ("sec_regressions", "module_above_root")
    }
    assert names == set(EXPECTED_FIXTURE_RULES)
    for name in sorted(names):
        result = _evaluate_path(FIXTURES / name, tmp_path / f"{name}.db")
        assert _rule_ids(result) == EXPECTED_FIXTURE_RULES[name], name


def test_count_quarters_union_exp001_high(tmp_path: Path, capsys: Any) -> None:
    fixture = REGRESSIONS / "count_quarters"
    db = tmp_path / "count_quarters.db"
    assert (
        main(
            [
                "sync",
                str(fixture),
                "--db",
                str(db),
                "--plan",
                str(fixture / "plan.json"),
            ]
        )
        == 0
    )
    capsys.readouterr()
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    findings = _exp001(result)
    assert findings
    assert findings[0].severity == "high"
    assert any("0.0.0.0/2" in hop.why for hop in findings[0].path)


def test_inline_rules_stay_keyed_per_sg_instance(tmp_path: Path) -> None:
    from infragraph_slicer import netcheck
    from infragraph_slicer.exposure import _Graph, _ranked_ingress_groups

    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "main.tf").write_text(
        'variable "cidrs" { type = list(list(string)) }\n'
        'resource "aws_security_group" "db" {\n'
        "  count = 2\n"
        '  name  = "db-${count.index}"\n'
        "  ingress {\n"
        "    from_port   = 5432\n"
        "    to_port     = 5432\n"
        '    protocol    = "tcp"\n'
        "    cidr_blocks = var.cidrs[count.index]\n"
        "  }\n"
        "}\n"
        'resource "aws_db_instance" "main" {\n'
        '  identifier             = "db"\n'
        "  vpc_security_group_ids = ["
        "aws_security_group.db[0].id, aws_security_group.db[1].id]\n"
        "}\n",
        encoding="utf-8",
    )
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.13.0",
        "resource_changes": [
            {
                "address": f"aws_security_group.db[{index}]",
                "mode": "managed",
                "type": "aws_security_group",
                "name": "db",
                "index": index,
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {
                        "name": f"db-{index}",
                        "ingress": [
                            {
                                "from_port": 5432,
                                "to_port": 5432,
                                "protocol": "tcp",
                                "cidr_blocks": [cidr],
                            }
                        ],
                    },
                    "after_unknown": {},
                    "after_sensitive": {},
                },
            }
            for index, cidr in enumerate(("0.0.0.0/1", "128.0.0.0/1"))
        ]
        + [
            {
                "address": "aws_db_instance.main",
                "mode": "managed",
                "type": "aws_db_instance",
                "name": "main",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"identifier": "db"},
                    "after_unknown": {},
                    "after_sensitive": {},
                },
            }
        ],
    }
    plan_path = stack / "plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    db = tmp_path / "stack.db"
    sync_root(stack, db, plan_path=plan_path)
    conn = store.connect(db)
    try:
        graph = _Graph(conn)
        rules = netcheck.ingress_rules(graph)
        ranked = _ranked_ingress_groups(rules)
        result = evaluate(conn)
    finally:
        conn.close()
    assert {key[:2] for key in ranked} == {
        ("aws_security_group.db", "0"),
        ("aws_security_group.db", "1"),
    }
    for key, (_rule, kind, cidrs, _count) in ranked.items():
        assert kind == "internet"
        expected = ("0.0.0.0/1",) if key[1] == "0" else ("128.0.0.0/1",)
        assert cidrs == expected
    exp001 = _exp001(result)
    assert exp001
    assert all(finding.severity == "high" for finding in exp001)
