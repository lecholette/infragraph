from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import iam, store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.iam import (
    Statement,
    make_context,
    parse_policy,
    restricting_conditions,
)
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"
REGRESSIONS = FIXTURES / "sec_regressions"


def _evaluate_path(
    root: Path, db: Path, **kwargs: Any
) -> ExposureResult:
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return evaluate(conn, **kwargs)
    finally:
        conn.close()


def _evaluate_fixture(
    name: str, tmp_path: Path, **kwargs: Any
) -> ExposureResult:
    return _evaluate_path(
        REGRESSIONS / name, tmp_path / f"{name}.db", **kwargs
    )


def _rule_ids(result: ExposureResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def _statement(policy: dict[str, Any]) -> Statement:
    statements = parse_policy(json.dumps(policy), make_context(set()))
    assert statements
    return statements[0]


# 1. Owned-account inference is fail-open


def test_account_scrape_does_not_infer_owned_account(tmp_path: Path) -> None:
    result = _evaluate_fixture("account_scrape", tmp_path)
    assert "EXP003" in _rule_ids(result)


def test_explicit_account_id_marks_account_owned(tmp_path: Path) -> None:
    result = _evaluate_fixture(
        "account_scrape",
        tmp_path,
        owned_accounts=["999999999999"],
    )
    assert "EXP003" not in _rule_ids(result)


def test_spec_owned_accounts_marks_account_owned(tmp_path: Path) -> None:
    spec = tmp_path / "spec.json"
    spec.write_text(
        json.dumps({"owned_accounts": ["999999999999"]}),
        encoding="utf-8",
    )
    result = _evaluate_fixture("account_scrape", tmp_path, spec_path=spec)
    assert "EXP003" not in _rule_ids(result)


def test_cli_account_id_flag(tmp_path: Path, capsys: Any) -> None:
    db = tmp_path / "graph.db"
    sync_root(REGRESSIONS / "account_scrape", db)
    capsys.readouterr()
    assert (
        main(["exposure", "--db", str(db), "--format", "json"]) == 0
    )
    payload = json.loads(capsys.readouterr().out)
    ids = {finding["rule_id"] for finding in payload["findings"]}
    assert "EXP003" in ids
    assert (
        main(
            [
                "exposure",
                "--db",
                str(db),
                "--account-id",
                "999999999999",
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    ids = {finding["rule_id"] for finding in payload["findings"]}
    assert "EXP003" not in ids


def test_bare_account_id_treated_like_account_arn(tmp_path: Path) -> None:
    result = _evaluate_fixture("bare_account_trust", tmp_path)
    assert "EXP003" in _rule_ids(result)
    owned = _evaluate_path(
        REGRESSIONS / "bare_account_trust",
        tmp_path / "owned.db",
        owned_accounts=["999999999999"],
    )
    assert "EXP003" not in _rule_ids(owned)


# 2. Public trust policy


def test_trust_public_principal_gets_exp006(tmp_path: Path) -> None:
    result = _evaluate_fixture("trust_public", tmp_path)
    findings = [f for f in result.findings if f.rule_id == "EXP006"]
    assert findings
    assert findings[0].severity == "high"
    assert findings[0].title == "Role assumable by any AWS principal"


# 3. TLS policy allowlist


def test_tls13_1_0_listener_gets_hrd005(tmp_path: Path) -> None:
    result = _evaluate_fixture("tls13_1_0", tmp_path)
    assert "HRD005" in _rule_ids(result)


def test_tls13_1_2_hardened_listener_passes(tmp_path: Path) -> None:
    result = _evaluate_path(
        FIXTURES / "module_chain_hardened", tmp_path / "module.db"
    )
    assert "HRD005" not in _rule_ids(result)


def test_tls13_1_1_listener_gets_hrd005(tmp_path: Path) -> None:
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "main.tf").write_text(
        'resource "aws_lb_listener" "l" {\n'
        '  load_balancer_arn = "arn"\n'
        "  port              = 443\n"
        '  protocol          = "HTTPS"\n'
        '  ssl_policy        = "ELBSecurityPolicy-TLS13-1-1-2021-06"\n'
        "}\n",
        encoding="utf-8",
    )
    result = _evaluate_path(stack, tmp_path / "tls.db")
    assert "HRD005" in _rule_ids(result)


# 4. Non-restricting conditions on public policies


def test_public_policy_non_restricting_condition_still_fires(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("public_with_securetransport", tmp_path)
    assert "EXP002" in _rule_ids(result)


def test_public_policy_sourcevpce_condition_clears_exp002(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("public_with_sourcevpce", tmp_path)
    findings = [f for f in result.findings if f.rule_id == "EXP002"]
    assert {finding.anchor for finding in findings} == {"aws_s3_bucket.b"}
    assert all(finding.status == "active" for finding in findings)


# 5. Trust-condition safety


def test_externalid_null_condition_does_not_clear_exp003(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("externalid_null", tmp_path)
    assert "EXP003" in _rule_ids(result)


def test_externalid_wildcard_condition_does_not_clear_exp003(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("externalid_wildcard", tmp_path)
    assert "EXP003" in _rule_ids(result)


def test_externalid_json_condition_clears_exp003(tmp_path: Path) -> None:
    result = _evaluate_fixture("externalid_ok_json", tmp_path)
    assert "EXP003" not in _rule_ids(result)


def test_existing_hardened_trust_still_clean(tmp_path: Path) -> None:
    result = _evaluate_path(
        FIXTURES / "cross_account_trust_hardened", tmp_path / "trust.db"
    )
    assert "EXP003" not in _rule_ids(result)


# 6. NotAction and NotResource


def test_notaction_statement_counts_as_wildcard_admin(tmp_path: Path) -> None:
    result = _evaluate_fixture("notaction_admin", tmp_path)
    assert "EXP004" in _rule_ids(result)


def test_notresource_statement_counts_as_wildcard_admin(tmp_path: Path) -> None:
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "main.tf").write_text(
        'resource "aws_iam_role" "r" {\n'
        '  name = "r"\n'
        "  assume_role_policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [\n"
        "      {\n"
        '        Effect    = "Allow"\n'
        '        Principal = { Service = "ec2.amazonaws.com" }\n'
        '        Action    = "sts:AssumeRole"\n'
        "      }\n"
        "    ]\n"
        "  })\n"
        "}\n"
        'resource "aws_iam_role_policy" "p" {\n'
        "  role = aws_iam_role.r.id\n"
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [\n"
        "      {\n"
        '        Effect      = "Allow"\n'
        '        Action      = "iam:*"\n'
        '        NotResource = "arn:aws:iam::999999999999:role/other"\n'
        "      }\n"
        "    ]\n"
        "  })\n"
        "}\n",
        encoding="utf-8",
    )
    result = _evaluate_path(stack, tmp_path / "notresource.db")
    assert "EXP004" in _rule_ids(result)


# Mutation guards: removing the condition makes the finding appear


def test_mutation_guard_sourcevpce_condition_clears_exp002(
    tmp_path: Path,
) -> None:
    text = (REGRESSIONS / "public_with_sourcevpce" / "main.tf").read_text(
        encoding="utf-8"
    )
    mutated = re.sub(
        r'\n\s*Condition = \{ StringEquals = \{ "aws:SourceVpce" = "vpce-1234" \} \}',
        "",
        text,
    )
    assert mutated != text
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "main.tf").write_text(mutated, encoding="utf-8")
    result = _evaluate_path(stack, tmp_path / "mutated.db")
    assert "EXP002" in _rule_ids(result)


def test_mutation_guard_externalid_condition_clears_exp003(
    tmp_path: Path,
) -> None:
    text = (REGRESSIONS / "externalid_ok_json" / "main.tf").read_text(
        encoding="utf-8"
    )
    mutated = re.sub(
        r'\n\s*Condition = \{ StringEquals = \{ "sts:ExternalId" = "abc123" \} \}',
        "",
        text,
    )
    assert mutated != text
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "main.tf").write_text(mutated, encoding="utf-8")
    result = _evaluate_path(stack, tmp_path / "mutated.db")
    assert "EXP003" in _rule_ids(result)


# Condition normalization across both stored forms


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEquals": {"aws:SourceAccount": "123456789012"}},
        {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::bucket"}},
        {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
        {
            "ForAnyValue:StringLike": {
                "aws:PrincipalOrgPaths": ["o-123/r-456/*"]
            }
        },
        {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-123"}},
        {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/x"}},
    ],
)
def test_restricting_conditions_accepts_restrictive_json_form(
    condition: dict[str, Any],
) -> None:
    statement = _statement(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": condition,
                }
            ]
        }
    )
    assert len(restricting_conditions(statement)) == 1


@pytest.mark.parametrize(
    "condition",
    [
        {"Bool": {"aws:SecureTransport": "true"}},
        {"StringEquals": {"aws:SourceIp": "0.0.0.0/0"}},
        {"StringEquals": {"aws:SourceIp": "::/0"}},
        {"StringEquals": {"aws:SourceAccount": "*"}},
        {"StringEquals": {"aws:SourceAccount": ["*", "?"]}},
        {"StringNotEquals": {"aws:SourceAccount": "123456789012"}},
        {"Null": {"sts:ExternalId": "false"}},
        {"StringLike": {"sts:ExternalId": "*"}},
    ],
)
def test_restricting_conditions_rejects_non_restrictive_json_form(
    condition: dict[str, Any],
) -> None:
    statement = _statement(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": condition,
                }
            ]
        }
    )
    assert restricting_conditions(statement) == []


def _doc_conditions(test: str, variable: str, values: list[str]) -> dict[str, Any]:
    # An aws_iam_policy_document `condition` block, through the parser that stores it.
    return dict(iam._document_conditions({"condition": [{"test": test, "variable": variable, "values": values}]}))


def test_restricting_conditions_handles_document_form() -> None:
    restricting = Statement(
        effect="Allow",
        actions=["s3:GetObject"],
        not_actions=[],
        resources=["*"],
        principals=[("*", "*")],
        conditions=_doc_conditions("StringEquals", "aws:SourceVpce", ["vpce-1234"]),
        file="main.tf",
        line=1,
    )
    non_restricting = Statement(
        effect="Allow",
        actions=["s3:GetObject"],
        not_actions=[],
        resources=["*"],
        principals=[("*", "*")],
        conditions=_doc_conditions("Null", "sts:ExternalId", ["false"]),
        file="main.tf",
        line=1,
    )
    assert len(restricting_conditions(restricting)) == 1
    assert restricting_conditions(non_restricting) == []
