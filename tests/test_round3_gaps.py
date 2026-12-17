from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.tf_extractor import sync_root

REGRESSIONS = Path(__file__).parent / "fixtures" / "sec_regressions"


def _evaluate_fixture(name: str, tmp_path: Path) -> ExposureResult:
    db = tmp_path / f"{name}.db"
    sync_root(REGRESSIONS / name, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _evaluate_tf(tmp_path: Path, name: str, text: str) -> ExposureResult:
    root = tmp_path / name
    root.mkdir()
    (root / "main.tf").write_text(text, encoding="utf-8")
    db = tmp_path / f"{name}.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def _rule_ids(result: ExposureResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def _anchors(result: ExposureResult, rule_id: str) -> set[str]:
    return {finding.anchor for finding in _by_rule(result, rule_id)}


def test_gap1_user_group_inline_and_attached_policies(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap1_user_group_policies", tmp_path)
    assert {
        "aws_iam_user.alice",
        "aws_iam_policy.attached_admin",
    } <= _anchors(result, "EXP004")
    assert {
        "aws_iam_user_policy.admin",
        "aws_iam_group_policy.passrole",
        "aws_iam_policy.attached_admin",
    } <= _anchors(result, "EXP005")


def test_gap1_scoped_user_group_policies_clean(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap1_user_group_policies_mitigated", tmp_path)
    assert "EXP004" not in _rule_ids(result)
    assert "EXP005" not in _rule_ids(result)


def test_gap2_public_lambda_permission(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap2_lambda_public", tmp_path)
    findings = _by_rule(result, "EXP002")
    assert {finding.anchor for finding in findings} == {
        "aws_lambda_permission.public_star",
        "aws_lambda_permission.service_open",
    }
    assert all(finding.severity == "high" for finding in findings)


def test_gap2_scoped_lambda_permissions_clean(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap2_lambda_scoped", tmp_path)
    findings = _by_rule(result, "EXP002")
    assert {finding.anchor for finding in findings} == {
        "aws_lambda_permission.service_account",
        "aws_lambda_permission.service_arn",
    }
    assert all(finding.status == "active" for finding in findings)
    assert all(finding.confidence == "confirmed" for finding in findings)


def test_gap3_service_principal_confused_deputy(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap3_service_principal_deputy", tmp_path)
    findings = _by_rule(result, "EXP002")
    assert {finding.anchor for finding in findings} == {
        "aws_s3_bucket.no_cond",
        "aws_s3_bucket.wildcard_source",
    }
    assert all(finding.severity == "high" for finding in findings)


def test_gap3_concrete_source_scope_clears(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap3_service_principal_scoped", tmp_path)
    findings = _by_rule(result, "EXP002")
    by_anchor = {finding.anchor: finding for finding in findings}
    assert set(by_anchor) == {
        "aws_s3_bucket.account_scoped",
        "aws_s3_bucket.arn_scoped",
    }
    assert by_anchor["aws_s3_bucket.account_scoped"].status == "mitigated"
    assert by_anchor["aws_s3_bucket.arn_scoped"].status == "active"


def test_gap4_ecs_service_sink(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap4_ecs_public", tmp_path)
    anchors = _anchors(result, "EXP001")
    assert {
        "aws_ecs_service.network_service",
        "aws_ecs_service.lb_service",
    } <= anchors


def test_gap4_private_ecs_service_clean(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap4_ecs_private", tmp_path)
    assert "EXP001" not in _rule_ids(result)


def test_gap5_managed_prefix_list_ingress(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap5_prefix_list_public", tmp_path)
    exp001 = {
        finding.anchor: finding for finding in _by_rule(result, "EXP001")
    }
    assert {
        "aws_db_instance.inline_db",
        "aws_instance.rule_vm",
        "aws_db_instance.sgr_db",
        "aws_db_instance.ext_literal_db",
    } <= set(exp001)
    assert exp001["aws_db_instance.inline_db"].confidence == "confirmed"
    external = exp001["aws_db_instance.ext_literal_db"]
    assert external.confidence == "possible"
    assert any(
        unknown["node"]
        == "aws_vpc_security_group_ingress_rule.ext_literal"
        and "prefix_list_id" in unknown["why"]
        for unknown in result.unknown_values
    )
    assert (
        "aws_vpc_security_group_ingress_rule.external_pl"
        in _anchors(result, "EXP007")
    )


def test_gap5_private_prefix_list_clean(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap5_prefix_list_private", tmp_path)
    assert "EXP001" not in _rule_ids(result)
    assert "EXP007" not in _rule_ids(result)


def test_gap6_foreign_trust_without_deny_guard(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap6_trust_foreign", tmp_path)
    assert "aws_iam_role.foreign" in _anchors(result, "EXP003")


def test_gap6_externalid_deny_guard_mitigates(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap6_trust_externalid_deny", tmp_path)
    findings = _by_rule(result, "EXP003")
    assert {finding.anchor for finding in findings} == {
        "aws_iam_role.guarded",
        "aws_iam_role.guarded_ifexists",
    }
    assert all(finding.status == "active" for finding in findings)


SQS_POLICY_TF = """
resource "aws_sns_topic" "t" { name = "t" }
resource "aws_sqs_queue" "q" { name = "q" }
resource "aws_sqs_queue_policy" "p" {
  queue_url = aws_sqs_queue.q.id
  policy = <<-JSON
  {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage",
    "Principal":{"Service":"sns.amazonaws.com"},"Resource":"${aws_sqs_queue.q.arn}",
    "Condition":{"ArnEquals":{"aws:SourceArn":"%s"}}}]}
  JSON
}
"""


def test_round3b_in_stack_source_arn_clears_service_principal(
    tmp_path: Path,
) -> None:
    text = SQS_POLICY_TF % "${aws_sns_topic.t.arn}"
    result = _evaluate_tf(tmp_path, "in_stack_arn", text)
    findings = _by_rule(result, "EXP002")
    assert _anchors(result, "EXP002") == {"aws_sqs_queue.q"}
    assert findings and findings[0].status == "mitigated"
    assert findings[0].mitigation is not None
    assert findings[0].mitigation.why == (
        "Allow pinned by aws:SourceArn to aws_sns_topic.t"
    )


def test_round3b_variable_source_arn_stays_possible(tmp_path: Path) -> None:
    text = 'variable "x" {}\n' + (SQS_POLICY_TF % "${var.x}")
    result = _evaluate_tf(tmp_path, "var_arn", text)
    findings = _by_rule(result, "EXP002")
    assert findings and findings[0].confidence == "possible"


def test_round3b_lambda_in_stack_source_arn_clears(tmp_path: Path) -> None:
    text = """
resource "aws_sns_topic" "t" { name = "t" }
resource "aws_lambda_permission" "lp" {
  action        = "lambda:InvokeFunction"
  function_name = "fn"
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.t.arn
}
"""
    result = _evaluate_tf(tmp_path, "lambda_arn", text)
    findings = _by_rule(result, "EXP002")
    assert _anchors(result, "EXP002") == {"aws_lambda_permission.lp"}
    assert findings and findings[0].status == "active"


def test_gap7_malformed_action_fails_closed(tmp_path: Path) -> None:
    result = _evaluate_fixture("gap7_malformed_policy", tmp_path)
    findings = _by_rule(result, "EXP004")
    assert findings
    assert findings[0].confidence == "possible"
    assert any(
        "policy action" in unknown["why"]
        for unknown in result.unknown_values
    )


TRUST_ROLE_TF = """
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::999999999999:root" }
        Action    = "sts:AssumeRole"
      },
      {
        Effect    = "Deny"
        Principal = "*"
        Action    = "sts:AssumeRole"
        Condition = %s
      }
    ]
  })
}
"""


def test_round3d_bypassable_externalid_deny_reports_exp003(
    tmp_path: Path,
) -> None:
    condition = (
        '{ StringNotEquals = { "sts:ExternalId" = "partner" }, '
        'IpAddress = { "aws:SourceIp" = "203.0.113.0/24" } }'
    )
    text = TRUST_ROLE_TF % condition
    result = _evaluate_tf(tmp_path, "bypassable_externalid", text)
    findings = _by_rule(result, "EXP003")
    assert _anchors(result, "EXP003") == {"aws_iam_role.r"}
    assert findings[0].confidence == "confirmed"
    assert findings[0].status == "active"


def test_round3d_single_condition_externalid_deny_mitigates(
    tmp_path: Path,
) -> None:
    condition = '{ StringNotEquals = { "sts:ExternalId" = "partner" } }'
    text = TRUST_ROLE_TF % condition
    result = _evaluate_tf(tmp_path, "single_externalid", text)
    findings = _by_rule(result, "EXP003")
    assert _anchors(result, "EXP003") == {"aws_iam_role.r"}
    assert findings and findings[0].status == "active"


def test_round3d_unresolved_externalid_deny_is_possible(
    tmp_path: Path,
) -> None:
    condition = '{ StringNotEquals = { "sts:ExternalId" = var.x } }'
    text = 'variable "x" {}\n' + (TRUST_ROLE_TF % condition)
    result = _evaluate_tf(tmp_path, "unresolved_externalid", text)
    findings = _by_rule(result, "EXP003")
    assert findings and findings[0].confidence == "confirmed"
    assert findings[0].status == "active"


def test_round3d_ifequals_source_scope_is_possible_exp002(
    tmp_path: Path,
) -> None:
    text = SQS_POLICY_TF % "${aws_sns_topic.t.arn}"
    mutated = text.replace(
        '{"ArnEquals":{"aws:SourceArn":"${aws_sns_topic.t.arn}"}}',
        '{"ArnLikeIfExists":{"aws:SourceArn":"'
        'arn:aws:sqs:us-east-1:123456789012:q"}}',
    )
    assert mutated != text
    result = _evaluate_tf(tmp_path, "ifexists_source", mutated)
    findings = _by_rule(result, "EXP002")
    assert findings and findings[0].confidence == "possible"
    assert findings[0].status == "active"


def test_round3d_foranyvalue_source_scope_is_possible_exp002(
    tmp_path: Path,
) -> None:
    text = SQS_POLICY_TF % "${aws_sns_topic.t.arn}"
    mutated = text.replace(
        '{"ArnEquals":{"aws:SourceArn":"${aws_sns_topic.t.arn}"}}',
        '{"ForAnyValue:ArnEquals":{"aws:SourceArn":['
        '"arn:aws:sqs:us-east-1:123456789012:q"]}}',
    )
    assert mutated != text
    result = _evaluate_tf(tmp_path, "foranyvalue_source", mutated)
    findings = _by_rule(result, "EXP002")
    assert findings and findings[0].confidence == "possible"
    assert findings[0].status == "active"


PREFIX_ENTRY_TF = """
resource "aws_ec2_managed_prefix_list" "pl" {
  name        = "pl"
  max_entries = 5
}

resource "aws_ec2_managed_prefix_list_entry" "open" {
  prefix_list_id = aws_ec2_managed_prefix_list.pl.id
  cidr           = "0.0.0.0/0"
}

resource "aws_security_group" "sg" {
  name = "sg"

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    prefix_list_ids = [aws_ec2_managed_prefix_list.pl.id]
  }
}

resource "aws_db_instance" "db" {
  identifier             = "db"
  publicly_accessible    = false
  storage_encrypted      = true
  vpc_security_group_ids = [aws_security_group.sg.id]
}
"""


def test_round3d_prefix_list_entry_resources(tmp_path: Path) -> None:
    result = _evaluate_tf(tmp_path, "prefix_entry", PREFIX_ENTRY_TF)
    findings = _by_rule(result, "EXP001")
    assert findings
    assert findings[0].anchor == "aws_db_instance.db"
    assert findings[0].confidence == "confirmed"
