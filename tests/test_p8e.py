from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store, verdict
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


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def _finding(result: ExposureResult, rule_id: str, anchor: str) -> Any:
    for finding in _by_rule(result, rule_id):
        if finding.anchor == anchor:
            return finding
    raise AssertionError(f"missing {rule_id} at {anchor}")


def test_p8e_sns_sqs_managed_source_arn_mitigates(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8e_pos_sns_sqs", tmp_path)
    finding = _finding(result, "EXP002", "aws_sqs_queue.q")
    assert finding.status == "mitigated"
    assert finding.mitigation is not None
    assert finding.mitigation.node == "aws_sqs_queue_policy.p"
    assert finding.mitigation.why == (
        "Allow pinned by aws:SourceArn to aws_sns_topic.t"
    )


def test_p8e_module_foreach_managed_source_arn_mitigates(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8e_pos_module_foreach", tmp_path)
    finding = _finding(result, "EXP002", "module.fan.aws_sqs_queue.q")
    assert finding.status == "mitigated"
    assert finding.mitigation is not None
    assert finding.mitigation.node == "module.fan.aws_sqs_queue_policy.p"
    assert finding.mitigation.why == (
        "Allow pinned by aws:SourceArn to module.fan.aws_sns_topic.t"
    )


def test_p8e_org_principal_pin_mitigates_exp002_and_hrd008(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8e_pos_org_principal", tmp_path)
    for rule_id, anchor, node in (
        ("EXP002", "aws_sqs_queue.q", "aws_sqs_queue_policy.p"),
        ("EXP002", "aws_kms_key.k", "aws_kms_key.k"),
        ("HRD008", "aws_kms_key.k", "aws_kms_key.k"),
    ):
        finding = _finding(result, rule_id, anchor)
        assert finding.status == "mitigated"
        assert finding.mitigation is not None
        assert finding.mitigation.node == node
        assert finding.mitigation.why == (
            "Allow pinned by aws:PrincipalOrgID to o-abc1234567"
        )


def test_p8e_service_source_account_pin_mitigates(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8e_pos_service_source_account", tmp_path)
    finding = _finding(result, "EXP002", "aws_s3_bucket.b")
    assert finding.status == "mitigated"
    assert finding.mitigation is not None
    assert finding.mitigation.why == (
        "Allow pinned by aws:SourceAccount to 123456789012"
    )


def test_p8e_trust_org_pin_mitigates_exp006(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8e_pos_trust_org", tmp_path)
    finding = _finding(result, "EXP006", "aws_iam_role.r")
    assert finding.status == "mitigated"
    assert finding.mitigation is not None
    assert finding.mitigation.node == "aws_iam_role.r"
    assert finding.mitigation.why == (
        "Allow pinned by aws:PrincipalOrgID to o-abc1234567"
    )


@pytest.mark.parametrize(
    "anchor",
    [
        "aws_sqs_queue.q_data",
        "aws_sqs_queue.q_ifexists",
        "aws_sqs_queue.q_forany",
        "aws_sqs_queue.q_stringlike",
        "aws_sqs_queue.q_arnlike",
        "aws_sqs_queue.q_wildcard",
        "aws_sqs_queue.q_var",
        "aws_sqs_queue.q_s3literal",
        "aws_sqs_queue.q_unknown_principal",
    ],
)
def test_p8e_non_pin_conditions_stay_active(anchor: str, tmp_path: Path) -> None:
    result = _evaluate_fixture("p8e_neg_conditions", tmp_path)
    finding = _finding(result, "EXP002", anchor)
    assert finding.status == "active"
    assert finding.mitigation is None


def test_p8e_mixed_pinned_and_unpinned_statements_stay_active(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8e_neg_conditions", tmp_path)
    findings = [
        finding
        for finding in _by_rule(result, "EXP002")
        if finding.anchor == "aws_sqs_queue.q_mixed"
    ]
    assert findings
    assert all(finding.status == "active" for finding in findings)
    assert all(finding.mitigation is None for finding in findings)


def test_p8e_mixed_pin_value_list_stays_active(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8e_neg_conditions", tmp_path)
    finding = _finding(result, "EXP002", "aws_sqs_queue.q_mixed_values")
    assert finding.status == "active"
    assert finding.mitigation is None


@pytest.mark.parametrize(
    ("fixture", "anchor"),
    [
        ("p8d_r1_principal_arn_provider", "aws_s3_bucket.b"),
        ("p8d_r2_question_resource", "aws_s3_bucket.b"),
        ("p8d_r3_literal_arn", "aws_s3_bucket.b"),
        ("p8d_p3_service", "aws_s3_bucket.b"),
    ],
)
def test_p8e_existing_regressions_stay_active(
    fixture: str, anchor: str, tmp_path: Path
) -> None:
    result = _evaluate_fixture(fixture, tmp_path)
    finding = _finding(result, "EXP002", anchor)
    assert finding.status == "active"
    assert finding.mitigation is None


@pytest.mark.parametrize(
    ("fixture", "rule_id", "anchor"),
    [
        ("p8e_pos_sns_sqs", "EXP002", "aws_sqs_queue.q"),
        ("p8e_pos_module_foreach", "EXP002", "module.fan.aws_sqs_queue.q"),
        ("p8e_pos_org_principal", "EXP002", "aws_sqs_queue.q"),
        ("p8e_pos_org_principal", "HRD008", "aws_kms_key.k"),
        ("p8e_pos_service_source_account", "EXP002", "aws_s3_bucket.b"),
        ("p8e_pos_trust_org", "EXP006", "aws_iam_role.r"),
    ],
)
def test_p8e_mutation_removing_p5_guard_activates(
    monkeypatch: pytest.MonkeyPatch,
    fixture: str,
    rule_id: str,
    anchor: str,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(verdict, "_p5_condition_pin", lambda graph, finding: None)
    result = _evaluate_fixture(fixture, tmp_path)
    finding = _finding(result, rule_id, anchor)
    assert finding.status == "active"
    assert finding.mitigation is None
