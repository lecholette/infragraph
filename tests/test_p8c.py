from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.tf_extractor import sync_root

REGRESSIONS = Path(__file__).parent / "fixtures" / "sec_regressions"


def _evaluate_fixture(
    name: str, tmp_path: Path, owned_accounts: list[str] | None = None
) -> ExposureResult:
    db = tmp_path / f"{name}.db"
    sync_root(REGRESSIONS / name, db)
    conn = store.connect(db)
    try:
        return evaluate(conn, owned_accounts=owned_accounts)
    finally:
        conn.close()


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def _anchors(result: ExposureResult, rule_id: str) -> set[str]:
    return {finding.anchor for finding in _by_rule(result, rule_id)}


def test_item1_deny_suppresses_covered_public_requests(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8c_item1_pos", tmp_path)
    exp002 = _by_rule(result, "EXP002")
    exp003 = _by_rule(result, "EXP003")
    assert _anchors(result, "EXP002") == {"aws_s3_bucket.lake"}
    assert _anchors(result, "EXP003") == {"aws_iam_role.r"}
    assert all(finding.status == "mitigated" for finding in exp002 + exp003)
    assert all(finding.mitigation is not None for finding in exp002 + exp003)


def test_item1_deny_not_covering_findings_remain(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8c_item1_neg", tmp_path)
    assert _anchors(result, "EXP002") == {"aws_s3_bucket.lake"}
    assert _anchors(result, "EXP003") == {"aws_iam_role.r"}
    assert _by_rule(result, "EXP003")[0].confidence == "confirmed"


def test_item2_notprincipal_same_account_suppresses_public(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8c_item2_pos", tmp_path)
    findings = _by_rule(result, "EXP002")
    assert _anchors(result, "EXP002") == {"aws_s3_bucket.lake"}
    assert findings and all(finding.status == "active" for finding in findings)


def test_item2_notprincipal_foreign_keeps_finding(tmp_path: Path) -> None:
    result = _evaluate_fixture(
        "p8c_item2_neg", tmp_path, owned_accounts=["123456789012"]
    )
    assert _anchors(result, "EXP002") == {"aws_s3_bucket.lake"}


def test_item3_boundary_narrows_role_permissions(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8c_item3_pos", tmp_path)
    exp004 = _by_rule(result, "EXP004")
    exp005 = _by_rule(result, "EXP005")
    assert {finding.confidence for finding in exp004 + exp005} == {"confirmed"}
    expected_why = "effective access limited by permissions boundary aws_iam_policy.boundary"
    assert {hop.why for finding in exp004 + exp005 for hop in finding.path} >= {expected_why}


def test_item3_unresolved_managed_boundary_keeps_findings(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8c_item3_neg", tmp_path)
    assert _anchors(result, "EXP004") == {"aws_iam_role.app"}
    assert _anchors(result, "EXP005") == {"aws_iam_role_policy.admin"}


def test_item4_principal_arn_same_account_suppresses(tmp_path: Path) -> None:
    result = _evaluate_fixture(
        "p8c_item4_pos", tmp_path, owned_accounts=["123456789012"]
    )
    findings = _by_rule(result, "EXP002")
    assert _anchors(result, "EXP002") == {"aws_s3_bucket.lake"}
    assert findings and all(finding.status == "active" for finding in findings)


def test_item4_principal_arn_foreign_keeps_finding(tmp_path: Path) -> None:
    result = _evaluate_fixture(
        "p8c_item4_neg", tmp_path, owned_accounts=["123456789012"]
    )
    findings = _by_rule(result, "EXP002")
    assert _anchors(result, "EXP002") == {"aws_s3_bucket.lake"}
    assert findings[0].confidence == "confirmed"


def test_item5_bucket_module_input_binds_parent_bucket(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8c_item5_pos", tmp_path)
    assert _by_rule(result, "HRD001") == []
    assert _by_rule(result, "HRD006") == []


def test_item5_bucket_module_input_does_not_clear_other_bucket(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8c_item5_neg", tmp_path)
    assert _anchors(result, "HRD001") == {"aws_s3_bucket.lake"}
    assert _anchors(result, "HRD006") == {"aws_s3_bucket.lake"}


def test_instance_guard_suppresses_only_covered_instance(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8c_instance_pos", tmp_path)
    findings = {
        finding.anchor: finding for finding in _by_rule(result, "EXP003")
    }
    assert set(findings) == {
        'aws_iam_role.r["match"]',
        'aws_iam_role.r["other"]',
    }
    assert findings['aws_iam_role.r["match"]'].status == "mitigated"
    assert findings['aws_iam_role.r["match"]'].mitigation is not None
    assert findings['aws_iam_role.r["other"]'].status == "active"
