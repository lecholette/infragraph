from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import store, verdict
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import (
    ExposureResult,
    evaluate,
    render_json,
    render_markdown,
    render_sarif,
)
from infragraph_slicer.tf_extractor import sync_root

REGRESSIONS = Path(__file__).parent / "fixtures" / "sec_regressions"


def _evaluate_fixture(name: str, tmp_path: Path) -> ExposureResult:
    root = REGRESSIONS / name
    db = tmp_path / f"{name}.db"
    plan = root / "plan.json"
    sync_root(root, db, plan_path=plan if plan.exists() else None)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def _anchors(result: ExposureResult, rule_id: str) -> set[str]:
    return {finding.anchor for finding in _by_rule(result, rule_id)}


def _finding(result: ExposureResult, rule_id: str, anchor: str) -> Any:
    for finding in _by_rule(result, rule_id):
        if finding.anchor == anchor:
            return finding
    raise AssertionError(f"missing {rule_id} at {anchor}")


@pytest.mark.parametrize(
    ("fixture", "anchor"),
    [
        ("p8d_r1_principal_arn_provider", "aws_s3_bucket.b"),
        ("p8d_r2_question_resource", "aws_s3_bucket.b"),
        ("p8d_r3_literal_arn", "aws_s3_bucket.b"),
    ],
)
def test_p8d_regression_public_policy_stays_active(
    fixture: str, anchor: str, tmp_path: Path
) -> None:
    result = _evaluate_fixture(fixture, tmp_path)
    finding = _finding(result, "EXP002", anchor)
    assert finding.status == "active"
    assert finding.mitigation is None


def test_p8d_literal_zero_count_with_planned_instance_stays_active(
    tmp_path: Path,
) -> None:
    # HCL says count = 0 but the plan creates [0]; the plan is what applies.
    result = _evaluate_fixture("p8d_p1_pos", tmp_path)
    finding = _finding(result, "EXP001", "aws_instance.zero")
    assert finding.status == "active"
    assert finding.mitigation is None


def test_p8d_p1_nonliteral_zero_count_stays_active(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8d_p1_neg", tmp_path)
    finding = _finding(result, "EXP001", "aws_instance.zero")
    assert finding.status == "active"
    assert finding.mitigation is None


def test_p8d_p2_unconditional_same_document_deny_mitigates(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8d_p2_pos", tmp_path)
    for rule_id, anchor in (
        ("EXP002", "aws_s3_bucket.b"),
        ("EXP003", "aws_iam_role.r"),
    ):
        finding = _finding(result, rule_id, anchor)
        assert finding.status == "mitigated"
        assert finding.mitigation is not None
        assert finding.mitigation.why == (
            "unconditional same-document Deny covers the risky Allow"
        )


def test_p8d_p2_conditional_or_partial_deny_stays_active(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8d_p2_neg", tmp_path)
    for rule_id, anchor in (
        ("EXP002", "aws_s3_bucket.b"),
        ("EXP003", "aws_iam_role.r"),
    ):
        finding = _finding(result, rule_id, anchor)
        assert finding.status == "active"
        assert finding.mitigation is None


def test_p8d_p3_exact_bucket_pab_mitigates_exp002(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8d_p3_pos", tmp_path)
    finding = _finding(result, "EXP002", "aws_s3_bucket.b")
    assert finding.status == "mitigated"
    assert finding.mitigation is not None
    assert finding.mitigation.node == "aws_s3_bucket_public_access_block.b"
    assert "HRD001" not in {f.rule_id for f in result.findings}


def test_p8d_p3_unbound_or_incomplete_pab_stays_active(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8d_p3_neg", tmp_path)
    finding = _finding(result, "EXP002", "aws_s3_bucket.b")
    assert finding.status == "active"
    assert finding.mitigation is None


def test_p8d_p4_disabled_imds_instance_and_template_mitigates(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8d_p4_pos", tmp_path)
    expected = {
        "aws_instance.own_disabled",
        "aws_launch_template.tpl_disabled",
        "aws_instance.via_template",
    }
    assert _anchors(result, "HRD004") == expected
    for anchor in expected:
        finding = _finding(result, "HRD004", anchor)
        assert finding.status == "mitigated"
        assert finding.mitigation is not None
        assert "http_endpoint is literally disabled" in finding.mitigation.why


def test_p8d_p4_enabled_mixed_or_unproven_imds_stays_active(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8d_p4_neg", tmp_path)
    for anchor in (
        "aws_instance.enabled",
        "aws_launch_template.tpl_enabled",
        "aws_instance.via_enabled_template",
        "aws_instance.via_var_version",
        "aws_instance.via_pinned_version",
        "aws_launch_template.tpl_mixed",
    ):
        finding = _finding(result, "HRD004", anchor)
        assert finding.status == "active"
        assert finding.mitigation is None


@pytest.mark.parametrize(
    ("guard", "fixture", "rule_id", "anchor"),
    [
        ("_p2_same_document_deny", "p8d_p2_pos", "EXP002", "aws_s3_bucket.b"),
        ("_p3_bucket_pab", "p8d_p3_pos", "EXP002", "aws_s3_bucket.b"),
        ("_p4_imds_disabled", "p8d_p4_pos", "HRD004", "aws_instance.own_disabled"),
    ],
)
def test_p8d_mutation_removing_verifier_guard_activates(
    monkeypatch: pytest.MonkeyPatch,
    guard: str,
    fixture: str,
    rule_id: str,
    anchor: str,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(verdict, guard, lambda graph, finding: None)
    result = _evaluate_fixture(fixture, tmp_path)
    finding = _finding(result, rule_id, anchor)
    assert finding.status == "active"
    assert finding.mitigation is None


def test_p8d_json_reports_status_and_mitigation_for_every_finding(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8d_p2_pos", tmp_path)
    payload = json.loads(render_json(result))
    assert payload["findings"]
    for finding in payload["findings"]:
        assert finding["status"] in ("active", "mitigated")
        if finding["status"] == "mitigated":
            assert set(finding["mitigation"]) == {"node", "file", "line", "why"}
        else:
            assert "mitigation" not in finding
    mitigated_rules = {
        finding["rule_id"]
        for finding in payload["findings"]
        if finding["status"] == "mitigated"
    }
    assert {"EXP002", "EXP003"} <= mitigated_rules
    coverage = payload["coverage"]
    active_count = len(result.active_findings())
    mitigated_count = len(result.mitigated_findings())
    assert coverage["active"] == active_count
    assert coverage["mitigated"] == mitigated_count
    assert coverage["findings"] == {
        "active": active_count,
        "mitigated": mitigated_count,
    }


def test_p8d_sarif_emits_suppressions_for_mitigated_findings(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8d_p2_pos", tmp_path)
    payload = json.loads(render_sarif(result))
    results = payload["runs"][0]["results"]
    assert results
    mitigated = {
        finding.rule_id: finding
        for finding in result.mitigated_findings()
    }
    for item in results:
        if item["ruleId"] in mitigated:
            finding = mitigated[item["ruleId"]]
            assert finding.mitigation is not None
            assert item["suppressions"] == [
                {
                    "kind": "inSource",
                    "justification": finding.mitigation.why,
                }
            ]
        else:
            assert "suppressions" not in item


def test_p8d_markdown_omits_mitigated_findings_and_reports_hidden_count(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8d_p2_pos", tmp_path)
    text = render_markdown(result)
    assert "### EXP002" not in text
    assert "### EXP003" not in text
    assert "- EXP002" not in text
    assert "- EXP003" not in text
    assert "2 mitigated finding(s) hidden; see --format json" in text


def test_p8d_cli_fail_on_and_counts_use_active_findings_only(
    tmp_path: Path, capsys: Any
) -> None:
    mitigated_db = tmp_path / "p8d_p4_pos.db"
    sync_root(REGRESSIONS / "p8d_p4_pos", mitigated_db)
    capsys.readouterr()
    assert (
        main(
            [
                "exposure",
                "--db",
                str(mitigated_db),
                "--format",
                "json",
                "--fail-on",
                "medium",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["coverage"]["mitigated"] >= 1
    assert all(
        finding["status"] == "mitigated"
        for finding in payload["findings"]
        if finding["rule_id"] == "HRD004"
    )
    active_db = tmp_path / "p8d_p2_neg.db"
    sync_root(REGRESSIONS / "p8d_p2_neg", active_db)
    capsys.readouterr()
    assert (
        main(
            [
                "exposure",
                "--db",
                str(active_db),
                "--format",
                "json",
                "--fail-on",
                "high",
            ]
        )
        == 1
    )


def test_p8d_p2_identity_policy_deny_mitigates_exp004(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8d_p2_identity", tmp_path)
    status = {f.anchor: f.status for f in _by_rule(result, "EXP004")}
    assert status == {
        "aws_iam_policy.guarded": "mitigated",
        "aws_iam_policy.conditional": "active",
    }


@pytest.mark.parametrize(
    ("fixture", "safe_key"),
    [("p8d_memo_nest", "green"), ("p8d_memo_nest2", "zgreen")],
)
def test_p8d_nested_module_values_not_shared_across_instances(
    tmp_path: Path, fixture: str, safe_key: str
) -> None:
    # Key order decides which instance resolves first; neither may leak.
    result = _evaluate_fixture(fixture, tmp_path)
    assert _anchors(result, "EXP004") == {'aws_iam_policy.profile["red"]'}
    assert f'aws_iam_policy.profile["{safe_key}"]' not in _anchors(result, "EXP004")


def test_p8d_p3_pab_does_not_mitigate_service_principal_grant(
    tmp_path: Path,
) -> None:
    # PAB blocks wildcard principals only; an unscoped service grant stays active.
    result = _evaluate_fixture("p8d_p3_service", tmp_path)
    finding = _finding(result, "EXP002", "aws_s3_bucket.b")
    assert finding.status == "active"
    assert finding.mitigation is None
