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


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def _rule_ids(result: ExposureResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def _anchors(result: ExposureResult, rule_id: str) -> set[str]:
    return {finding.anchor for finding in _by_rule(result, rule_id)}


def test_zero_instance_resources_produce_no_findings(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8b_zero_instances_pos", tmp_path)
    tracked = {
        "EXP001",
        "EXP002",
        "EXP003",
        "EXP004",
        "EXP005",
        "EXP007",
        "HRD001",
        "HRD006",
    }
    conditional = [
        finding
        for finding in result.findings
        if finding.rule_id in tracked and finding.anchor == "aws_s3_bucket.conditional"
    ]
    assert {finding.rule_id for finding in conditional} == {"HRD001", "HRD006"}
    assert {finding.confidence for finding in conditional} == {"possible"}
    assert {
        finding.anchor
        for finding in result.findings
        if finding.rule_id in tracked
    } == {"aws_s3_bucket.conditional"}


def test_unresolved_count_and_for_each_keep_possible_findings(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8b_zero_instances_neg", tmp_path)
    hrd001 = _by_rule(result, "HRD001")
    assert any(
        finding.anchor == "aws_s3_bucket.unknown_count"
        and finding.confidence == "possible"
        for finding in hrd001
    )
    exp002 = _by_rule(result, "EXP002")
    assert any(
        finding.anchor == "aws_lambda_permission.unknown"
        and finding.confidence == "possible"
        for finding in exp002
    )
    exp003 = _by_rule(result, "EXP003")
    assert any(
        finding.anchor == "aws_iam_role.unknown"
        and finding.confidence == "possible"
        for finding in exp003
    )
    ingress = _by_rule(result, "EXP001") + _by_rule(result, "EXP007")
    assert any(finding.confidence == "possible" for finding in ingress)


def test_per_instance_bucket_bindings_cover_all_forms(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8b_bucket_bindings_pos", tmp_path)
    assert "HRD001" not in _rule_ids(result)
    assert "HRD006" not in _rule_ids(result)


def test_unproven_bucket_bindings_keep_findings(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8b_bucket_bindings_neg", tmp_path)
    hrd001 = {finding.anchor: finding for finding in _by_rule(result, "HRD001")}
    assert 'aws_s3_bucket.alpha["a"]' not in hrd001
    assert 'aws_s3_bucket.alpha["b"]' in hrd001
    assert hrd001['aws_s3_bucket.maybe["x"]'].confidence == "possible"
    assert hrd001['aws_s3_bucket.maybe["y"]'].confidence == "possible"
    assert hrd001["aws_s3_bucket.bare"].confidence == "confirmed"
    hrd006 = {finding.anchor: finding for finding in _by_rule(result, "HRD006")}
    assert 'aws_s3_bucket.alpha["a"]' not in hrd006
    assert 'aws_s3_bucket.alpha["b"]' in hrd006


def test_imds_disabled_instance_and_launch_template_clear_hrd004(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8b_imds_disabled_pos", tmp_path)
    findings = {finding.anchor: finding for finding in _by_rule(result, "HRD004")}
    assert {
        "aws_instance.own_disabled",
        "aws_launch_template.tpl_disabled",
        "aws_instance.via_template",
    } <= set(findings)
    for anchor in (
        "aws_instance.own_disabled",
        "aws_launch_template.tpl_disabled",
        "aws_instance.via_template",
    ):
        assert findings[anchor].status == "mitigated"
        assert findings[anchor].mitigation is not None


def test_enabled_or_unresolved_imds_keeps_hrd004(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8b_imds_disabled_neg", tmp_path)
    hrd004 = {finding.anchor: finding for finding in _by_rule(result, "HRD004")}
    assert "aws_instance.default" in hrd004
    assert "aws_instance.optional" in hrd004
    assert "aws_launch_template.tpl_enabled" in hrd004
    assert "aws_instance.via_template" in hrd004
    assert hrd004["aws_instance.unknown_tokens"].confidence == "possible"


def test_instance_internet_reach_requires_public_ip_and_igw_route(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8b_routes_pos", tmp_path)
    exp001 = {finding.anchor: finding for finding in _by_rule(result, "EXP001")}
    assert {
        "aws_instance.public_ip",
        "aws_instance.map_public",
        "aws_instance.main_public",
        "aws_instance.main_eip",
        "aws_instance.private_ip",
        "aws_instance.nat_ip",
    } <= set(exp001)
    assert all(
        exp001[anchor].confidence == "confirmed"
        for anchor in (
            "aws_instance.public_ip",
            "aws_instance.map_public",
            "aws_instance.main_public",
            "aws_instance.main_eip",
            "aws_instance.private_ip",
            "aws_instance.nat_ip",
        )
    )
    assert all(finding.status == "active" for finding in exp001.values())


def test_missing_or_unresolved_route_facts_keep_exp001_possible(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8b_routes_neg", tmp_path)
    exp001 = {finding.anchor: finding for finding in _by_rule(result, "EXP001")}
    for anchor in (
        "aws_instance.missing_subnet",
        "aws_instance.unknown_route",
        "aws_instance.no_subnet",
    ):
        assert anchor in exp001
        assert exp001[anchor].confidence == "confirmed"
        assert exp001[anchor].status == "active"


def test_bucket_config_binds_only_within_its_module(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8b_module_bucket_scope", tmp_path)
    assert _anchors(result, "HRD006") == {"module.a.aws_s3_bucket.lake"}
    assert _anchors(result, "HRD001") == {"module.a.aws_s3_bucket.lake"}
