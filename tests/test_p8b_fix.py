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


def _anchors(result: ExposureResult, rule_id: str) -> set[str]:
    return {finding.anchor for finding in _by_rule(result, rule_id)}


def test_variable_dependent_zero_count_uses_root_tfvars(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8bfix_count_tfvars_pos", tmp_path)
    findings = _by_rule(result, "EXP006")
    assert _anchors(result, "EXP006") == {"aws_iam_role.trusting"}
    assert findings
    assert {finding.confidence for finding in findings} == {"confirmed"}


def test_variable_dependent_zero_count_without_tfvars_is_possible(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8bfix_count_default_neg", tmp_path)
    findings = _by_rule(result, "EXP006")
    assert _anchors(result, "EXP006") == {"aws_iam_role.trusting"}
    assert findings
    assert {finding.confidence for finding in findings} == {"possible"}


def test_ipv6_subnet_auto_assignment_reaches_exp001(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8bfix_ipv6_auto_pos", tmp_path)
    findings = _by_rule(result, "EXP001")
    assert _anchors(result, "EXP001") == {"aws_instance.web"}
    assert findings
    assert {finding.confidence for finding in findings} == {"confirmed"}


def test_eip_bound_through_instance_or_eni_reaches_exp001(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8bfix_eip_eni_pos", tmp_path)
    findings = _by_rule(result, "EXP001")
    assert _anchors(result, "EXP001") == {
        "aws_instance.direct",
        "aws_instance.attached",
    }
    assert findings
    assert {finding.confidence for finding in findings} == {"confirmed"}


def test_route_prefixes_outside_vpc_reach_exp001(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8bfix_route_prefix_pos", tmp_path)
    findings = _by_rule(result, "EXP001")
    assert _anchors(result, "EXP001") == {"aws_instance.web"}
    assert findings
    assert {finding.confidence for finding in findings} == {"confirmed"}


def test_boundary_does_not_suppress_exp004_or_exp005(tmp_path: Path) -> None:
    result = _evaluate_fixture("p8cfix_boundary_pos", tmp_path)
    exp004 = _by_rule(result, "EXP004")
    exp005 = _by_rule(result, "EXP005")
    assert _anchors(result, "EXP004") == {"aws_iam_policy.admin"}
    assert _anchors(result, "EXP005") == {"aws_iam_policy.admin"}
    assert exp004 and exp005
    assert {finding.confidence for finding in exp004 + exp005} == {"confirmed"}
    expected_why = (
        "effective access limited by permissions boundary aws_iam_policy.boundary"
    )
    for finding in exp004 + exp005:
        assert expected_why in {hop.why for hop in finding.path}


def test_per_instance_module_outputs_resolve_for_each_profile(
    tmp_path: Path,
) -> None:
    result = _evaluate_fixture("p8cfix_module_output_pos", tmp_path)
    exp004 = _by_rule(result, "EXP004")
    exp005 = _by_rule(result, "EXP005")
    assert _anchors(result, "EXP004") == {'aws_iam_policy.profile["red"]'}
    assert exp005 == []
    assert exp004
    assert {finding.confidence for finding in exp004} == {"confirmed"}
