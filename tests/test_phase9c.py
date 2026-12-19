from __future__ import annotations

import time
import tracemalloc
from pathlib import Path
from typing import Any

from infragraph_slicer import store, values
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.store import NodeRecord
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"


def _evaluate_dir(root: Path, name: str, tmp_path: Path) -> ExposureResult:
    db = tmp_path / f"{name}.db"
    sync_root(root / name, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def test_format_width_is_bounded_and_reports_worst_case(
    tmp_path: Path,
) -> None:
    tracemalloc.start()
    started = time.perf_counter()
    result = _evaluate_dir(
        FIXTURES / "sec_regressions", "format_width", tmp_path
    )
    elapsed = time.perf_counter() - started
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert elapsed < 2.0
    assert peak < 200 * 1024 * 1024
    findings = _by_rule(result, "EXP007")
    assert findings
    why = " ".join(hop.why for hop in findings[0].path)
    assert "(possible: expression ${format(" in why and "value unresolved" not in why
    assert any(
        "ingress cidr_ipv4 value unresolved (expression ${format("
        in entry["why"]
        for entry in result.unknown_values
    )


def test_deep_locals_reports_unresolved_worst_case(tmp_path: Path) -> None:
    result = _evaluate_dir(
        FIXTURES / "sec_regressions", "deep_locals", tmp_path
    )
    findings = _by_rule(result, "EXP007")
    assert findings
    assert findings[0].severity == "high"
    why = " ".join(hop.why for hop in findings[0].path)
    assert "0.0.0.0/0" not in why
    assert "(possible: expression ${local.l22} is unresolved (depth limit))" in why
    assert any(
        "ingress cidr_ipv4 value unresolved (expression ${local.l22} is unresolved (depth limit)); possible exposure"
        in entry["why"]
        for entry in result.unknown_values
    )


def test_format_supports_only_allowed_verbs_and_positional(
    tmp_path: Path,
) -> None:
    assert values.MAX_RESOLVED_LEN == 4096
    resolver = values.ValueResolver({})
    node = NodeRecord(
        "local.x", "local", "local", "x", "", "main.tf", 1, 1, {}
    )
    good = '${format("%s/%d/%v/%%", "0.0.0.0", 0, true)}'
    pos = '${format("%[1]s/%[2]d", "0.0.0.0", 0)}'
    assert resolver.resolve(node, good).values == ("0.0.0.0/0/true/%",)
    assert resolver.resolve(node, pos).values == ("0.0.0.0/0",)
    assert resolver.resolve(node, '${format("%q", "0.0.0.0")}').unresolved
    assert resolver.resolve(node, '${format("%10s", "0.0.0.0")}').values == (
        "   0.0.0.0",
    )
    assert resolver.resolve(node, '${format("%-s", "0.0.0.0")}').values == (
        "0.0.0.0",
    )
    assert resolver.resolve(node, '${format("%.2s", "0.0.0.0")}').values == (
        "0.",
    )


def test_cidr_comprehension_range_join_cidrsubnet(tmp_path: Path) -> None:
    result = _evaluate_dir(
        FIXTURES / "blind_gaps",
        "r_phase9c_cidr_comprehension",
        tmp_path,
    )
    findings = [
        finding
        for finding in _by_rule(result, "EXP001")
        if finding.anchor == "aws_instance.web"
    ]
    assert findings
    why = " ".join(hop.why for hop in findings[0].path)
    assert "0.0.0.0/0" in why
    assert "${" not in why
    assert "value unresolved" not in why


def test_launch_template_and_users_are_compute_sinks(tmp_path: Path) -> None:
    result = _evaluate_dir(
        FIXTURES / "blind_gaps", "s_launch_template_sinks", tmp_path
    )
    anchors = {finding.anchor for finding in _by_rule(result, "EXP001")}
    assert {
        "aws_launch_template.web",
        "aws_autoscaling_group.web",
        "aws_eks_node_group.web",
    } <= anchors


def test_iam_policy_local_action_list_expands_to_wildcard(
    tmp_path: Path,
) -> None:
    result = _evaluate_dir(
        FIXTURES / "blind_gaps", "t_iam_policy_local_actions", tmp_path
    )
    findings = [
        finding
        for finding in _by_rule(result, "EXP004")
        if finding.anchor == "aws_iam_policy.archive"
    ]
    assert findings
    why = " ".join(hop.why for hop in findings[0].path)
    assert "value unresolved" not in why


def test_iam_policy_unresolved_actions_use_worst_case(tmp_path: Path) -> None:
    result = _evaluate_dir(
        FIXTURES / "blind_gaps",
        "u_iam_policy_unresolved_actions",
        tmp_path,
    )
    findings = [
        finding
        for finding in _by_rule(result, "EXP004")
        if finding.anchor == "aws_iam_policy.archive"
    ]
    assert findings
    why = " ".join(hop.why for hop in findings[0].path)
    assert "(possible: var.raw_actions has no value (no default; no caller or input passes it))" in why
    assert any(
        "policy action value unresolved (var.raw_actions has no value (no default; no caller or input passes it)); possible exposure"
        in entry["why"]
        for entry in result.unknown_values
    )
