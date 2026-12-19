from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import store, values
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.store import NodeRecord
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"
REGRESSIONS = FIXTURES / "sec_regressions"


def _node() -> NodeRecord:
    return NodeRecord(
        "local.x", "local", "local", "x", "", "main.tf", 1, 1, {}
    )


def _resolve(expr: str) -> Any:
    return values.ValueResolver({}).resolve(_node(), expr)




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


def test_conditional_pick_propagates_unresolved() -> None:
    expr = '${var.env == "prod" ? "10.0.0.0/8" : var.open_cidr}'
    result = _resolve(expr)
    assert result.unresolved
    assert result.reason == "conditional branch unresolved"


def test_cond_unresolved_fixture_fires_exp007(tmp_path: Path) -> None:
    result = _evaluate_fixture("cond_unresolved", tmp_path)
    findings = _by_rule(result, "EXP007")
    assert findings
    why = " ".join(hop.why for hop in findings[0].path)
    assert "(possible: var.env has no value (no default; no caller or input passes it) (conditional branch unresolved))" in why
    assert findings[0].confidence == "possible"
    assert any(
        "conditional branch unresolved" in entry["why"]
        for entry in result.unknown_values
    )


def test_lookup_expands_all_key_alternatives() -> None:
    expr = (
        '${lookup({a = "10.0.0.0/8", b = "0.0.0.0/0"}, '
        'var.k == "a" ? "a" : "b", "10.1.0.0/16")}'
    )
    assert set(_resolve(expr).values) == {"10.0.0.0/8", "0.0.0.0/0"}


def test_lookup_unresolved_key_expands_mapping_and_default() -> None:
    expr = (
        '${lookup({a = "10.0.0.0/8", b = "0.0.0.0/0"}, '
        'var.k == "a" ? "a" : var.k2, "10.1.0.0/16")}'
    )
    assert set(_resolve(expr).values) == {
        "10.0.0.0/8",
        "0.0.0.0/0",
        "10.1.0.0/16",
    }


def test_lookup_missing_key_alternative_uses_default() -> None:
    expr = (
        '${lookup({a = "10.0.0.0/8"}, '
        'var.k == "a" ? "a" : "missing", "0.0.0.0/0")}'
    )
    assert set(_resolve(expr).values) == {"10.0.0.0/8", "0.0.0.0/0"}


def test_lookup_alternatives_fixture_fires_exp007_high(tmp_path: Path) -> None:
    result = _evaluate_fixture("lookup_alternatives", tmp_path)
    findings = _by_rule(result, "EXP007")
    assert findings
    assert findings[0].severity == "high"
    why = " ".join(hop.why for hop in findings[0].path)
    assert "0.0.0.0/0" in why


def test_format_rejects_oversized_width_and_precision() -> None:
    for expr in (
        '${format("%200000000s", "0.0.0.0")}',
        '${format("%0200000000d", 42)}',
        '${format("%.200000000f", 1.5)}',
        '${format("%65s", "0.0.0.0")}',
        '${format("%.65s", "0.0.0.0")}',
    ):
        assert _resolve(expr).unresolved


def test_format_numeric_verbs_do_not_raise() -> None:
    for expr in (
        '${format("%d", "not-a-number")}',
        '${format("%d", {a = 1})}',
        '${format("%999999999999999999999d", 1)}',
        '${format("%.999999999999999999999d", 1)}',
    ):
        assert _resolve(expr).unresolved


def test_format_allows_bounded_width_and_precision() -> None:
    assert _resolve('${format("%012d", 999999999999)}').values == (
        "999999999999",
    )
    assert _resolve('${format("%012d", 42)}').values == ("000000000042",)
    assert _resolve('${format("%64s", "x")}').values == (" " * 63 + "x",)
    assert _resolve('${format("%.64s", "x")}').values == ("x",)
    assert _resolve('${format("%-4s", "x")}').values == ("x   ",)


