from __future__ import annotations

from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root

FIX = Path(__file__).parent / "v8_hrd_fixtures"


def _run(name: str, tmp_path: Path):
    db = tmp_path / f"{name}.db"
    sync_root(FIX / name, db)
    conn = store.connect(db)
    try:
        return evaluate(conn).findings
    finally:
        conn.close()


def _rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def test_hrd006_inline_sse_is_protected(tmp_path: Path) -> None:
    assert _rule(_run("s3inline", tmp_path), "HRD006") == []


def test_hrd006_inline_sse_in_module_is_protected(tmp_path: Path) -> None:
    assert _rule(_run("s3mod", tmp_path), "HRD006") == []


def test_hrd006_unresolved_inline_algorithm_is_possible(tmp_path: Path) -> None:
    found = _rule(_run("s3unres", tmp_path), "HRD006")
    assert len(found) == 1 and found[0].confidence == "possible"


def test_hrd006_no_sse_still_fires_with_default_encryption_wording(tmp_path: Path) -> None:
    found = _rule(_run("s3none", tmp_path), "HRD006")
    assert len(found) == 1 and found[0].confidence == "confirmed"
    text = found[0].path[0].why
    assert "no explicit SSE config" in text and "SSE-S3" in text


def test_hrd006_title_no_longer_claims_unencrypted(tmp_path: Path) -> None:
    found = _rule(_run("s3none", tmp_path), "HRD006")[0]
    assert "explicit" in found.title and found.severity == "low"


def test_hrd009_waf_logging_without_redaction_is_confirmed(tmp_path: Path) -> None:
    found = _rule(_run("waf", tmp_path), "HRD009")
    assert len(found) == 1 and found[0].confidence == "confirmed"
    assert found[0].severity == "medium"
    why = found[0].path[0].why
    assert "authorization" in why and "cookie" in why and "aws-waf-logs-a" in why


def test_hrd009_both_headers_redacted_is_silent(tmp_path: Path) -> None:
    assert _rule(_run("waf_ok", tmp_path), "HRD009") == []


def test_hrd009_dynamic_redaction_is_possible(tmp_path: Path) -> None:
    found = _rule(_run("waf_dyn", tmp_path), "HRD009")
    assert len(found) == 1 and found[0].confidence == "possible"


def test_hrd009_partial_redaction_names_only_the_missing_header(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    src = (FIX / "waf_ok" / "main.tf").read_text()
    head, _, rest = src.partition("  redacted_fields {\n    single_header {\n      name = \"cookie\"")
    (tmp_path / "src" / "main.tf").write_text(head + "}\n")
    db = tmp_path / "p.db"
    sync_root(tmp_path / "src", db)
    conn = store.connect(db)
    try:
        found = _rule(evaluate(conn).findings, "HRD009")
    finally:
        conn.close()
    assert len(found) == 1 and "cookie" in found[0].path[0].why and "authorization" not in found[0].path[0].why.split("missing")[1]
