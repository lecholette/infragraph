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


def _why(findings, rule, anchor):
    found = [f for f in _rule(findings, rule) if f.anchor == anchor]
    assert len(found) == 1
    return found[0], " ".join(h.why for h in found[0].path)


def test_hrd008_account_root_with_unresolved_account_is_not_star(tmp_path: Path) -> None:
    finding, text = _why(_run("kms_acct", tmp_path), "HRD008", "aws_kms_key.unres")
    assert finding.confidence == "possible"
    assert "principal *" not in text
    assert "account principal, account unresolved" in text
    assert "arn:aws:iam::${var.account_id}:role/kms-admin-*" in text


def test_exp002_account_root_with_unresolved_account_is_not_service(tmp_path: Path) -> None:
    finding, text = _why(_run("kms_acct", tmp_path), "EXP002", "aws_kms_key.unres")
    assert finding.confidence == "possible"
    assert "Service principal" not in text
    assert "account principal, account unresolved" in text
    assert "arn:aws:iam::${var.account_id}:role/kms-admin-*" in text


def test_literal_star_principal_with_account_conditions_is_unchanged(tmp_path: Path) -> None:
    _, text = _why(_run("kms_acct", tmp_path), "HRD008", "aws_kms_key.star")
    assert "principal *" in text and "account unresolved" not in text


def test_mixed_account_and_bare_unknown_principal_keeps_star_wording(tmp_path: Path) -> None:
    finding, text = _why(_run("kms_mixed", tmp_path), "HRD008", "aws_kms_key.mixed")
    assert finding.confidence == "possible"
    assert "principal *" in text and "account unresolved" not in text


def test_bare_unknown_principal_keeps_star_wording(tmp_path: Path) -> None:
    finding, text = _why(_run("kms_bare", tmp_path), "HRD008", "aws_kms_key.bare")
    assert finding.confidence == "possible"
    assert "principal *" in text and "account unresolved" not in text


def test_non_aws_principal_type_never_gets_account_wording(tmp_path: Path) -> None:
    finding, text = _why(_run("kms_fed", tmp_path), "HRD008", "aws_kms_key.fed")
    assert finding.confidence == "possible"
    assert "account unresolved" not in text


# ---- review fixes ----

def test_account_principal_titles_do_not_claim_star_or_no_condition(tmp_path: Path) -> None:
    fs = _run("kms_acct", tmp_path)
    h, _ = _why(fs, "HRD008", "aws_kms_key.unres")
    e, _ = _why(fs, "EXP002", "aws_kms_key.unres")
    assert "all principals" not in h.title and "account" in h.title
    assert "without a condition" not in e.title and "account" in e.title
    star, _ = _why(fs, "HRD008", "aws_kms_key.star")
    assert "all principals" in star.title


def test_hrd006_possible_reason_names_the_inline_block(tmp_path: Path) -> None:
    fs = _rule(_run("dyn_review", tmp_path), "HRD006")
    assert {f.anchor for f in fs} == {"aws_s3_bucket.d", "aws_s3_bucket.e"}
    for f in fs:
        assert f.confidence == "possible" and "server_side_encryption_configuration" in f.possible_reason


def test_hrd009_destination_text_is_never_empty_or_a_list_repr(tmp_path: Path) -> None:
    resolved = _rule(_run("waf", tmp_path), "HRD009")[0].path[0].why
    assert "[" not in resolved and "'" not in resolved and "aws-waf-logs-a" in resolved
    unresolved = _why(_run("dyn_review", tmp_path), "HRD009", "aws_wafv2_web_acl_logging_configuration.l2")[1]
    assert "logging to  " not in unresolved and "destination unresolved" in unresolved


def test_account_principal_with_an_interpolated_partition_keeps_account_wording(tmp_path: Path) -> None:
    f, text = _why(_run("kms_partition", tmp_path), "HRD008", "aws_kms_key.k")
    assert f.confidence == "possible" and "principal *" not in text and "account principal, account unresolved" in text
    e, etext = _why(_run("kms_partition", tmp_path), "EXP002", "aws_kms_key.k")
    assert "Service principal" not in etext and "account principal, account unresolved" in etext


def test_account_plus_service_principal_mix_keeps_the_service_wording(tmp_path: Path) -> None:
    f, text = _why(_run("kms_service_mix", tmp_path), "HRD008", "aws_kms_key.k")
    assert f.confidence == "possible" and "account unresolved" not in text
    e, etext = _why(_run("kms_service_mix", tmp_path), "EXP002", "aws_kms_key.k")
    assert "Service principal" in etext and "account unresolved" not in etext
