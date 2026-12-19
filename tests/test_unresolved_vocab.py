"""One vocabulary of unresolved kinds: classification, phrasing, and the never-blank rule."""
import pytest

from infragraph_slicer import unresolved as u


def test_kinds_are_one_fixed_vocabulary():
    assert set(u.BASE_KINDS) == {
        "var-no-value", "module-output", "data-source", "known-after-apply",
        "function", "iteration-key", "malformed-policy", "account-unresolved", "expression",
    }
    assert set(u.TG_FORMS) == {"get_env", "get_aws_account_id", "missing-include", "no-input", "dependency-output"}


@pytest.mark.parametrize("raw,kind,ref", [
    ("var.acct", "var-no-value", "var.acct"),
    ('"arn:aws:iam::${var.acct}:root"', "var-no-value", "var.acct"),
    ("module.child.role_arn", "module-output", "module.child.role_arn"),
    ("module.profile[each.key].statement", "iteration-key", "module.profile[each.key].statement"),
    ("module.profile[\"red\"].statement", "module-output", "module.profile[\"red\"].statement"),
    ("data.aws_iam_role.ext.arn", "data-source", "data.aws_iam_role.ext.arn"),
    ("aws_s3_bucket.x.arn", "known-after-apply", "aws_s3_bucket.x.arn"),
    ("each.key", "iteration-key", "each.key"),
    ("count.index", "iteration-key", "count.index"),
    ("file(var.p)", "function", "file(...)"),
])
def test_classify_expr_names_the_first_unresolved_reference(raw, kind, ref):
    got = u.classify_expr(raw)
    assert got is not None and (got.kind, got.ref) == (kind, ref)


def test_phrase_names_the_expression_and_is_safe_inline():
    text = u.phrase(u.Unresolved("var-no-value", "var.acct`\n"))
    assert "var.acct" in text and "`" not in text and "\n" not in text
    assert "no default" in text


def test_tg_forms_have_their_own_reason():
    seen = {u.phrase(u.Unresolved(f"tg-input:{form}", "var.aws_account_id")) for form in u.TG_FORMS}
    assert len(seen) == len(u.TG_FORMS)
    assert "--tg-env" in u.phrase(u.Unresolved("tg-input:get_env", "var.a"))


def test_unknown_kind_is_rejected():
    with pytest.raises(ValueError):
        u.Unresolved("made-up", "x")
    with pytest.raises(ValueError):
        u.Unresolved("tg-input:nope", "x")


@pytest.mark.parametrize("bad", ["", "  ", "value unresolved", "unknown value", "possible", "unresolved"])
def test_generic_reasons_are_not_acceptable(bad):
    assert u.is_generic(bad)
    with pytest.raises(ValueError):
        u.require(bad)


def test_specific_reason_passes():
    assert u.require("service principal without aws:SourceArn or aws:SourceAccount") == (
        "service principal without aws:SourceArn or aws:SourceAccount")
    assert not u.is_generic("var.x has no value (no default; no caller or input passes it)")
