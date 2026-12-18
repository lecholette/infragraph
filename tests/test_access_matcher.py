"""One selector matcher behind every access question: each case below failed on 2c6ef41 (security log items 37-48)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from infragraph_slicer import access, iam, store
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.tf_extractor import sync_root
from test_access_acc002 import ACCT as ACCT_ONE, _acc2 as acc2, _policy as role_policy, _role as role_tf, _run as run2
from test_access_graph import _acc, _graph, _policy, _role, _run

ACCT = 'provider "aws" { allowed_account_ids=["123456789012"] }\n'
ESC = _policy("adm", '["iam:PutRolePolicy"]')
ROOT = "arn:aws:iam::123456789012:root"


def _trust(principal: str) -> str:
    return f'{{AWS="{principal}"}}'


def _anchors(r: Any) -> dict[str, str]:
    return {f.anchor: f.confidence for f in _acc(r)}


def _assume(resource: str, extra: str = "") -> str:
    return (ACCT + extra + _role("a", _trust(ROOT)) + _role("adm", _trust(ROOT)) + ESC
            + _policy("a", '["sts:AssumeRole"]', f'"{resource}"', "a_assume"))


# ---- 37 / 48: sts:AssumeRole resources go through the one matcher ----

def test_assume_resource_character_class_is_literal_text(tmp_path):  # 37, 42, 44: no fnmatch [ ]
    assert "aws_iam_role.a" not in _anchors(_run(tmp_path, _assume("arn:aws:iam::123456789012:role/ad[m]")))


def test_assume_resource_without_arn_prefix_still_matches(tmp_path):  # 37: unparseable operands were skipped
    assert _anchors(_run(tmp_path, _assume("arn*"))).get("aws_iam_role.a") == "confirmed"


def test_assume_resource_wildcard_in_service_and_type_segments(tmp_path):  # 37
    assert _anchors(_run(tmp_path, _assume("arn:aws:*::123456789012:r?le/adm"))).get("aws_iam_role.a") == "confirmed"


def test_assume_resource_other_partition_is_possible_not_none(tmp_path):  # 48
    got = _anchors(_run(tmp_path, _assume("arn:aws-us-gov:iam::123456789012:*")))
    assert got.get("aws_iam_role.a") == "possible"


def test_assume_resource_other_partition_literal_is_not_certain(tmp_path):  # 48
    got = _anchors(_run(tmp_path, _assume("arn:aws-us-gov:iam::123456789012:role/adm")))
    assert got.get("aws_iam_role.a") == "possible"


# ---- 38: provider mapping per resource ----

def test_module_provider_mapping_decides_the_account(tmp_path):
    root = ('provider "aws" { allowed_account_ids=["111111111111"] }\n'
            'provider "aws" {\n alias="b"\n allowed_account_ids=["222222222222"]\n}\n'
            'module "m" {\n source="./m"\n providers = { aws = aws.b }\n}\n'
            + _role("adm", _trust("arn:aws:iam::222222222222:role/x")) + ESC)
    child = (_role("x", _trust("arn:aws:iam::222222222222:root"))
             + 'resource "aws_iam_role_policy" "x_assume" {\n role = aws_iam_role.x.id\n'
             ' policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource="*"}]})\n}\n')
    tree = tmp_path / "tree"
    (tree / "m").mkdir(parents=True)
    (tree / "main.tf").write_text(root)
    (tree / "m" / "main.tf").write_text(child)
    sync_root(tree, tmp_path / "g.db")
    conn = store.connect(tmp_path / "g.db")
    try:
        got = {f.anchor: f.confidence for f in evaluate(conn).findings if f.rule_id == "ACC001"}
    finally:
        conn.close()
    assert "module.m.aws_iam_role.x" in got


# ---- 39 / 40: managed_policy_arns references and inline_policy blocks ----

PUT = 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PutRolePolicy", Resource="*"}]})'


def _role_with(extra: str) -> str:
    return (ACCT + 'variable "x" {}\n'
            + f'resource "aws_iam_policy" "p" {{\n name = "p"\n policy = {PUT}\n}}\n'
            + f'resource "aws_iam_role" "r" {{\n name = "r"\n {extra}\n'
            ' assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})\n}\n')


def test_managed_policy_arns_reference_to_customer_policy_is_a_grant(tmp_path):  # 39
    r = _run(tmp_path, _role_with('managed_policy_arns = [aws_iam_policy.p.arn]'))
    assert _anchors(r).get("aws_iam_role.r") == "confirmed"


def test_managed_policy_arns_unresolved_entry_is_an_unresolved_grant_and_gap(tmp_path):  # 39
    r = _run(tmp_path, _role_with('managed_policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess", var.x]'))
    assert _anchors(r).get("aws_iam_role.r") == "possible"
    (tmp_path / "again").mkdir()
    g, conn = _graph(tmp_path / "again", _role_with('managed_policy_arns = [var.x]'))
    try:
        recs = access.gap_records(g)
    finally:
        conn.close()
    assert any(rec.resource == "aws_iam_role.r" for rec in recs)


def test_managed_policy_arns_literal_customer_arn_finds_the_policy_in_the_inventory(tmp_path):  # 39 + policy ARN lookup
    tf = _role_with('managed_policy_arns = ["arn:aws:iam::123456789012:policy/p"]')
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.r") == "confirmed"


def test_role_inline_policy_block_is_a_grant(tmp_path):  # 40
    tf = _role_with(f'inline_policy {{\n name = "i"\n policy = {PUT}\n }}')
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.r") == "confirmed"


def test_role_inline_policy_unresolved_is_possible(tmp_path):  # 40
    tf = _role_with('inline_policy {\n name = "i"\n policy = var.x\n }')
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.r") == "possible"


# ---- 41: unresolved path ----

def test_unresolved_path_still_rules_out_a_different_name_but_not_the_path(tmp_path):
    g, conn = _graph(tmp_path, ACCT + 'variable "p" {}\n' + _role("a", _trust(ROOT)).replace('name = "a"', 'name = "a"\n  path = var.p'))
    try:
        ag = access.build_access_graph(g)
    finally:
        conn.close()
    assert [m.identity.id for m in access.arn_to_identity(ag, "arn:aws:iam::123456789012:role/svc/a").matches] == ["aws_iam_role.a"]
    assert access.arn_to_identity(ag, "arn:aws:iam::123456789012:role/svc/b").matches == []


# ---- 42: no subtraction by glob spelling ----

def _s3_chain(a_res: str, b_res: str, action: str = "s3:GetObject") -> str:
    from test_access_acc002 import _chain
    return _chain(f'["{action}"]', f'["{action}"]', b_resource=f'"{b_res}"').replace(
        role_policy("a", f'["{action}"]', '"*"'), role_policy("a", f'["{action}"]', f'"{a_res}"'))


def test_resource_case_is_significant(tmp_path):  # 42: _glob lower-cased both sides and covered the entry
    assert acc2(run2(tmp_path, _s3_chain("arn:aws:s3:::Bucket/*", "arn:aws:s3:::bucket/*")))


def test_a_wider_pattern_spelling_does_not_prove_containment(tmp_path):  # 42
    assert acc2(run2(tmp_path, _s3_chain("arn:aws:s3:::b*/x", "arn:aws:s3:::b*")))


def test_identical_entries_are_still_the_same_reach(tmp_path):
    assert acc2(run2(tmp_path, _s3_chain("arn:aws:s3:::b/*", "arn:aws:s3:::b/*"))) == []


# ---- 43 / 44: credential reads and decrypt ----

SECRET = 'resource "aws_secretsmanager_secret" "db" {\n  name = "prod/db"\n%s}\n'
LAMBDA = '''
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role = aws_iam_role.a.arn
}
'''


def _secret_tf(resource: str, key: str = "", extra: str = "") -> str:
    return (ACCT_ONE + LAMBDA + role_tf("a", '{Service="lambda.amazonaws.com"}') + extra
            + (SECRET % (f"  kms_key_id = {key}\n" if key else ""))
            + role_policy("a", '["secretsmanager:GetSecretValue"]', f'"{resource}"'))


def _hops(tmp_path, tf: str) -> list[str]:
    return [h for f in acc2(run2(tmp_path, tf)) for h in f.to_dict()["access"]["credential_hops"]]


def test_secret_read_by_whole_arn_pattern_with_five_colons(tmp_path):  # 44
    assert _hops(tmp_path, _secret_tf("arn:aws:secretsmanager:*:*:*")) == ["aws_secretsmanager_secret.db"]


def test_secret_name_pattern_is_not_a_character_class(tmp_path):  # 44
    assert _hops(tmp_path, _secret_tf("arn:aws:secretsmanager:*:*:secret:prod/d[b]-*")) == []


def test_secret_name_with_six_character_suffix(tmp_path):  # 44
    assert _hops(tmp_path, _secret_tf("arn:aws:secretsmanager:*:*:secret:prod/db-??????")) == ["aws_secretsmanager_secret.db"]


def test_kms_decrypt_on_a_specific_key_arn_is_possible_not_none(tmp_path):  # 43
    tf = (_secret_tf("*", "aws_kms_key.k.arn", 'resource "aws_kms_key" "k" {\n  description = "k"\n}\n')
          + role_policy("a", '["kms:Decrypt"]', '"arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"', "dec"))
    [f] = acc2(run2(Path(tmp_path), tf))
    assert f.to_dict()["access"]["credential_hops"] == ["aws_secretsmanager_secret.db"]
    assert f.confidence == "possible"


# ---- 45: reach keeps resolved operands and the unresolved remainder ----

def test_reach_entries_keep_the_unresolved_remainder_next_to_literals(tmp_path):
    tf = (ACCT + _role("b", _trust(ROOT)) + 'resource "aws_s3_bucket" "bk" {\n  bucket = "bk"\n}\n'
          + '''
resource "aws_iam_role_policy" "b_p" {
  role = aws_iam_role.b.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource=[aws_s3_bucket.bk.arn, "arn:aws:s3:::other/*"]}]})
}
''')
    g, conn = _graph(tmp_path, tf)
    try:
        ag = access.build_access_graph(g)
        ents = access.identity_reach(g, ag, "aws_iam_role.b").resources
    finally:
        conn.close()
    assert {e.resource for e in ents} == {"arn:aws:s3:::other/*", "?"} and all(e.possible for e in ents)


def test_reach_entries_keep_references_and_strings_together():
    stmt = iam.Statement("Allow", ["s3:GetObject"], [], ["arn:aws:s3:::other/*"], [], {}, "m.tf", 1,
                         resolved_nodes=["aws_s3_bucket.bk"], resources_unknown=True)
    ag = access.AccessGraph(grants={"r": [access.Grant(stmt, "p", "m.tf", 1, "p")]})
    got = {(e.resource, e.is_ref) for e in access._entries(ag, "r")}  # pyright: ignore[reportPrivateUsage]
    assert got == {("aws_s3_bucket.bk", True), ("arn:aws:s3:::other/*", False), ("?", False)}


# ---- 46: settle command for a bucket policy names the owner ----

def test_bucket_settle_command_pins_the_expected_owner():
    cmd = access.gap_cmd(access.GapQuestion.RESOURCE_POLICY_UNRESOLVED, "my-bucket", "bucket", "123456789012")
    assert cmd == ("aws", "s3api", "get-bucket-policy", "--bucket", "my-bucket", "--expected-bucket-owner", "123456789012")


def test_bucket_settle_command_without_known_owner_is_omitted():
    assert access.gap_cmd(access.GapQuestion.RESOURCE_POLICY_UNRESOLVED, "my-bucket", "bucket") is None
    assert access.gap_cmd(access.GapQuestion.RESOURCE_POLICY_UNRESOLVED, "my-bucket", "bucket", "12345") is None
    assert access.gap_cmd(access.GapQuestion.RESOURCE_POLICY_UNRESOLVED, "my-bucket", "bucket", "1234567890123 --x") is None


def test_unresolved_bucket_policy_gap_carries_the_account_and_says_when_owner_unknown(tmp_path):
    body = ('resource "aws_s3_bucket" "b" { bucket = "data-bkt" }\n'
            'resource "aws_s3_bucket_policy" "p" {\n  bucket = aws_s3_bucket.b.id\n  policy = var.pol\n}\nvariable "pol" {}\n')
    g, conn = _graph(tmp_path, ACCT + body)
    try:
        [rec] = [r for r in access.gap_records(g) if r.question is access.GapQuestion.RESOURCE_POLICY_UNRESOLVED]
    finally:
        conn.close()
    assert rec.settle_cmd and rec.settle_cmd[-2:] == ("--expected-bucket-owner", "123456789012")
    (tmp_path / "x").mkdir()
    g, conn = _graph(tmp_path / "x", body)
    try:
        [rec] = [r for r in access.gap_records(g) if r.question is access.GapQuestion.RESOURCE_POLICY_UNRESOLVED]
    finally:
        conn.close()
    assert rec.settle_cmd is None and "owner" in rec.evidence_needed


# ---- 47: interpolated trust principal with no inventory match ----

def test_interpolated_trust_principal_without_a_match_is_a_possible_symbolic_source(tmp_path):
    tf = (ACCT + 'variable "who" {}\n' + _role("a", _trust(ROOT)) + _policy("a", '["sts:AssumeRole"]', '"*"', "a_assume")
          + _role("adm", _trust("arn:aws:iam::123456789012:role/${var.who}-gone")) + ESC)
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.a") == "possible"


# ---- resource policies keep their statement ----

def test_resource_policy_not_resource_is_kept(tmp_path):
    from test_access_acc002 import _chain
    tf = (_chain('["s3:GetObject"]', '["s3:GetObject"]') + 'resource "aws_s3_bucket" "other" {\n  bucket = "other"\n}\n'
          + '''
resource "aws_s3_bucket_policy" "bp" {
  bucket = aws_s3_bucket.other.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/b"}, Action="s3:DeleteObject", NotResource="arn:aws:s3:::other/private/*"}]})
}
''')
    [f] = acc2(run2(tmp_path, tf))
    adds = [a for a in f.to_dict()["access"]["adds"] if a["resource"] == "aws_s3_bucket.other"]
    assert adds and all(a["possible"] for a in adds)


def test_resource_policy_deny_is_kept_and_downgrades_an_overlapping_allow(tmp_path):
    tf = (ACCT + _role("b", _trust(ROOT)) + _policy("b", '["iam:PutRolePolicy"]')
          + '''
resource "aws_kms_key" "k" {
  description = "k"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Deny", Principal={AWS="arn:aws:iam::123456789012:role/b"}, Action="iam:PutRolePolicy", Resource="*"}]})
}
''')
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.b") == "possible"


# ---- one matcher: nothing else expands a wildcard ----

def test_no_fnmatch_outside_the_matcher():
    src = Path(access.__file__).parent
    offenders = [p.name for p in src.rglob("*.py") if re.search(r"\bfnmatch\b", p.read_text())
                 and p.name not in {"coverage.py", "audit.py"}]  # stack-path and resource-type globs, not IAM
    assert offenders == []


# ---- guards pinned for mutation checks ----

def test_resource_policy_with_another_resource_does_not_apply(tmp_path):
    from test_access_acc002 import _chain
    tf = (_chain('["s3:GetObject"]', '["s3:GetObject"]') + 'resource "aws_s3_bucket" "other" {\n  bucket = "other"\n}\n'
          + '''
resource "aws_s3_bucket_policy" "bp" {
  bucket = aws_s3_bucket.other.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/b"}, Action="s3:DeleteObject", Resource="arn:aws:s3:::zzz/*"}]})
}
''')
    assert acc2(run2(tmp_path, tf)) == []


def test_resource_policy_all_actions_on_star_is_not_an_escalation_proof(tmp_path):
    tf = (ACCT + _role("b", _trust(ROOT))
          + '''
resource "aws_kms_key" "k" {
  description = "k"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::123456789012:role/b"}, Action="*", Resource="*"}]})
}
''')
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.b") == "possible"


def test_resource_policy_statement_never_acts_as_an_assume_role_grant(tmp_path):
    tf = (ACCT + _role("b", _trust(ROOT)) + _role("adm", _trust(ROOT)) + ESC
          + '''
resource "aws_kms_key" "k" {
  description = "k"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::123456789012:role/b"}, Action="sts:AssumeRole", Resource="*"}]})
}
''')
    assert "aws_iam_role.b" not in _anchors(_run(tmp_path, tf))


def test_customer_policy_arn_with_interpolated_account_is_a_possible_grant(tmp_path):
    tf = _role_with('managed_policy_arns = ["arn:aws:iam::${var.x}:policy/p"]')
    assert _anchors(_run(tmp_path, tf)).get("aws_iam_role.r") == "possible"


def test_escalation_possible_on_the_source_side_still_counts_as_an_add(tmp_path):
    from test_access_acc002 import _chain
    tf = (_chain('["s3:GetObject"]', '["iam:PutRolePolicy"]') + 'variable "pol" {}\n'
          + 'resource "aws_iam_role_policy" "a_unknown" {\n  role = aws_iam_role.a.id\n  policy = var.pol\n}\n')
    [f] = acc2(run2(tmp_path, tf))
    esc = [a for a in f.to_dict()["access"]["adds"] if a["tier"] == "escalation"]
    assert esc and all(a["possible"] for a in esc)


def test_unknown_account_never_certain_for_a_named_arn(tmp_path):
    tf = _role("a") + _role("b", '{AWS="arn:aws:iam::111122223333:role/a"}') + _policy("b", '["iam:AttachRolePolicy"]')
    got = _anchors(_run(tmp_path, tf))
    assert got["aws_iam_role.a"] == "possible" and got["aws_iam_role.b"] == "confirmed"


def test_managed_policy_table_is_keyed_by_partition_and_exact_arn():
    ok = access.policy_statements_for_arn("arn:aws:iam::aws:policy/ReadOnlyAccess")
    assert ok.gap == "" and ok.statements
    for arn in ("arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::aws:policy/Read*", "arn:aws:iam::${var.a}:policy/ReadOnlyAccess",
                "arn:aws:iam::123456789012:policy/ReadOnlyAccess", "arn:aws:iam::aws:role/ReadOnlyAccess"):
        assert access.policy_statements_for_arn(arn).gap, arn


def test_several_candidate_policy_arns_are_possible(tmp_path):
    tf = ('variable "f" {}\nresource "aws_iam_role" "r" {\n name = "r"\n'
          ' managed_policy_arns = [var.f ? "arn:aws:iam::aws:policy/ReadOnlyAccess" : "arn:aws:iam::aws:policy/SecurityAudit"]\n}\n')
    g, conn = _graph(tmp_path, tf)
    try:
        grants = access.build_access_graph(g).grants["aws_iam_role.r"]
    finally:
        conn.close()
    assert grants and all(x.statement.possible for x in grants)


def test_a_resource_policy_grant_is_not_a_credential_read_of_another_resource(tmp_path):
    tf = (_secret_tf("arn:aws:secretsmanager:*:*:secret:staging/*") + 'resource "aws_s3_bucket" "other" {\n  bucket = "other"\n}\n'
          + '''
resource "aws_s3_bucket_policy" "bp" {
  bucket = aws_s3_bucket.other.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/a"}, Action="secretsmanager:GetSecretValue", Resource="arn:aws:s3:::other/*"}]})
}
''')
    assert _hops(tmp_path, tf) == []
