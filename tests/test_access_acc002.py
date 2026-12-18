"""ACC002 (workload can obtain credentials with broader access), through the exposure entry point and the CLI."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from infragraph_slicer import access, store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.tf_extractor import sync_root

ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'
B_ARN = "arn:aws:iam::111122223333:role/b"


def _sync(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "tree"
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _run(tmp_path: Path, tf: str, extra: dict[str, str] | None = None) -> ExposureResult:
    db = _sync(tmp_path, {"main.tf": tf, **(extra or {})})
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _acc2(result: ExposureResult) -> list[Any]:
    return [f for f in result.findings if f.rule_id == "ACC002"]


def _role(name: str, trust: str = "") -> str:
    trust = trust or '{Service="ec2.amazonaws.com"}'
    return f'''
resource "aws_iam_role" "{name}" {{
  name = "{name}"
  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={trust}, Action="sts:AssumeRole"}}]}})
}}
'''


def _policy(role: str, actions: str, resource: str = '"*"', label: str = "") -> str:
    return f'''
resource "aws_iam_role_policy" "{label or role}_p" {{
  role = aws_iam_role.{role}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action={actions}, Resource={resource}}}]}})
}}
'''


EC2_A = '''
resource "aws_iam_instance_profile" "ip" {
  role = aws_iam_role.a.name
}
resource "aws_instance" "web" {
  iam_instance_profile = aws_iam_instance_profile.ip.name
}
'''
LAMBDA_A = '''
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role = aws_iam_role.a.arn
}
'''
B_TRUST = '{AWS="arn:aws:iam::111122223333:role/a"}'


def _chain(a_actions: str, b_actions: str, workload: str = EC2_A, b_resource: str = '"*"') -> str:
    return (ACCT + workload + _role("a") + _role("b", B_TRUST)
            + _policy("a", a_actions, '"*"') + _policy("a", '["sts:AssumeRole"]', f'"{B_ARN}"', "a_assume")
            + _policy("b", b_actions, b_resource))


def test_ec2_role_assuming_broader_role_is_acc002(tmp_path):
    [f] = _acc2(_run(tmp_path, _chain('["s3:GetObject"]', '["iam:PutRolePolicy","s3:*"]')))
    assert f.anchor == "aws_instance.web" and f.severity == "high"
    assert f.title == "Workload can reach identities with escalation, credential or cross-account capability"
    assert f.confidence == "confirmed" and f.to_dict()["access"]["label"] == "broader"
    hops = " | ".join(h.why for h in f.path)
    assert "aws_iam_role.a" in hops and "aws_iam_role.b" in hops and "ESC-PUT-POLICY" in hops
    assert f.path[-1].file == "main.tf" and f.path[-1].line > 0
    assert f.to_dict()["access"]["target"] == "aws_iam_role.b"


def test_target_with_nothing_that_matters_is_not_acc002(tmp_path):
    assert _acc2(_run(tmp_path, _chain('["s3:GetObject"]', '["s3:GetObject"]'))) == []
    assert _acc2(_run(tmp_path, _chain('["s3:*"]', '["s3:GetObject"]'))) == []


def test_escalation_hit_ranks_before_plain_adds(tmp_path):
    tf = _chain('["s3:GetObject"]', '["iam:PutRolePolicy","s3:*"]')
    [f] = _acc2(_run(tmp_path, tf))
    acc = f.to_dict()["access"]
    assert acc["capabilities"][0]["tier"] == "escalation" and "ESC-PUT-POLICY" in acc["capabilities"][0]["what"]
    assert acc["rank_key"].startswith("0|")


def test_lambda_secret_read_lists_credential_hop(tmp_path):
    tf = (ACCT + LAMBDA_A + _role("a", '{Service="lambda.amazonaws.com"}')
          + 'resource "aws_secretsmanager_secret" "db" {\n  name = "prod/db"\n}\n'
          + _policy("a", '["secretsmanager:GetSecretValue"]', '"*"'))
    [f] = _acc2(_run(tmp_path, tf))
    assert f.anchor == "aws_lambda_function.fn" and f.confidence == "possible"
    assert any("can obtain stored credentials in aws_secretsmanager_secret.db" in h.why for h in f.path)
    assert f.to_dict()["access"]["credential_hops"] == ["aws_secretsmanager_secret.db"]


def test_ssm_parameter_read_is_credential_hop(tmp_path):
    tf = (ACCT + LAMBDA_A + _role("a", '{Service="lambda.amazonaws.com"}')
          + 'resource "aws_ssm_parameter" "p" {\n  name = "/prod/key"\n  type = "SecureString"\n  value = "x"\n}\n'
          + _policy("a", '["ssm:GetParameter"]', '"arn:aws:ssm:us-east-1:111122223333:parameter/prod/*"'))
    [f] = _acc2(_run(tmp_path, tf))
    assert f.to_dict()["access"]["credential_hops"] == ["aws_ssm_parameter.p"]


def test_secret_scoped_to_other_name_is_no_hop(tmp_path):
    tf = (ACCT + LAMBDA_A + _role("a", '{Service="lambda.amazonaws.com"}')
          + 'resource "aws_secretsmanager_secret" "db" {\n  name = "prod/db"\n}\n'
          + _policy("a", '["secretsmanager:GetSecretValue"]',
                    '"arn:aws:secretsmanager:us-east-1:111122223333:secret:staging/*"'))
    assert _acc2(_run(tmp_path, tf)) == []


def test_cmk_secret_needs_decrypt_on_the_key(tmp_path):
    base = (ACCT + LAMBDA_A + _role("a", '{Service="lambda.amazonaws.com"}')
            + 'resource "aws_kms_key" "k" {\n  description = "k"\n}\n'
            + 'resource "aws_secretsmanager_secret" "db" {\n  name = "prod/db"\n  kms_key_id = aws_kms_key.k.arn\n}\n'
            + _policy("a", '["secretsmanager:GetSecretValue"]', '"*"'))
    assert _acc2(_run(tmp_path, base)) == []
    tmp2 = tmp_path / "two"
    tmp2.mkdir()
    withdec = base + _policy("a", '["kms:Decrypt"]', '"*"', "a_dec")
    [f] = _acc2(_run(tmp2, withdec))
    assert f.to_dict()["access"]["credential_hops"] == ["aws_secretsmanager_secret.db"]


def test_unresolved_target_policy_is_possible_not_dropped(tmp_path):
    tf = (ACCT + EC2_A + 'variable "pol" {}\n' + _role("a") + _role("b", B_TRUST)
          + _policy("a", '["s3:GetObject"]') + _policy("a", '["sts:AssumeRole"]', f'"{B_ARN}"', "a_assume")
          + '''
resource "aws_iam_role_policy" "b_p" {
  role = aws_iam_role.b.id
  policy = var.pol
}
''')
    [f] = _acc2(_run(tmp_path, tf))
    assert f.confidence == "possible" and f.anchor == "aws_instance.web"


def _entries(tmp_path, tf, ident):
    from infragraph_slicer.exposure import _Graph

    conn = store.connect(_sync(tmp_path, {"main.tf": tf}))
    try:
        g = _Graph(conn)
        return access.identity_reach(g, access.build_access_graph(g), ident).resources
    finally:
        conn.close()


def test_bucket_policy_grant_to_target_counts(tmp_path):
    tf = (_chain('["s3:GetObject"]', '["s3:GetObject"]', b_resource='"arn:aws:s3:::mine/*"')
          + 'resource "aws_s3_bucket" "other" {\n  bucket = "other"\n}\n'
          + '''
resource "aws_s3_bucket_policy" "bp" {
  bucket = aws_s3_bucket.other.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/b"}, Action="s3:DeleteObject", Resource="arn:aws:s3:::other/*"}]})
}
''')
    ents = _entries(tmp_path, tf, "aws_iam_role.b")
    assert any(e.resource == "aws_s3_bucket.other" and e.action == "s3:DeleteObject" and not e.possible for e in ents)


def test_kms_key_policy_grant_to_target_counts(tmp_path):
    tf = (_chain('["s3:GetObject"]', '["s3:GetObject"]')
          + '''
resource "aws_kms_key" "k" {
  description = "k"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/b"}, Action="kms:Decrypt", Resource="*"}]})
}
''')
    assert any(e.resource == "aws_kms_key.k" for e in _entries(tmp_path, tf, "aws_iam_role.b"))


def test_unresolved_bucket_policy_principal_is_possible_grant(tmp_path):
    tf = (_chain('["s3:GetObject"]', '["s3:GetObject"]')
          + 'variable "acct" {}\nresource "aws_s3_bucket" "other" {\n  bucket = "other"\n}\n'
          + '''
resource "aws_s3_bucket_policy" "bp" {
  bucket = aws_s3_bucket.other.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::${var.acct}:role/b"}, Action="s3:DeleteObject", Resource="arn:aws:s3:::other/*"}]})
}
''')
    ents = [e for e in _entries(tmp_path, tf, "aws_iam_role.b") if e.resource == "aws_s3_bucket.other"]
    assert ents and all(e.possible for e in ents)


def _two_account_files(b_actions: str) -> dict[str, str]:
    root = (ACCT + EC2_A + _role("a") + _policy("a", '["s3:GetObject"]')
            + _policy("a", '["sts:AssumeRole"]', '"arn:aws:iam::999988887777:role/b"', "a_assume")
            + 'module "bm" {\n  source = "./bm"\n}\n')
    child = ('provider "aws" {\n  allowed_account_ids = ["999988887777"]\n}\n'
             + _role("b", '{AWS="arn:aws:iam::111122223333:role/a"}') + _policy("b", b_actions))
    return {"main.tf": root, "bm/main.tf": child}


def test_cross_account_target_is_ranked_as_account_crossing(tmp_path):
    db = _sync(tmp_path, _two_account_files('["s3:PutObject"]'))
    conn = store.connect(db)
    try:
        r = evaluate(conn)
    finally:
        conn.close()
    [f] = _acc2(r)
    acc = f.to_dict()["access"]
    assert acc["target_account"] == "999988887777"
    assert acc["rank_key"].startswith("2|") and acc["capabilities"][0]["tier"] == "account"


def _cli_json(db: Path, *extra: str, capsys: Any) -> list[dict[str, Any]]:
    main(["exposure", "--db", str(db), "--format", "json", *extra])
    out = capsys.readouterr().out
    return json.loads(out)["findings"] if out.lstrip().startswith("{") else json.loads(out)


def test_prod_flag_never_drops_findings_from_json(tmp_path, capsys):
    files = _two_account_files('["iam:PutRolePolicy"]')
    db = _sync(tmp_path, files)
    everything = _cli_json(db, capsys=capsys)
    assert {f["rule_id"] for f in everything} >= {"ACC001", "ACC002"}
    for extra in (("--prod", "111122223333"), ("--prod", "111122223333", "--prod", "999988887777"), ("--nonprod",)):
        kept = _cli_json(db, *extra, capsys=capsys)
        assert [f["id"] for f in kept] == [f["id"] for f in everything]
    # the account list tags: an ACC002 whose target account is not named is nonprod, a named one is prod
    tagged = {f["scope"] for f in _cli_json(db, "--prod", "111122223333", capsys=capsys) if f["rule_id"] == "ACC002"}
    assert tagged == {"nonprod"}
    tagged = {f["scope"] for f in _cli_json(db, "--prod", "111122223333", "--prod", "999988887777", capsys=capsys)
              if f["rule_id"] == "ACC002"}
    assert tagged == {"prod"}


def test_prod_markdown_says_how_many_findings_it_hid(tmp_path, capsys):
    db = _sync(tmp_path, _two_account_files('["iam:PutRolePolicy"]'))
    main(["exposure", "--db", str(db), "--format", "json"])
    assert "omitted" not in json.loads(capsys.readouterr().out)["coverage"]
    main(["exposure", "--db", str(db), "--format", "json", "--prod", "111122223333"])
    hidden = len([f for f in json.loads(capsys.readouterr().out)["findings"] if f["scope"] == "nonprod"])
    assert hidden > 0
    main(["exposure", "--db", str(db), "--format", "markdown", "--prod", "111122223333"])
    assert f"{hidden} finding(s) tagged nonprod hidden by --prod" in capsys.readouterr().out


def test_rank_tiers_are_ordered_and_stable():
    assert access.rank_tier("escalation") < access.rank_tier("sensitive") < access.rank_tier("account") < access.rank_tier("other")
    caps = [access.Capability("other", "s3:x on *", "*"), access.Capability("escalation", "ESC-1", "r"),
            access.Capability("account", "cross", "r"), access.Capability("sensitive", "db", "n")]
    assert [a.tier for a in access.rank_caps(caps)] == ["escalation", "sensitive", "account", "other"]


def test_entry_status_subtracts_only_what_is_proven():
    a = [access.Entry("*", "s3:*", False)]
    assert access.entry_status(access.Entry("arn:aws:s3:::b/*", "s3:GetObject", False), a) == "covered"
    assert access.entry_status(access.Entry("*", "iam:PutRolePolicy", False), a) == "lacks"
    assert access.entry_status(access.Entry("*", "s3:GetObject", True), [access.Entry("x", "s3:GetObject", False)]) == "unknown"
    # a wider spelling is not proof of containment: only a trailing `*`, `*` itself or a wildcard-free entry is
    assert access.entry_status(access.Entry("arn:aws:s3:::*/x", "s3:GetObject", False), [access.Entry("*/x", "s3:*", False)]) == "unknown"
    assert access.entry_status(access.Entry("arn:aws:s3:::b*", "s3:GetObject", False), [access.Entry("arn:aws:s3:::b*/x", "s3:*", False)]) == "lacks"
    assert access.entry_status(access.Entry("arn:aws:s3:::b/*", "s3:Get*", False), [access.Entry("arn:aws:s3:::b/*", "s3:*", False)]) == "covered"
    assert access.entry_status(access.Entry("arn:aws:s3:::b/x", "s3:GetObject", False), [access.Entry("arn:aws:s3:::B/*", "s3:*", False)]) == "lacks"


def test_unresolved_source_side_does_not_make_a_resolved_empty_target_a_finding(tmp_path):
    tf = (_chain('["s3:GetObject"]', '["s3:GetObject"]') + 'variable "pol" {}\n'
          + '''
resource "aws_iam_role_policy" "a_unknown" {
  role = aws_iam_role.a.id
  policy = var.pol
}
''')
    assert _acc2(_run(tmp_path, tf)) == []  # b has nothing that matters, whatever a may hold


def test_same_escalation_on_both_sides_is_not_subtracted(tmp_path):
    [f] = _acc2(_run(tmp_path, _chain('["iam:PutRolePolicy"]', '["iam:PutRolePolicy"]')))
    assert f.to_dict()["access"]["label"] == "reachable (possibly broader)"


def test_bucket_policy_deny_does_not_grant(tmp_path):
    tf = (_chain('["s3:GetObject"]', '["s3:GetObject"]')
          + 'resource "aws_s3_bucket" "other" {\n  bucket = "other"\n}\n'
          + '''
resource "aws_s3_bucket_policy" "bp" {
  bucket = aws_s3_bucket.other.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Deny", Principal={AWS="arn:aws:iam::111122223333:role/b"}, Action="s3:DeleteObject", Resource="arn:aws:s3:::other/*"}]})
}
''')
    assert _acc2(_run(tmp_path, tf)) == []


def test_possible_entry_never_covers():
    cover = [access.Entry("*", "*", True)]
    assert access.entry_status(access.Entry("*", "s3:GetObject", False), cover) == "unknown"


def test_acc002_simulate_cmd_names_target_and_valid_actions_only(tmp_path):
    fs = _acc2(_run(tmp_path, _chain('["s3:GetObject"]', '["iam:PutRolePolicy","s3:*"]')))
    assert fs
    for f in fs:
        cmd = f.to_dict()["access"]["simulate_cmd"]
        assert "iam:PutRolePolicy" in cmd
        if cmd:
            assert cmd[:5] == ["aws", "iam", "simulate-principal-policy", "--policy-source-arn", B_ARN]
            assert cmd[-2:] == ["--resource-arns", "*"] and "?" not in cmd
