"""Every possible finding carries a settle path: a fixed read-only command, a fixed input, or an explicit none."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from infragraph_slicer import settle, store, unresolved
from infragraph_slicer.exposure import Finding, Hop, evaluate
from infragraph_slicer.exposure_view import render_compact
from infragraph_slicer.tf_extractor import sync_root

FIX = Path(__file__).parent / "incidents"
CORPUS = Path(os.environ.get("INFRAGRAPH_CORPUS_DB") or "/nonexistent/infragraph-corpus.sqlite")  # set INFRAGRAPH_CORPUS_DB to run the corpus check

TRUST_TF = '''
variable "partner" {}
resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role_policy" "app_assume" {
  name = "assume"
  role = aws_iam_role.app.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::111111111111:role/admin-role" }] })
}
resource "aws_iam_role" "admin" {
  name = "admin-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { AWS = var.partner }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = aws_iam_role.app.arn
  handler       = "x.y"
  runtime       = "python3.12"
}
'''


def _mk(reason: str, **kw) -> Finding:
    return Finding("EXP001", "high", "t", "aws_x.y", [Hop("a", "f.tf", 1, "w")], "r", confidence="possible", possible_reason=reason, **kw)


def _settled(reason: str) -> list[settle.Step]:
    f = _mk(reason)
    settle.complete(f)
    return f.settle


def test_every_vocabulary_phrase_gets_a_step_not_the_fallback():
    items = [
        unresolved.Unresolved(unresolved.VAR_NO_VALUE, "var.x"),
        unresolved.Unresolved(unresolved.MODULE_OUTPUT, "module.m.out"),
        unresolved.Unresolved(unresolved.DATA_SOURCE, "data.aws_iam_role.r"),
        unresolved.Unresolved(unresolved.KNOWN_AFTER_APPLY, "aws_s3_bucket.b.arn"),
        unresolved.Unresolved(unresolved.FUNCTION, "uuid(...)"),
        unresolved.Unresolved(unresolved.ITERATION_KEY, "each.key"),
        unresolved.Unresolved(unresolved.MALFORMED_POLICY, "{'a': '*'}"),
        unresolved.Unresolved(unresolved.ACCOUNT_UNRESOLVED, "data.aws_caller_identity.current.account_id"),
        unresolved.Unresolved(unresolved.EXPRESSION, "local.z"),
        *[unresolved.Unresolved(unresolved.TG_PREFIX + form, "var.aws_account_id") for form in unresolved.TG_FORMS],
    ]
    for item in items:
        steps = _settled(unresolved.phrase(item))
        assert steps, item
        assert all(s.on != settle.FALLBACK_ON for s in steps), (item, steps)


def test_templates_per_kind():
    # values that live in a stack's state are inputs, never a terraform command (test_settle_no_repo_tooling.py)
    s = _settled("module.m.out is unresolved (module output not resolved)")
    assert s[0].kind == settle.INPUT and not s[0].cmd and "module.m" in s[0].text
    s = _settled("aws_s3_bucket.b.arn is known after apply")
    assert s[0].kind == settle.INPUT and not s[0].cmd and "read aws_s3_bucket.b " in s[0].text
    s = _settled("data.aws_iam_role.r is a data source (read at plan time)")
    assert s[0].kind == settle.INPUT and "read data.aws_iam_role.r " in s[0].text
    s = _settled("data.aws_caller_identity.current.account_id is unresolved (account not decided)")
    assert s[0].cmd == settle.GET_CALLER
    s = _settled("prefix list pl-12345678 is not resolved in this stack")
    assert s[0].cmd == ("aws", "ec2", "get-managed-prefix-list-entries", "--prefix-list-id", "pl-12345678")


def test_terragrunt_forms_say_what_to_pass():
    get_env = _settled(unresolved.phrase(unresolved.Unresolved("tg-input:get_env", "var.aws_account_id")))[0]
    assert get_env.kind == settle.INPUT and "--tg-env NAME=VALUE" in get_env.text
    acct = _settled(unresolved.phrase(unresolved.Unresolved("tg-input:get_aws_account_id", "var.aws_account_id")))[0]
    assert acct.kind == settle.INPUT and "--tg-env" in acct.text and "get_aws_account_id()" in acct.text
    inc = _settled(unresolved.phrase(unresolved.Unresolved("tg-input:missing-include", "var.aws_account_id")))[0]
    assert inc.kind == settle.INPUT and "include" in inc.text


def test_var_without_value_says_there_is_no_command_and_why():
    [step] = _settled("var.cidrs has no value (no default; no caller or input passes it)")
    assert step.kind == settle.NONE and step.render().startswith(settle.NO_PREFIX) and "outside the code" in step.text


@pytest.mark.parametrize("bad", ["aws_s3_bucket.b; id", "aws_s3_bucket.$(id)", "--help.x", "aws_s3_bucket.b c"])
def test_hostile_addresses_never_reach_a_command(bad):
    step = settle.state_step("x", bad)
    assert step.kind == settle.NONE and not step.cmd


@pytest.mark.parametrize("bad", ["-x", "a b", "$(id)", "a;b", "", "x" * 65, "--role-name"])
def test_trust_step_refuses_odd_role_names(bad):
    step = settle.trust_step(bad, "aws_iam_role.r")
    assert step.kind == settle.NONE and not step.cmd
    assert settle.trust_step(None, "aws_iam_role.r").kind == settle.NONE


def test_trust_step_is_the_trust_document_read():
    step = settle.trust_step("admin-role", "aws_iam_role.admin")
    assert step.cmd == ("aws", "iam", "get-role", "--role-name", "admin-role", "--query", "Role.AssumeRolePolicyDocument")


def test_unrecognised_reason_is_an_explicit_none_that_is_countable():
    [step] = _settled("a brand new kind of doubt")
    assert step.kind == settle.NONE and step.on == settle.FALLBACK_ON and "a brand new kind of doubt" in step.text


def test_confirmed_finding_has_no_settle_and_to_dict_carries_it_only_when_possible():
    f = Finding("EXP001", "high", "t", "a", [Hop("a", "f.tf", 1, "w")], "r")
    settle.complete(f)
    assert f.settle == [] and "settle" not in f.to_dict()
    p = _mk("var.x has no value (no default; no caller or input passes it)")
    settle.complete(p)
    assert p.to_dict()["settle"][0]["kind"] == settle.NONE


def test_group_line_prefers_a_command_over_none_and_never_blank():
    cmd = _mk("aws_s3_bucket.b.arn is known after apply")
    none = _mk("var.x has no value (no default; no caller or input passes it)")
    for f in (cmd, none):
        settle.complete(f)
    assert "read aws_s3_bucket.b from a state or plan JSON you trust" in settle.group_line([none, cmd])
    line = settle.group_line([none])
    assert line.startswith("settle: " + settle.NO_PREFIX)
    assert settle.group_line([Finding("EXP001", "high", "t", "a", [], "r")]) == ""


def test_group_line_uses_the_gap_command_when_no_step_has_one():
    f = _mk("var.x has no value (no default; no caller or input passes it)")
    settle.complete(f)
    f.access = {"gaps": [{"settle_cmd": ["aws", "iam", "list-attached-role-policies", "--role-name", "r"]}]}
    assert "list-attached-role-policies" in settle.group_line([f])


def test_trust_not_proven_settles_with_the_trust_document_of_the_role(tmp_path):
    (tmp_path / "tf").mkdir()
    (tmp_path / "tf" / "main.tf").write_text(TRUST_TF)
    db = tmp_path / "t.db"
    sync_root(tmp_path / "tf", db)
    conn = store.connect(db)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    trust = [f for f in result.findings if f.confidence == "possible" and f.possible_reason.startswith("trust not proven")]
    assert trust and {f.rule_id for f in trust} >= {"ACC001", "ACC002"}
    want = ("aws", "iam", "get-role", "--role-name", "admin-role", "--query", "Role.AssumeRolePolicyDocument")
    assert all(f.settle[0].cmd == want for f in trust)
    text = render_compact(result)
    assert "get-role --role-name admin-role --query Role.AssumeRolePolicyDocument" in text
    for f in result.findings:
        if f.confidence == "possible":
            assert f.settle and all(s.on != settle.FALLBACK_ON for s in f.settle), (f.rule_id, f.possible_reason)


def test_replay_corpus_possible_findings_all_have_a_recognised_settle_path():
    seen = 0
    for case in sorted(FIX.iterdir()):
        tf = case / "tf"
        if not tf.is_dir():
            continue
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "g.db"
            sync_root(tf, db)
            conn = store.connect(db)
            try:
                found = evaluate(conn).findings
            finally:
                conn.close()
        for f in found:
            if f.confidence == "possible":
                seen += 1
                assert f.settle and all(s.on != settle.FALLBACK_ON for s in f.settle), (case.name, f.rule_id, f.possible_reason)
    assert seen


@pytest.mark.skipif(not CORPUS.exists(), reason="fmt corpus db not present")
def test_corpus_every_possible_group_has_a_settle_line():
    conn = store.connect(CORPUS)
    try:
        result = evaluate(conn)
    finally:
        conn.close()
    possible = [f for f in result.findings if f.confidence == "possible"]
    assert possible and all(f.settle and all(s.on != settle.FALLBACK_ON for s in f.settle) for f in possible)
    md = render_compact(result)
    section = md.split("## Possible")[1].split("\n## ")[0]
    lines = [ln for ln in section.splitlines() if ln.startswith("- ")]
    assert lines and all("settle: " in ln for ln in lines)


def test_a_way_to_settle_is_listed_before_a_statement_that_there_is_none():
    steps = _settled("service principal without aws:SourceArn/aws:SourceAccount scoping; aws_s3_bucket.b.arn is known after apply")
    assert [s.kind for s in steps] == [settle.INPUT, settle.NONE]


SIM = ("aws", "iam", "simulate-principal-policy", "--policy-source-arn", "arn:aws:iam::111122223333:role/r",
       "--action-names", "iam:PutRolePolicy", "--resource-arns", "*")


def _scoped(keys):
    f = _mk("condition or scope not proven")
    f.access = {"simulate_cmd": list(SIM), "condition_keys": list(keys)}
    settle.complete(f)
    return f.settle[0]


def test_simulate_line_adds_a_context_entry_per_condition_key():
    step = _scoped(["aws:sourceip", "aws:PrincipalTag/team"])
    assert step.cmd[:len(SIM)] == SIM
    tail = step.cmd[len(SIM):]
    assert tail[0] == "--context-entries" and len(tail) == 3
    assert tail[1] == "ContextKeyName=aws:sourceip,ContextKeyValues=VALUE,ContextKeyType=ip"
    assert tail[2] == "ContextKeyName=aws:PrincipalTag/team,ContextKeyValues=VALUE,ContextKeyType=string"
    assert not any(ch in " ".join(step.cmd) for ch in "<>|&;$")  # pasteable: no shell metacharacter
    assert "implicitDeny" in step.text and "MissingContextValues" in step.text and "unresolved" in step.text
    assert "settle-simulate" in step.text


def test_simulate_line_without_condition_keys_is_unchanged():
    step = _scoped([])
    assert step.cmd == SIM and "--context-entries" not in step.cmd


def test_hostile_condition_key_never_reaches_the_command():
    step = _scoped(["aws:sourceip", "x; rm -rf /", "$(id)", "-evil"])
    assert not any("rm" in a or "$(" in a for a in step.cmd)
    assert sum(a.startswith("ContextKeyName=") for a in step.cmd) == 1
    assert "not a plain condition key" in step.text


def test_acc001_through_a_conditioned_grant_carries_the_condition_keys(tmp_path):
    tf = ('provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'
          'resource "aws_iam_role" "a" {\n  name = "svc-a"\n  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", '
          'Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})\n}\n'
          'resource "aws_iam_role_policy" "p" {\n  role = aws_iam_role.a.id\n  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", '
          'Action=["iam:PutRolePolicy"], Resource="*", Condition={StringEquals={"aws:RequestedRegion"="us-east-1"}}}]})\n}\n')
    root = tmp_path / "t"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        fs = [f for f in evaluate(conn).findings if f.rule_id == "ACC001" and f.anchor == "aws_iam_role.a"]
    finally:
        conn.close()
    assert fs
    keys = {k for f in fs for k in (f.access or {}).get("condition_keys", ())}
    assert keys == {"aws:requestedregion"}
