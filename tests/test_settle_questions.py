"""Every settle step answers the question its finding's reason asks, from the fixed question vocabulary."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import settle, store, unresolved
from infragraph_slicer.exposure import Finding, Hop, evaluate
from infragraph_slicer.tf_extractor import sync_root

FIX = Path(__file__).parent / "incidents"
CORPUS = Path(os.environ.get("INFRAGRAPH_CORPUS_DB") or "/nonexistent/infragraph-corpus.sqlite")

TRUST_APP = 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/app-role"}, Action="sts:AssumeRole"}]})'


def _mk(reason: str, anchor: str = "aws_iam_role.a", **kw: Any) -> Finding:
    return Finding("ACC001", "high", "t", anchor, [Hop(anchor, "m.tf", 1, "w")], "r",
                   confidence="possible", possible_reason=reason, **kw)


def _settled(reason: str, **kw: Any) -> list[settle.Step]:
    f = _mk(reason, **kw)
    settle.complete(f)
    return f.settle


def _run(tmp_path: Path, files: dict[str, str]) -> list[Any]:
    root = tmp_path / "tree"
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return list(evaluate(conn).findings)
    finally:
        conn.close()


def _assert_questions_cover(finding: Any) -> None:
    reason = finding.possible_reason or ""
    questions = settle.questions_for_reason(reason)
    assert questions and set(questions) <= set(unresolved.QUESTION_TYPES), reason
    steps = finding.settle
    assert steps, reason
    for question in questions:
        assert any(step.question == question for step in steps), (question, steps, reason)
    for step in steps:
        assert step.question in unresolved.QUESTION_TYPES, step
        if step.question == unresolved.CODE:
            assert step.kind == settle.NONE and not step.cmd, step
            assert "no AWS read answers this" in step.text and "infragraph evaluation limit" in step.text, step
    trust_reads = [s for s in steps if s.kind == settle.COMMAND and "Role.AssumeRolePolicyDocument" in s.cmd]
    asked = unresolved.ATTACHMENTS in questions or unresolved.POLICY_DOCUMENT in questions
    if asked and trust_reads:
        assert any(s.question in (unresolved.ATTACHMENTS, unresolved.POLICY_DOCUMENT) for s in steps), steps
    if unresolved.TRUST in questions:
        assert any(s.question == unresolved.TRUST for s in steps), steps


def test_question_vocabulary_is_fixed_and_every_kind_has_one():
    assert unresolved.QUESTION_TYPES == ("trust", "attachments", "policy-document", "account", "resource-policy", "context", "code")
    kinds = list(unresolved.BASE_KINDS) + [unresolved.TG_PREFIX + form for form in unresolved.TG_FORMS]
    for kind in kinds:
        assert unresolved.question_for_kind(kind) in unresolved.QUESTION_TYPES
    assert unresolved.question_for_kind("not-a-kind") == unresolved.CODE


def test_pilot_attached_policy_finding_never_answers_with_a_trust_read(tmp_path):
    root = '''provider "aws" {
  allowed_account_ids = ["111122223333"]
}
variable "missing_policy" {}
resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="lambda.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy_attachment" "app_att" {
  role       = aws_iam_role.app.name
  policy_arn = var.missing_policy
}
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = aws_iam_role.app.arn
  handler       = "x.y"
  runtime       = "python3.12"
}
module "far" { source = "./far" }
'''
    far = f'''provider "aws" {{
  allowed_account_ids = ["999988887777"]
}}
resource "aws_iam_role" "admin" {{
  name = "admin-role"
  assume_role_policy = {TRUST_APP}
}}
resource "aws_iam_role_policy_attachment" "admin" {{
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}}
'''
    findings = _run(tmp_path, {"main.tf": root, "far/main.tf": far})
    asked = [f for f in findings if f.confidence == "possible" and f.rule_id == "ACC001"
             and unresolved.ATTACHMENTS in settle.questions_for_reason(f.possible_reason)]
    assert asked, [f.possible_reason for f in findings if f.confidence == "possible"]
    for finding in asked:
        steps = finding.settle
        assert any(s.cmd[:3] == ("aws", "iam", "list-attached-role-policies") for s in steps), steps
        assert any(s.cmd[:2] == ("infragraph-slicer", "drift") for s in steps), steps
        assert not any("Role.AssumeRolePolicyDocument" in s.cmd for s in steps), steps
        assert not any(s.cmd[:3] == ("aws", "iam", "get-role") for s in steps), steps
        _assert_questions_cover(finding)


def test_trust_question_gets_a_trust_read():
    f = _mk("trust not proven: trust names partner", anchor="aws_iam_role.admin")
    f.access = {"gaps": [{"question": "trust_unresolved", "resource": "admin-role",
                          "settle_cmd": ["aws", "iam", "get-role", "--role-name", "admin-role"]}]}
    settle.complete(f)
    trust = [s for s in f.settle if s.question == unresolved.TRUST]
    assert trust and trust[0].cmd == ("aws", "iam", "get-role", "--role-name", "admin-role",
                                      "--query", "Role.AssumeRolePolicyDocument")
    _assert_questions_cover(f)


def test_attachments_question_lists_attachments_then_drift_and_never_trust_only():
    f = _mk("identity policy not proven: attached policy not resolved")
    f.access = {"gaps": [{"question": "permission_unresolved", "resource": "app-role",
                          "settle_cmd": ["aws", "iam", "list-attached-role-policies", "--role-name", "app-role"]}]}
    settle.complete(f)
    cmds = [s.cmd for s in f.settle if s.kind == settle.COMMAND]
    assert ("aws", "iam", "list-attached-role-policies", "--role-name", "app-role") in cmds
    assert ("infragraph-slicer", "drift") in cmds
    assert not any("Role.AssumeRolePolicyDocument" in c for c in cmds)
    _assert_questions_cover(f)


def test_attachments_question_for_user_and_group_uses_their_listing():
    for kind, flag, cmd in (("user", "--user-name", "list-attached-user-policies"),
                            ("group", "--group-name", "list-attached-group-policies")):
        steps = settle.attachments_steps("team", kind, question=unresolved.ATTACHMENTS)
        assert steps[0].cmd == ("aws", "iam", cmd, flag, "team")
        assert steps[1].cmd == ("infragraph-slicer", "drift")


def test_policy_document_question_keeps_get_policy_as_one_fallback_line():
    arn = "arn:aws:iam::123456789012:policy/team-app"
    f = _mk("policy document not proven: managed policy not resolved")
    f.access = {"gaps": [{"question": "managed_policy_unknown", "resource": arn,
                          "settle_cmd": ["aws", "iam", "get-policy", "--policy-arn", arn]}]}
    settle.complete(f)
    get_policy = [s for s in f.settle if s.cmd[:3] == ("aws", "iam", "get-policy")]
    assert len(get_policy) == 1 and get_policy[0].cmd == ("aws", "iam", "get-policy", "--policy-arn", arn)
    assert not any(s.cmd[:3] == ("aws", "iam", "get-policy-version") for s in f.settle)
    assert any(s.cmd[:2] == ("infragraph-slicer", "drift") for s in f.settle)
    _assert_questions_cover(f)


def test_account_question_reads_the_callers_account():
    steps = _settled("data.aws_caller_identity.current.account_id is unresolved (account not decided)")
    assert steps[0].question == unresolved.ACCOUNT and steps[0].cmd == settle.GET_CALLER


def test_resource_policy_question_reads_the_resource_policy():
    f = _mk("resource policy not resolved")
    f.access = {"gaps": [{"question": "resource_policy_unresolved", "resource": "data-bkt",
                          "settle_cmd": ["aws", "s3api", "get-bucket-policy", "--bucket", "data-bkt",
                                         "--expected-bucket-owner", "123456789012"]}]}
    settle.complete(f)
    assert f.settle[0].question == unresolved.RESOURCE_POLICY
    assert f.settle[0].cmd == ("aws", "s3api", "get-bucket-policy", "--bucket", "data-bkt",
                               "--expected-bucket-owner", "123456789012")
    _assert_questions_cover(f)


def test_context_question_is_supplied_by_sync_or_simulation():
    steps = _settled("var.cidrs has no value (no default; no caller or input passes it)")
    assert steps[0].question == unresolved.CONTEXT and steps[0].kind == settle.NONE
    steps = _settled("aws_s3_bucket.b.arn is known after apply")
    assert steps[0].question == unresolved.CONTEXT and steps[0].kind == settle.INPUT


@pytest.mark.parametrize("reason", [
    "function uuid(...) cannot be evaluated here",
    "each.key depends on a for_each or count that does not resolve",
    "policy value has the wrong type",
    "expression local.z is unresolved",
    "an overlapping Deny statement is not evaluated",
    "some files were left out of the scan",
])
def test_code_question_gets_none_saying_no_aws_read_answers_it_never_a_command(reason):
    steps = _settled(reason)
    assert steps[0].question == unresolved.CODE
    assert all(s.kind == settle.NONE and not s.cmd for s in steps)
    assert all("no AWS read answers this" in s.text and "infragraph evaluation limit" in s.text
               for s in steps if s.question == unresolved.CODE)


def test_every_replay_case_possible_finding_covers_its_reason_question():
    seen = 0
    for case in sorted(FIX.iterdir()):
        tf = case / "tf"
        if not tf.is_dir():
            continue
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "g.db"
            sync_root(tf, db)
            conn = store.connect(db)
            try:
                found = evaluate(conn).findings
            finally:
                conn.close()
        for finding in found:
            if finding.confidence == "possible":
                seen += 1
                _assert_questions_cover(finding)
    assert seen


@pytest.mark.skipif(not CORPUS.exists(), reason="corpus db not present")
def test_corpus_every_possible_finding_covers_its_reason_question():
    conn = store.connect(CORPUS)
    try:
        found = evaluate(conn).findings
    finally:
        conn.close()
    possible = [f for f in found if f.confidence == "possible"]
    assert possible
    for finding in possible:
        _assert_questions_cover(finding)


def test_attached_policy_gap_carrying_a_trust_read_never_reuses_it():
    # the v9 pilot bug: the gap's own settle command was a trust read; the attachments answer must list attachments
    f = _mk("attached policy not resolved: aws_iam_role_policy_attachment.app_att policy_arn is var.missing_policy",
            anchor="aws_iam_role.app")
    f.access = {"gaps": [{"question": "permission_unresolved", "resource": "app-role",
                          "settle_cmd": ["aws", "iam", "get-role", "--role-name", "app-role",
                                         "--query", "Role.AssumeRolePolicyDocument"]}]}
    settle.complete(f)
    assert unresolved.ATTACHMENTS in settle.questions_for_reason(f.possible_reason)
    assert not any(s.cmd[:3] == ("aws", "iam", "get-role") for s in f.settle), f.settle
    assert any(s.cmd == ("aws", "iam", "list-attached-role-policies", "--role-name", "app-role") for s in f.settle), f.settle
    _assert_questions_cover(f)
