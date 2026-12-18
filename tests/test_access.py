from __future__ import annotations

import json

import pytest

from infragraph_slicer import access
from infragraph_slicer.access import Level
from infragraph_slicer.iam import Statement


def _st(actions=(), resources=("*",), effect="Allow", not_actions=(), **kw) -> Statement:
    return Statement(
        effect=effect, actions=list(actions), not_actions=list(not_actions),
        resources=list(resources), principals=[], conditions=kw.pop("conditions", {}),
        file="main.tf", line=1, **kw,
    )


def _entry(eid: str) -> access.EscalationEntry:
    return {e.id: e for e in access.load_escalation()}[eid]


def test_entry_ids_stable():
    assert [e.id for e in access.load_escalation()] == [
        "ESC-PUT-POLICY", "ESC-ATTACH-POLICY", "ESC-POLICY-VERSION",
        "ESC-ASSUME-ROLE-POLICY", "ESC-KEY-OTHERS", "ESC-ADD-TO-GROUP",
        "ESC-PASSROLE-COMPUTE", "ESC-LAMBDA-CODE", "ESC-SSM-RUN", "ESC-INSTANCE-PROFILE-SWAP", "ESC-BOUNDARY",
        "ESC-DETACH-POLICY", "ESC-CREATE-ROLE-ATTACH", "ESC-CODEBUILD-RUN",
    ]


HITS = [
    ("ESC-PUT-POLICY", "iam:PutRolePolicy"),
    ("ESC-ATTACH-POLICY", "iam:AttachUserPolicy"),
    ("ESC-POLICY-VERSION", "iam:SetDefaultPolicyVersion"),
    ("ESC-ASSUME-ROLE-POLICY", "iam:UpdateAssumeRolePolicy"),
    ("ESC-KEY-OTHERS", "iam:CreateLoginProfile"),
    ("ESC-ADD-TO-GROUP", "iam:AddUserToGroup"),
]


@pytest.mark.parametrize("eid,action", HITS)
def test_each_entry_hit_and_miss(eid, action):
    assert access.matches(_entry(eid), _st([action])) is Level.CERTAIN
    assert access.matches(_entry(eid), _st(["s3:GetObject"])) is Level.NONE


def test_action_case_insensitive():
    assert access.matches(_entry("ESC-PUT-POLICY"), _st(["IAM:putrolepolicy"])) is Level.CERTAIN


@pytest.mark.parametrize("wild", ["*", "iam:*", "iam:Put*"])
def test_wildcards(wild):
    assert access.matches(_entry("ESC-PUT-POLICY"), _st([wild])) is Level.CERTAIN


def test_passrole_needs_both_in_one_statement():
    e = _entry("ESC-PASSROLE-COMPUTE")
    assert access.matches(e, _st(["iam:PassRole", "lambda:CreateFunction"])) is Level.CERTAIN
    assert access.matches(e, _st(["iam:PassRole"])) is Level.NONE
    assert access.matches(e, _st(["lambda:CreateFunction"])) is Level.NONE
    assert access.matches(e, _st(["*"])) is Level.CERTAIN


def test_deny_is_not_a_hit():
    assert access.matches(_entry("ESC-PUT-POLICY"), _st(["iam:*"], effect="Deny")) is Level.NONE


def test_effect_unknown_possible():
    assert access.matches(_entry("ESC-PUT-POLICY"), _st(["s3:Get*"], effect_unknown=True)) is Level.POSSIBLE


def test_not_action():
    e = _entry("ESC-PUT-POLICY")
    assert access.matches(e, _st(not_actions=["s3:*"])) is Level.CERTAIN
    assert access.matches(e, _st(not_actions=["iam:*"])) is Level.NONE
    assert access.matches(e, _st(not_actions=["iam:PutRolePolicy"])) is Level.CERTAIN  # other actions in entry survive
    assert access.matches(e, _st(not_actions=["iam:Put*"])) is Level.NONE
    assert access.matches(e, _st(not_actions=["s3:*"], not_actions_unknown=True)) is Level.POSSIBLE


@pytest.mark.parametrize("flag", [
    "actions_unknown", "not_actions_unknown", "resources_unknown",
    "not_resources_unknown", "conditions_unknown", "possible",
    "principals_unknown", "not_principals_unknown",
])
def test_any_unknown_flag_is_possible_for_every_entry(flag):
    s = _st(["s3:GetObject"], **{flag: True})  # pyright: ignore[reportArgumentType]
    for e in access.load_escalation():
        assert access.matches(e, s) is Level.POSSIBLE


def test_resource_unresolved_or_scoped_is_possible():
    e = _entry("ESC-PUT-POLICY")
    assert access.matches(e, _st(["iam:*"], resources=["arn:aws:iam::1:role/x"])) is Level.POSSIBLE
    assert access.matches(e, _st(["iam:*"], resources=[])) is Level.POSSIBLE
    assert access.matches(e, _st(["iam:*"], resources=["*"], not_resources=["arn:x"])) is Level.POSSIBLE
    assert access.matches(e, _st(["s3:*"], resources=["arn:x"])) is Level.NONE


def test_condition_caps_at_possible_and_is_quoted():
    s = _st(["iam:PutRolePolicy"], conditions={"StringEquals": {"aws:RequestedRegion": "us-east-1"}})
    m = access.explain(_entry("ESC-PUT-POLICY"), s)
    assert m.level is Level.POSSIBLE
    assert "aws:RequestedRegion" in m.condition and "us-east-1" in m.condition
    # a condition never narrows a miss into anything but NONE, and never hides a hit
    assert access.matches(_entry("ESC-PUT-POLICY"), _st(["s3:*"], conditions={"Bool": {"a": "b"}})) is Level.NONE


def test_condition_text_is_sanitised():
    s = _st(["iam:*"], conditions={"StringEquals": {"k": "a\x1b[31m`b"}})
    c = access.explain(_entry("ESC-PUT-POLICY"), s).condition
    assert "\x1b" not in c and "`" not in c


def test_matched_actions_reported():
    m = access.explain(_entry("ESC-KEY-OTHERS"), _st(["iam:*"]))
    assert "iam:CreateAccessKey" in m.matched_actions


# ---- loader schema ----

def _load(tmp_path, payload):
    p = tmp_path / "e.json"
    p.write_text(json.dumps(payload))
    return access.load_escalation(p)


def test_loader_rejects_unknown_keys(tmp_path):
    with pytest.raises(access.SchemaError):
        _load(tmp_path, {"entries": [{"id": "X", "title": "t", "actions": ["a:b"], "bogus": 1}]})
    with pytest.raises(access.SchemaError):
        _load(tmp_path, {"entries": [], "extra": 1})


@pytest.mark.parametrize("entry", [
    {"id": "X", "title": "t"},
    {"id": "X", "title": "t", "actions": []},
    {"id": "X", "title": "t", "actions": [""]},
    {"id": "X", "actions": ["a:b"]},
    {"title": "t", "actions": ["a:b"]},
])
def test_loader_rejects_missing_or_empty(tmp_path, entry):
    with pytest.raises(access.SchemaError):
        _load(tmp_path, {"entries": [entry]})


def test_loader_rejects_duplicate_ids(tmp_path):
    e = {"id": "X", "title": "t", "actions": ["a:b"]}
    with pytest.raises(access.SchemaError):
        _load(tmp_path, {"entries": [e, e]})


def test_entries_are_frozen():
    with pytest.raises(Exception):
        _entry("ESC-PUT-POLICY").id = "other"  # type: ignore[misc]


# ---- AWS managed ----

def test_admin_access_hits_everything():
    r = access.policy_statements_for_arn("arn:aws:iam::aws:policy/AdministratorAccess")
    assert r.gap == ""
    for e in access.load_escalation():
        # a possible_only entry proves nothing from the action alone (it depends on what the target holds), so admin is POSSIBLE there
        want = Level.POSSIBLE if e.possible_only else Level.CERTAIN
        assert any(access.matches(e, s) is want for s in r.statements)


def test_power_user_excludes_iam_but_not_passrole_less_escalation():
    r = access.policy_statements_for_arn("arn:aws:iam::aws:policy/PowerUserAccess")
    levels = {e.id: max((access.matches(e, s) for s in r.statements), key=lambda l: l.value)
              for e in access.load_escalation()}
    assert levels["ESC-PUT-POLICY"] is Level.NONE
    assert levels["ESC-ATTACH-POLICY"] is Level.NONE
    # no iam:PassRole is granted, so passrole+compute is not a single-statement hit
    assert levels["ESC-PASSROLE-COMPUTE"] is Level.NONE


def test_iam_full_access():
    r = access.policy_statements_for_arn("arn:aws:iam::aws:policy/IAMFullAccess")
    assert any(access.matches(_entry("ESC-PUT-POLICY"), s) is Level.CERTAIN for s in r.statements)


def test_conservative_service_policies_include_passrole():
    for name in ("AWSLambda_FullAccess", "AmazonEC2FullAccess"):
        r = access.policy_statements_for_arn(f"arn:aws:iam::aws:policy/{name}")
        assert any(access.matches(_entry("ESC-PASSROLE-COMPUTE"), s) is Level.CERTAIN for s in r.statements)
    raw = json.loads(access.AWS_MANAGED_PATH.read_text())
    assert "over-approximation" in raw["policies"]["arn:aws:iam::aws:policy/AWSLambda_FullAccess"]["comment"]


def test_s3_full_access():
    r = access.policy_statements_for_arn("arn:aws:iam::aws:policy/AmazonS3FullAccess")
    assert all(access.matches(e, s) is Level.NONE for e in access.load_escalation() for s in r.statements)


@pytest.mark.parametrize("name", ["ReadOnlyAccess", "SecurityAudit", "job-function/ViewOnlyAccess"])
def test_read_only_class_is_a_possible_read_over_approximation(name):
    r = access.policy_statements_for_arn(f"arn:aws:iam::aws:policy/{name}")
    assert r.gap == "" and len(r.statements) == 1 and r.approx
    assert access.statement_covers_action(r.statements[0], "ssm:GetParameter") is not Level.NONE
    assert access.statement_covers_action(r.statements[0], "iam:PutRolePolicy") is Level.NONE


def test_unknown_aws_managed_arn_is_unresolved_possible_with_gap():
    r = access.policy_statements_for_arn("arn:aws:iam::aws:policy/AmazonSomethingNew")
    assert r.gap and len(r.statements) == 1
    for e in access.load_escalation():
        assert access.matches(e, r.statements[0]) is Level.POSSIBLE


def test_non_aws_managed_arn_is_not_resolved_here():
    r = access.policy_statements_for_arn("arn:aws:iam::123456789012:policy/mine")
    assert r.gap and r.statements[0].actions_unknown
    assert "not an AWS managed" in r.gap


def test_statement_covers_action_unknown_actions_is_possible():
    s = _st(actions_unknown=True)
    assert access.statement_covers_action(s, "iam:PassRole") is Level.POSSIBLE
    assert access.statement_covers_action(_st(["iam:PassRole"], effect="Deny"), "iam:PassRole") is Level.NONE
