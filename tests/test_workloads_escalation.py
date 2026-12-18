"""D-9 (more workload types reach their role, the rest are counted) and D-5 (wider escalation catalog)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import access, store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import _Graph, evaluate  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.tf_extractor import sync_root

ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'
B_ARN = "arn:aws:iam::111122223333:role/b"


def _sync(tmp_path: Path, tf: str) -> Path:
    root = tmp_path / "tree"
    root.mkdir(parents=True, exist_ok=True)
    (root / "main.tf").write_text(ACCT + tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _findings(tmp_path: Path, tf: str) -> list[Any]:
    conn = store.connect(_sync(tmp_path, tf))
    try:
        return evaluate(conn).findings
    finally:
        conn.close()


def _role(name: str, service: str = "ecs-tasks.amazonaws.com", trust: str = "") -> str:
    principal = trust or f'{{Service="{service}"}}'
    return f'''
resource "aws_iam_role" "{name}" {{
  name = "{name}"
  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={principal}, Action="sts:AssumeRole"}}]}})
}}
'''


def _policy(role: str, actions: str, resource: str = '"*"', label: str = "") -> str:
    return f'''
resource "aws_iam_role_policy" "{label or role}_p" {{
  role = aws_iam_role.{role}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action={actions}, Resource={resource}}}]}})
}}
'''


def _a_reaches_b(workload: str) -> str:
    """Workload runs as role a; a may assume role b, which can rewrite policies."""
    return (workload + _role("a", "ecs-tasks.amazonaws.com") + _role("b", trust='{AWS="arn:aws:iam::111122223333:role/a"}')
            + _policy("a", '["s3:GetObject"]') + _policy("a", '["sts:AssumeRole"]', f'"{B_ARN}"', "a_assume")
            + _policy("b", '["iam:PutRolePolicy"]'))


def _acc2(tmp_path: Path, tf: str) -> set[str]:
    return {f.anchor for f in _findings(tmp_path, tf) if f.rule_id == "ACC002"}


# ---- D-9: workload links ----

def test_ecs_task_role_by_reference_links_the_task_definition(tmp_path):
    tf = _a_reaches_b('resource "aws_ecs_task_definition" "t" {\n  family = "t"\n  task_role_arn = aws_iam_role.a.arn\n}\n')
    assert _acc2(tmp_path, tf) == {"aws_ecs_task_definition.t"}


def test_ecs_task_role_by_literal_arn_links_the_task_definition(tmp_path):
    tf = _a_reaches_b('resource "aws_ecs_task_definition" "t" {\n  family = "t"\n  task_role_arn = "arn:aws:iam::111122223333:role/a"\n}\n')
    assert _acc2(tmp_path, tf) == {"aws_ecs_task_definition.t"}


def test_ecs_execution_role_is_the_agent_not_the_app_and_is_left_out(tmp_path):
    tf = _a_reaches_b('resource "aws_ecs_task_definition" "t" {\n  family = "t"\n  execution_role_arn = aws_iam_role.a.arn\n}\n')
    assert _acc2(tmp_path, tf) == set()


@pytest.mark.parametrize("rtype,attr", [
    ("aws_sfn_state_machine", "role_arn"), ("aws_codebuild_project", "service_role"), ("aws_glue_job", "role_arn"),
    ("aws_glue_crawler", "role"), ("aws_sagemaker_notebook_instance", "role_arn"), ("aws_sagemaker_model", "execution_role_arn"),
    ("aws_eks_pod_identity_association", "role_arn"),
])
def test_other_workload_types_with_a_role_attribute_are_linked(tmp_path, rtype, attr):
    tf = _a_reaches_b(f'resource "{rtype}" "w" {{\n  {attr} = aws_iam_role.a.arn\n}}\n')
    assert _acc2(tmp_path, tf) == {f"{rtype}.w"}


def test_unresolved_ecs_task_role_is_a_gap_with_a_describe_task_definition_command(tmp_path):
    tf = 'variable "r" {}\nresource "aws_ecs_task_definition" "t" {\n  family = "web"\n  task_role_arn = var.r\n}\n'
    conn = store.connect(_sync(tmp_path, tf))
    try:
        recs = [r for r in access.gap_records(_Graph(conn)) if r.resource == "aws_ecs_task_definition.t"]
    finally:
        conn.close()
    assert recs and recs[0].settle_cmd == ("aws", "ecs", "describe-task-definition", "--task-definition", "web",
                                          "--query", "taskDefinition.taskRoleArn")


def test_unresolved_role_on_a_type_with_no_template_gets_no_command(tmp_path):
    tf = 'resource "aws_sfn_state_machine" "s" {\n  role_arn = "arn:aws:iam::111122223333:role/ghost"\n}\n'
    conn = store.connect(_sync(tmp_path, tf))
    try:
        recs = [r for r in access.gap_records(_Graph(conn)) if r.resource == "aws_sfn_state_machine.s"]
    finally:
        conn.close()
    assert recs and recs[0].settle_cmd is None


def _coverage(tmp_path: Path, tf: str, capsys: Any) -> dict[str, Any]:
    db = _sync(tmp_path, tf)
    assert main(["coverage", "--db", str(db), "--format", "json"]) == 0
    return json.loads(capsys.readouterr().out)


def test_coverage_counts_workloads_it_cannot_link_by_type(tmp_path, capsys):
    tf = ('resource "aws_batch_job_definition" "j1" {\n  name = "j1"\n  type = "container"\n}\n'
          'resource "aws_batch_job_definition" "j2" {\n  name = "j2"\n  type = "container"\n}\n'
          'resource "aws_emr_cluster" "e" {\n  name = "e"\n}\n'
          'resource "aws_lambda_function" "ok" {\n  function_name = "ok"\n}\n')
    out = _coverage(tmp_path, tf, capsys)
    assert out["unlinked_workloads"] == {"total": 3, "by_type": {"aws_batch_job_definition": 2, "aws_emr_cluster": 1}}


def test_coverage_unlinked_workloads_is_zero_when_every_workload_type_links(tmp_path, capsys):
    out = _coverage(tmp_path, 'resource "aws_lambda_function" "ok" {\n  function_name = "ok"\n}\n', capsys)
    assert out["unlinked_workloads"] == {"total": 0, "by_type": {}}


# ---- D-5: escalation catalog ----

SAFE = '["s3:GetObject","ec2:DescribeInstances","lambda:GetFunction","iam:GetRole","iam:ListRoles"]'
CASES = {
    "ESC-LAMBDA-CODE": ["lambda:UpdateFunctionCode"],
    "ESC-LAMBDA-CODE ": ["lambda:UpdateFunctionConfiguration"],
    "ESC-SSM-RUN": ["ssm:SendCommand"],
    "ESC-SSM-RUN ": ["ssm:StartSession"],
    "ESC-INSTANCE-PROFILE-SWAP": ["ec2:ReplaceIamInstanceProfileAssociation"],
    "ESC-INSTANCE-PROFILE-SWAP ": ["ec2:AssociateIamInstanceProfile"],
    "ESC-BOUNDARY": ["iam:DeleteRolePermissionsBoundary"],
    "ESC-BOUNDARY ": ["iam:DeleteUserPermissionsBoundary"],
    "ESC-BOUNDARY  ": ["iam:PutRolePermissionsBoundary"],
    "ESC-DETACH-POLICY": ["iam:DetachRolePolicy"],
    "ESC-DETACH-POLICY ": ["iam:DeleteRolePolicy"],
    "ESC-CREATE-ROLE-ATTACH": ["iam:CreateRole", "iam:AttachRolePolicy"],
    "ESC-KEY-OTHERS": ["iam:UpdateLoginProfile"],
    "ESC-KEY-OTHERS ": ["iam:CreateLoginProfile"],
    "ESC-CODEBUILD-RUN": ["codebuild:StartBuild"],
}


def _esc_ids(tmp_path: Path, actions: list[str], resource: str = '"*"') -> dict[str, bool]:
    acts = json.dumps(actions)
    tf = _role("r", "lambda.amazonaws.com") + _policy("r", acts, resource)
    out: dict[str, bool] = {}
    for f in _findings(tmp_path, tf):
        if f.rule_id == "ACC001" and f.anchor == "aws_iam_role.r":
            for h in f.path:
                for eid in ("ESC-" + p.split(")")[0] for p in h.why.split("(ESC-")[1:]):
                    out[eid] = f.possible if hasattr(f, "possible") else f.confidence != "confirmed"
    return out


@pytest.mark.parametrize("key,actions", list(CASES.items()))
def test_each_new_path_is_acc001_and_a_read_only_role_is_not(tmp_path, key, actions):
    eid = key.strip()
    assert eid in _esc_ids(tmp_path / "unsafe", actions)
    (tmp_path / "safe").mkdir()
    assert _esc_ids(tmp_path / "safe", json.loads(SAFE)) == {}


def test_catalog_has_the_new_ids():
    ids = {e.id for e in access.load_escalation()}
    assert {k.strip() for k in CASES} <= ids


@pytest.mark.parametrize("eid,action", [
    ("ESC-LAMBDA-CODE", "lambda:UpdateFunctionCode"), ("ESC-SSM-RUN", "ssm:SendCommand"),
    ("ESC-INSTANCE-PROFILE-SWAP", "ec2:AssociateIamInstanceProfile"), ("ESC-DETACH-POLICY", "iam:DetachRolePolicy"),
    ("ESC-CODEBUILD-RUN", "codebuild:StartBuild"),
    # putting a boundary only restricts; deleting one matters only if a boundary exists: neither proves more access
    ("ESC-BOUNDARY", "iam:PutRolePermissionsBoundary"), ("ESC-BOUNDARY", "iam:PutUserPermissionsBoundary"),
    ("ESC-BOUNDARY", "iam:DeleteRolePermissionsBoundary"), ("ESC-BOUNDARY", "iam:DeleteUserPermissionsBoundary"),
])
def test_paths_that_depend_on_what_the_target_holds_are_never_certain(tmp_path, eid, action):
    conn = store.connect(_sync(tmp_path, _role("r", "lambda.amazonaws.com") + _policy("r", json.dumps([action]))))
    try:
        res = [r for r in access.escalation_results(_Graph(conn)) if r.entry.id == eid]
    finally:
        conn.close()
    assert len(res) == 1 and res[0].possible is True


def test_certain_entries_stay_certain_on_a_star_resource(tmp_path):
    conn = store.connect(_sync(tmp_path, _role("r", "lambda.amazonaws.com") + _policy("r", '["iam:PutRolePolicy"]')))
    try:
        res = [r for r in access.escalation_results(_Graph(conn)) if r.entry.id == "ESC-PUT-POLICY"]
    finally:
        conn.close()
    assert len(res) == 1 and res[0].possible is False


@pytest.mark.parametrize("service,action", [
    ("codebuild", "codebuild:CreateProject"), ("sagemaker", "sagemaker:CreateTrainingJob"), ("glue", "glue:CreateJob"),
    ("autoscaling", "autoscaling:CreateLaunchConfiguration"), ("datapipeline", "datapipeline:PutPipelineDefinition"),
    ("cloudformation", "cloudformation:CreateStack"),
])
def test_passrole_targets_are_escalation_and_need_passrole(tmp_path, service, action):
    both = _esc_ids(tmp_path / "both", ["iam:PassRole", action])
    assert "ESC-PASSROLE-COMPUTE" in both
    (tmp_path / "only").mkdir()
    assert "ESC-PASSROLE-COMPUTE" not in _esc_ids(tmp_path / "only", [action])


def test_passrole_scoped_to_a_role_that_does_not_exist_is_not_certain(tmp_path):
    out = _esc_ids(tmp_path, ["iam:PassRole", "codebuild:CreateProject"], '"arn:aws:iam::111122223333:role/nope"')
    assert out.get("ESC-PASSROLE-COMPUTE") is not False


def test_a_bare_role_name_is_read_as_a_role_not_an_instance_profile(tmp_path):
    tf = _a_reaches_b('resource "aws_glue_crawler" "w" {\n  role = "a"\n}\n')
    assert _acc2(tmp_path, tf) == {"aws_glue_crawler.w"}
