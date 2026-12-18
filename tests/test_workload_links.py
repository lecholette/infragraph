"""D-1: a workload whose role arrives as a literal ARN or name is linked to that role; an unlinkable role is a gap."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import access, store
from infragraph_slicer.access import GapQuestion as Q
from infragraph_slicer.exposure import _Graph, evaluate  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.tf_extractor import sync_root

from test_access_acc002 import ACCT, B_ARN, B_TRUST, _policy, _role  # pyright: ignore[reportMissingImports]

A_ARN = "arn:aws:iam::111122223333:role/a"
ESCAL = '["iam:PutRolePolicy"]'


def _tf(workload: str, extra: str = "") -> str:
    return (ACCT + workload + extra + _role("a") + _role("b", B_TRUST)
            + _policy("a", '["sts:AssumeRole"]', f'"{B_ARN}"', "a_assume") + _policy("b", ESCAL))


def _db(tmp_path: Path, tf: str) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _acc2(tmp_path: Path, tf: str) -> list[Any]:
    conn = store.connect(_db(tmp_path, tf))
    try:
        return [f for f in evaluate(conn).findings if f.rule_id == "ACC002"]
    finally:
        conn.close()


def _gaps(tmp_path: Path, tf: str) -> list[Any]:
    conn = store.connect(_db(tmp_path, tf))
    try:
        return [r for r in access.gap_records(_Graph(conn)) if r.question is Q.WORKLOAD_ROLE_UNRESOLVED]
    finally:
        conn.close()


LAMBDA_ARN = f'resource "aws_lambda_function" "fn" {{\n  function_name = "fn"\n  role = "{A_ARN}"\n}}\n'
PROFILE_NAME = 'resource "aws_iam_instance_profile" "ip" {\n  role = "a"\n}\n'
EC2_VIA_PROFILE = 'resource "aws_instance" "web" {\n  iam_instance_profile = aws_iam_instance_profile.ip.name\n}\n'
EC2_LITERAL_PROFILE = 'resource "aws_instance" "web" {\n  iam_instance_profile = "ip-lit"\n}\n'
PROFILE_LIT = 'resource "aws_iam_instance_profile" "ip" {\n  name = "ip-lit"\n  role = aws_iam_role.a.name\n}\n'
LT_PROFILE = 'resource "aws_launch_template" "lt" {\n  iam_instance_profile {\n    name = "ip-lit"\n  }\n}\n'


def test_literal_lambda_role_arn_links(tmp_path):
    assert [f.anchor for f in _acc2(tmp_path, _tf(LAMBDA_ARN))] == ["aws_lambda_function.fn"]


def test_literal_profile_role_name_links(tmp_path):
    assert [f.anchor for f in _acc2(tmp_path, _tf(PROFILE_NAME + EC2_VIA_PROFILE))] == ["aws_instance.web"]


def test_literal_instance_profile_name_links_to_profile_resource(tmp_path):
    assert [f.anchor for f in _acc2(tmp_path, _tf(PROFILE_LIT + EC2_LITERAL_PROFILE))] == ["aws_instance.web"]


def test_literal_arn_matching_two_identities_is_possible(tmp_path):
    other = _role("a2").replace('name = "a2"', 'name = "a"')  # same name, account unknown for the second
    tf = _tf(LAMBDA_ARN, other)
    found = _acc2(tmp_path, tf)
    assert found and all(f.confidence == "possible" for f in found if f.anchor == "aws_lambda_function.fn")


def test_dependency_style_reference_still_links(tmp_path):
    ref = 'resource "aws_lambda_function" "fn" {\n  function_name = "fn"\n  role = aws_iam_role.a.arn\n}\n'
    assert [f.anchor for f in _acc2(tmp_path, _tf(ref))] == ["aws_lambda_function.fn"]


def test_variable_only_role_gives_gap_with_command(tmp_path):
    wl = 'variable "r" {}\nresource "aws_lambda_function" "fn" {\n  function_name = "fn"\n  role = var.r\n}\n'
    [rec] = _gaps(tmp_path, _tf(wl))
    assert rec.resource == "aws_lambda_function.fn"
    assert rec.settle_cmd == ("aws", "lambda", "get-function-configuration", "--function-name", "fn", "--query", "Role")
    assert "which role" in rec.evidence_needed.lower() or "role" in rec.evidence_needed


def test_literal_arn_matching_nothing_gives_gap(tmp_path):
    wl = 'resource "aws_lambda_function" "fn" {\n  function_name = "fn"\n  role = "arn:aws:iam::111122223333:role/ghost"\n}\n'
    assert [r.resource for r in _gaps(tmp_path, _tf(wl))] == ["aws_lambda_function.fn"]


def test_unresolved_instance_profile_gives_gap_with_profile_command_when_literal(tmp_path):
    wl = 'resource "aws_instance" "web" {\n  iam_instance_profile = "ghost-profile"\n}\n'
    [rec] = _gaps(tmp_path, _tf(wl))
    assert rec.settle_cmd == ("aws", "iam", "get-instance-profile", "--instance-profile-name", "ghost-profile")


def test_unresolved_instance_profile_var_gives_gap_without_command(tmp_path):
    wl = 'variable "p" {}\nresource "aws_instance" "web" {\n  iam_instance_profile = var.p\n}\n'
    [rec] = _gaps(tmp_path, _tf(wl))
    assert rec.settle_cmd is None


def test_hostile_function_name_gets_no_command(tmp_path):
    wl = 'variable "r" {}\nresource "aws_lambda_function" "fn" {\n  function_name = "fn --endpoint-url x"\n  role = var.r\n}\n'
    [rec] = _gaps(tmp_path, _tf(wl))
    assert rec.settle_cmd is None


def test_resolved_link_has_no_gap(tmp_path):
    (tmp_path / "x").mkdir()
    assert _gaps(tmp_path / "x", _tf(LAMBDA_ARN)) == []
    assert _gaps(tmp_path, _tf(PROFILE_NAME + EC2_VIA_PROFILE)) == []


def test_launch_template_literal_profile_links(tmp_path):
    assert [f.anchor for f in _acc2(tmp_path, _tf(PROFILE_LIT + LT_PROFILE))] == ["aws_launch_template.lt"]


@pytest.mark.parametrize("value", ["fn", "my-fn_1"])
def test_function_name_command_accepts_plain_names(value):
    assert access.gap_cmd(Q.WORKLOAD_ROLE_UNRESOLVED, value, "lambda")[:4] == ("aws", "lambda", "get-function-configuration", "--function-name")  # pyright: ignore[reportOptionalSubscript]


COND = ('variable "r" {\n  type = string\n}\nvariable "o" {\n  type = string\n}\n'
        'resource "aws_lambda_function" "cond" {\n  function_name = "cond"\n'
        '  role = var.r == "" ? aws_iam_role.a.arn : var.o\n}\n')
VIA_DATA = ('data "aws_iam_role" "ext" {\n  name = "ext"\n}\n'
            'resource "aws_lambda_function" "viadata" {\n  function_name = "viadata"\n  role = data.aws_iam_role.ext.arn\n}\n')
PURE = 'resource "aws_lambda_function" "pure" {\n  function_name = "pure"\n  role = aws_iam_role.a.arn\n}\n'


def test_conditional_role_with_unresolved_branch_gets_a_gap_and_a_possible_link(tmp_path):
    tf = _tf(COND)
    assert [g.resource for g in _gaps(tmp_path, tf)] == ["aws_lambda_function.cond"]
    (tmp_path / "two").mkdir()
    [f] = _acc2(tmp_path / "two", tf)
    assert f.anchor == "aws_lambda_function.cond" and f.confidence == "possible"


def test_data_source_role_gets_a_gap(tmp_path):
    [g] = _gaps(tmp_path, _tf(VIA_DATA))
    assert g.resource == "aws_lambda_function.viadata" and "data.aws_iam_role.ext" in g.why_unresolved


def test_plain_reference_to_a_role_has_no_gap_and_stays_confirmed(tmp_path):
    assert _gaps(tmp_path, _tf(PURE)) == []
    (tmp_path / "two").mkdir()
    [f] = _acc2(tmp_path / "two", _tf(PURE))
    assert f.confidence == "confirmed"
