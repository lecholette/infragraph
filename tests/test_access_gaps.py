"""Phase 4: typed gap records, settle commands built from fixed templates, on-path ranking, coverage causes."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import access, coverage, store
from infragraph_slicer.access import GapQuestion as Q
from infragraph_slicer.exposure import _Graph, evaluate  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.tf_extractor import sync_root

ARN_OK = "arn:aws:iam::123456789012:policy/team-ro"


@pytest.mark.parametrize("question,value,kind,expected", [
    (Q.TRUST_UNRESOLVED, "deploy", "role", ("aws", "iam", "get-role", "--role-name", "deploy")),
    (Q.TRUST_UNRESOLVED, "a+b=c,d.e@f-g", "role", ("aws", "iam", "get-role", "--role-name", "a+b=c,d.e@f-g")),
    (Q.PERMISSION_UNRESOLVED, "deploy", "role", ("aws", "iam", "list-attached-role-policies", "--role-name", "deploy")),
    (Q.PERMISSION_UNRESOLVED, "bob", "user", ("aws", "iam", "list-attached-user-policies", "--user-name", "bob")),
    (Q.MANAGED_POLICY_UNKNOWN, ARN_OK, "", ("aws", "iam", "get-policy", "--policy-arn", ARN_OK)),
    (Q.MANAGED_POLICY_UNKNOWN, "arn:aws:iam::aws:policy/Foo", "", ("aws", "iam", "get-policy", "--policy-arn", "arn:aws:iam::aws:policy/Foo")),
    (Q.RESOURCE_POLICY_UNRESOLVED, "my-bucket.logs", "bucket", None),  # owner unknown: no command
    (Q.RESOURCE_POLICY_UNRESOLVED, "alias/app", "key", ("aws", "kms", "get-key-policy", "--key-id", "alias/app", "--policy-name", "default")),
    (Q.RESOURCE_POLICY_UNRESOLVED, "1234abcd-12ab-34cd-56ef-1234567890ab", "key",
     ("aws", "kms", "get-key-policy", "--key-id", "1234abcd-12ab-34cd-56ef-1234567890ab", "--policy-name", "default")),
])
def test_gap_cmd_builds_from_fixed_templates(question, value, kind, expected):
    assert access.gap_cmd(question, value, kind) == expected


HOSTILE = ["file:///etc/passwd", "https://x", "$(id)", "`id`", "-–endpoint-url", "--endpoint-url", "-x", "a b", "a;b", "", "x" * 65,
           "role\n", "ro/le", "röle"]


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("question,kind", [
    (Q.TRUST_UNRESOLVED, "role"), (Q.PERMISSION_UNRESOLVED, "role"), (Q.PERMISSION_UNRESOLVED, "user"),
    (Q.MANAGED_POLICY_UNKNOWN, ""), (Q.RESOURCE_POLICY_UNRESOLVED, "bucket"), (Q.RESOURCE_POLICY_UNRESOLVED, "key"),
])
def test_gap_cmd_refuses_hostile_values(question, kind, value):
    assert access.gap_cmd(question, value, kind, "123456789012") is None


def test_gap_cmd_arn_pattern_and_no_template_questions():
    assert access.gap_cmd(Q.MANAGED_POLICY_UNKNOWN, "arn:aws:ec2::123456789012:x", "") is None
    assert access.gap_cmd(Q.MANAGED_POLICY_UNKNOWN, ARN_OK + " --endpoint-url x", "") is None
    assert access.gap_cmd(Q.ARN_UNRESOLVED, "deploy", "role") is None
    assert access.gap_cmd(Q.TRUST_UNRESOLVED, "deploy", "user") is None
    assert access.gap_cmd(Q.RESOURCE_POLICY_UNRESOLVED, "UPPER", "bucket") is None


def _sync(tmp_path: Path, tf: str) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _role(label: str, name: str, trust: str) -> str:
    return f'''
resource "aws_iam_role" "{label}" {{
  name = "{name}"
  assume_role_policy = {trust}
}}
'''


PUT = '''
resource "aws_iam_role_policy" "{l}_p" {{
  role = aws_iam_role.{l}.id
  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action=["iam:PutRolePolicy"], Resource="*"}}]}})
}}
'''
GOOD_TRUST = 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})'
UNRES_TRUST = "var.trust"


def _records(db: Path) -> list[Any]:
    conn = store.connect(db)
    try:
        return access.gap_records(_Graph(conn))
    finally:
        conn.close()


def test_unresolved_trust_gives_get_role_gap(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "svc-b", UNRES_TRUST)
    [rec] = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert rec.settle_cmd == ("aws", "iam", "get-role", "--role-name", "svc-b")
    assert rec.resource == "aws_iam_role.b" and rec.file.endswith("main.tf") and rec.line > 0
    assert "aws iam get-role --role-name svc-b" in rec.evidence_needed


def test_hostile_role_name_gets_no_command(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "x y$(id)", UNRES_TRUST)
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert recs and all(r.settle_cmd is None for r in recs)
    assert "no command" in recs[0].evidence_needed or "not a plain AWS name" in recs[0].evidence_needed


def test_computed_role_name_gets_no_command_and_says_why(tmp_path):
    tf = 'variable "trust" {}\nvariable "n" {}\n' + _role("b", "${var.n}", UNRES_TRUST)
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert recs and all(r.settle_cmd is None for r in recs)
    assert "not a literal" in recs[0].evidence_needed


def test_gap_attached_to_acc001_finding(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "svc-b", UNRES_TRUST) + PUT.format(l="b")
    db = _sync(tmp_path, tf)
    conn = store.connect(db)
    try:
        found = [f for f in evaluate(conn).findings if f.rule_id == "ACC001" and f.anchor == "aws_iam_role.b"]
    finally:
        conn.close()
    assert found
    gaps = found[0].to_dict()["access"]["gaps"]
    assert any(g["question"] == "trust_unresolved" and g["settle_cmd"] == ["aws", "iam", "get-role", "--role-name", "svc-b"] for g in gaps)


def test_unresolved_attached_policy_is_permission_gap(tmp_path):
    tf = _role("a", "svc-a", GOOD_TRUST) + '''
variable "pol" {}
resource "aws_iam_role_policy" "a_p" {
  role = aws_iam_role.a.id
  policy = var.pol
}
'''
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.PERMISSION_UNRESOLVED]
    # an inline policy is read with list-role-policies + get-role-policy, not the attached-policy listing
    assert [r.settle_cmds for r in recs] == [(("aws", "iam", "list-role-policies", "--role-name", "svc-a"),)]
    assert "list-attached" not in recs[0].evidence_needed and "get-role-policy" in recs[0].evidence_needed


def test_inline_policy_with_literal_name_gets_both_commands(tmp_path):
    tf = _role("a", "svc-a", GOOD_TRUST) + '''
variable "pol" {}
resource "aws_iam_role_policy" "a_p" {
  name = "inl-1"
  role = aws_iam_role.a.id
  policy = var.pol
}
'''
    [rec] = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.PERMISSION_UNRESOLVED]
    assert rec.settle_cmds == (("aws", "iam", "list-role-policies", "--role-name", "svc-a"),
                               ("aws", "iam", "get-role-policy", "--role-name", "svc-a", "--policy-name", "inl-1"))
    assert rec.settle_cmd == rec.settle_cmds[0]


def test_inline_policy_name_that_fails_validation_is_omitted(tmp_path):
    tf = _role("a", "svc-a", GOOD_TRUST) + '''
variable "pol" {}
resource "aws_iam_role_policy" "a_p" {
  name = "x y$(id)"
  role = aws_iam_role.a.id
  policy = var.pol
}
'''
    [rec] = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.PERMISSION_UNRESOLVED]
    assert rec.settle_cmds == (("aws", "iam", "list-role-policies", "--role-name", "svc-a"),)
    assert "$(id)" not in rec.evidence_needed


def test_gap_cmds_refuses_hostile_inline_values():
    for bad in HOSTILE:
        assert access.gap_cmds(Q.PERMISSION_UNRESOLVED, bad, "role", "", True, "ok") == ()
        got = access.gap_cmds(Q.PERMISSION_UNRESOLVED, "svc-a", "role", "", True, bad)
        assert all(bad not in c for c in got)


def test_arn_unresolved_has_no_command_it_reads_trusted_state():
    """terraform state show would run the scanned stack's backend and providers: the gap says what to read instead."""
    rec = access._record(None, access.Gap("aws_iam_role.x", "attachment principal not resolved", "m.tf", 3, Q.ARN_UNRESOLVED), True)  # pyright: ignore[reportArgumentType,reportPrivateUsage]
    assert rec.settle_cmd is None and "state or plan JSON you trust" in rec.evidence_needed


def test_arn_unresolved_refuses_an_address_that_is_not_plain():
    for bad in ("--help", "aws_iam_role.x; id", "$(id)", "a b.c", ""):
        rec = access._record(None, access.Gap(bad, "principal not resolved", "m.tf", 3, Q.ARN_UNRESOLVED), True)  # pyright: ignore[reportArgumentType,reportPrivateUsage]
        assert rec.settle_cmd is None and "no AWS call settles this" in rec.evidence_needed


def test_account_unresolved_settles_with_the_callers_account():
    assert access.gap_cmd(Q.ACCOUNT_UNRESOLVED, "") == ("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text")


def test_customer_managed_policy_arn_is_managed_gap(tmp_path):
    tf = _role("a", "svc-a", GOOD_TRUST) + f'''
resource "aws_iam_role_policy_attachment" "x" {{
  role = aws_iam_role.a.name
  policy_arn = "{ARN_OK}"
}}
'''
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.MANAGED_POLICY_UNKNOWN]
    assert [r.settle_cmds for r in recs] == [(("aws", "iam", "get-policy", "--policy-arn", ARN_OK),
                                              ("aws", "iam", "get-policy-version", "--policy-arn", ARN_OK, "--version-id", "<DefaultVersionId>"))]
    assert "DefaultVersionId" in recs[0].evidence_needed and "first call" in recs[0].evidence_needed


def test_unresolved_bucket_policy_gap_names_bucket(tmp_path):
    tf = '''
variable "pol" {}
resource "aws_s3_bucket" "b" { bucket = "data-bkt" }
resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.b.id
  policy = var.pol
}
'''
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.RESOURCE_POLICY_UNRESOLVED]
    assert recs and recs[0].settle_cmd is None and "bucket owner is unknown" in recs[0].evidence_needed  # who owns data-bkt is not in the code
    (tmp_path / "owned").mkdir()
    owned = 'provider "aws" { allowed_account_ids = ["123456789012"] }\n' + tf
    recs = [r for r in _records(_sync(tmp_path / "owned", owned)) if r.question is Q.RESOURCE_POLICY_UNRESOLVED]
    assert recs and recs[0].settle_cmd == ("aws", "s3api", "get-bucket-policy", "--bucket", "data-bkt",
                                           "--expected-bucket-owner", "123456789012")


def test_on_path_gaps_sort_first(tmp_path):
    # b can escalate (on path); z has an unresolved trust but nothing to reach (off path)
    tf = ('variable "trust" {}\n' + _role("z", "aaa-z", UNRES_TRUST) + _role("b", "zzz-b", UNRES_TRUST) + PUT.format(l="b"))
    recs = [r for r in _records(_sync(tmp_path, tf)) if r.question is Q.TRUST_UNRESOLVED]
    assert [r.on_path for r in recs] == [True, False]
    assert recs[0].resource == "aws_iam_role.b"  # sorts after z by name, first only because it is on path
    assert recs[0].rank_key < recs[1].rank_key


def test_coverage_json_has_access_causes_and_settle_action(tmp_path):
    tf = 'variable "trust" {}\n' + _role("b", "svc-b", UNRES_TRUST) + PUT.format(l="b")
    db = _sync(tmp_path, tf)
    conn = store.connect(db)
    try:
        payload = json.loads(coverage.render_coverage_json(coverage.build_coverage(conn)))
        md = coverage.render_coverage_markdown(payload)
    finally:
        conn.close()
    groups = {g["cause"]: g for g in payload["access_gaps"]["by_cause"]}
    assert groups["access_trust_unresolved"]["on_path"] >= 1
    assert "aws iam get-role --role-name svc-b" in groups["access_trust_unresolved"]["commands"]
    assert payload["best_action"]["cause"] == "access_trust_unresolved"
    assert "aws iam get-role --role-name svc-b" in payload["best_action"]["action"]
    assert "access_trust_unresolved" in md and "settle: aws iam get-role" in md
    assert all(c["cause"] in coverage.CAUSES for c in payload["access_gaps"]["by_cause"])


ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'


def _two_accounts() -> dict[str, str]:
    a = (ACCT + _role("a", "svc-a", UNRES_TRUST) + 'variable "trust" {}\n'
         + PUT.format(l="a").replace("iam:PutRolePolicy", "sts:AssumeRole").replace('Resource="*"', 'Resource="arn:aws:iam::999988887777:role/svc-b"')
         .replace("a_p", "a_assume"))
    b = ('provider "aws" {\n  allowed_account_ids = ["999988887777"]\n}\n'
         + _role("b", "svc-b", 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/svc-a"}, Action="sts:AssumeRole"}]})'))
    return {"main.tf": a + ('module "bm" {\n  source = "./bm"\n}\n'), "bm/main.tf": b}


def test_account_crossing_makes_gap_on_path(tmp_path):
    root = tmp_path / "tree"
    for name, body in _two_accounts().items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    recs = [r for r in _records(db) if r.resource == "aws_iam_role.a" and r.question is Q.TRUST_UNRESOLVED]
    assert recs and recs[0].on_path


def _prov(account: str) -> str:
    return f'provider "aws" {{\n  allowed_account_ids = ["{account}"]\n}}\n'


def _named_role(name: str, caller: str, account: str, assume: str = "") -> str:
    trust = (f'jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={{AWS="arn:aws:iam::{caller}"}}, '
             'Action="sts:AssumeRole"}]})')
    out = f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n  assume_role_policy = {trust}\n}}\n'
    if assume:
        out += (f'resource "aws_iam_role_policy" "{name}_go" {{\n  role = aws_iam_role.{name}.id\n  policy = jsonencode({{Version="2012-10-17", '
                f'Statement=[{{Effect="Allow", Action="sts:AssumeRole", Resource="{assume}"}}]}})\n}}\n')
    return out


def _unresolved_policy(name: str) -> str:
    return (f'resource "aws_iam_role_policy" "{name}_unk" {{\n  role = aws_iam_role.{name}.id\n  policy = var.pol\n}}\n')


def test_on_path_is_every_node_between_two_accounts_and_nothing_off_the_walk(tmp_path):
    # r1 (acct 1) -> r2 (acct 2) -> r3 (acct 3), each with an unresolved extra trust principal; d has one too and nobody reaches it
    a1, a2, a3 = "111122223333", "999988887777", "555566667777"
    extra = ', "arn:aws:iam::${var.acct}:role/x"'

    def role(name: str, caller: str, assume: str = "") -> str:
        trust = (f'jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={{AWS=["arn:aws:iam::{caller}"{extra}]}}, '
                 'Action="sts:AssumeRole"}]})')
        out = f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n  assume_role_policy = {trust}\n}}\n'
        if assume:
            out += (f'resource "aws_iam_role_policy" "{name}_go" {{\n  role = aws_iam_role.{name}.id\n  policy = jsonencode({{Version="2012-10-17", '
                    f'Statement=[{{Effect="Allow", Action="sts:AssumeRole", Resource="{assume}"}}]}})\n}}\n')
        return out

    main = (_prov(a1) + 'variable "acct" {}\nmodule "two" {\n  source = "./two"\n  acct = var.acct\n}\nmodule "three" {\n  source = "./three"\n  acct = var.acct\n}\n'
            + role("r1", f"{a2}:root", f"arn:aws:iam::{a2}:role/r2") + role("d", f"{a3}:root"))
    two = _prov(a2) + 'variable "acct" {}\n' + role("r2", f"{a1}:role/r1", f"arn:aws:iam::{a3}:role/r3")
    three = _prov(a3) + 'variable "acct" {}\n' + role("r3", f"{a2}:role/r2")
    root = tmp_path / "tree"
    for name, body in {"main.tf": main, "two/main.tf": two, "three/main.tf": three}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    on = {r.resource: r.on_path for r in _records(db)}
    assert on == {"aws_iam_role.r1": True, "module.two.aws_iam_role.r2": True, "module.three.aws_iam_role.r3": True, "aws_iam_role.d": False}
