"""B1: the emulator smoke's own logic, offline (a fake `aws` runner; no docker, no emulator)."""
from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from infragraph_slicer import emulator_smoke as es
from infragraph_slicer import iam, store
from infragraph_slicer.exposure import _Graph
from infragraph_slicer.tf_extractor import sync_root

ACCT = 'provider "aws" {\n  allowed_account_ids = ["111122223333"]\n}\n'


def _plan(tmp_path: Path, tf: str) -> es.SeedPlan:
    root = tmp_path / "t"
    root.mkdir()
    (root / "main.tf").write_text(ACCT + tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    conn = store.connect(db)
    try:
        return es.build_plan(_Graph(conn, set()))
    finally:
        conn.close()


def _stmt(**kw: object) -> iam.Statement:
    base: dict[str, object] = dict(effect="Allow", actions=[], not_actions=[], resources=[], principals=[], conditions={}, file="f", line=1)
    base.update(kw)
    return iam.Statement(**base)  # type: ignore[arg-type]


class Fake:
    """Records argv; answers sts, list and simulate calls from tables."""

    def __init__(self, account: str = es.EMULATOR_ACCOUNT, decisions: dict[str, str] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.account = account
        self.decisions = decisions or {}

    def __call__(self, argv: Sequence[str]) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        if argv[1:3] == ["sts", "get-caller-identity"]:
            return 0, json.dumps({"Account": self.account}), ""
        if argv[1:3] == ["iam", "simulate-principal-policy"]:
            names = argv[argv.index("--action-names") + 1:argv.index("--resource-arns")]
            return 0, json.dumps({"EvaluationResults": [{"EvalActionName": n, "EvalDecision": self.decisions.get(n, "implicitDeny")} for n in names]}), ""
        if argv[1:3] == ["iam", "list-roles"]:
            return 0, json.dumps({"Roles": [{"RoleName": "r1", "Path": "/"}, {"RoleName": "AWSServiceRoleForSupport", "Path": "/aws-service-role/support.amazonaws.com/"}]}), ""
        if argv[1:3] == ["iam", "list-users"]:
            return 0, json.dumps({"Users": [{"UserName": "emulator", "Path": "/"}]}), ""
        if argv[1:3] == ["iam", "list-policies"]:
            return 0, json.dumps({"Policies": [{"Arn": "arn:aws:iam::000000000000:policy/p"}]}), ""
        return 0, "{}", ""

    def verbs(self) -> list[str]:
        return [c[2] for c in self.calls if len(c) > 2]


def test_statement_json_round_trips_the_fields_iam_stores() -> None:
    doc = json.loads(es.policy_json([_stmt(actions=["s3:Get*"], resources=["*"], conditions={"StringEquals": {"aws:RequestedRegion": "us-east-1"}})]) or "")
    assert doc["Statement"][0] == {"Effect": "Allow", "Action": ["s3:Get*"], "Resource": ["*"],
                                   "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}


def test_a_statement_with_an_unresolved_value_is_never_seeded() -> None:
    assert es.policy_json([_stmt(actions=["s3:*"], resources=["*"], resources_unknown=True)]) is None
    assert es.policy_json([_stmt(actions=["s3:*"], resources=["*"], possible=True)]) is None
    assert es.policy_json([]) is None


def test_judge_confirmed_needs_every_required_and_one_other() -> None:
    allowed = {"iam:PassRole": "allowed", "lambda:CreateFunction": "allowed", "ec2:RunInstances": "implicitDeny"}
    assert es.judge(True, ["iam:PassRole"], ["lambda:CreateFunction", "ec2:RunInstances"], allowed)[0] == es.AGREE
    assert es.judge(True, ["iam:PassRole"], ["ec2:RunInstances"], allowed)[0] == es.DISAGREE
    assert es.judge(True, ["iam:PassRole"], ["lambda:CreateFunction"], {**allowed, "iam:PassRole": "implicitDeny"})[0] == es.DISAGREE


def test_judge_possible_never_disagrees_but_says_what_the_emulator_thinks() -> None:
    res, text = es.judge(False, [], ["iam:PutRolePolicy"], {"iam:PutRolePolicy": "implicitDeny"})
    assert res == es.INFO and "would confirm" not in text
    res, text = es.judge(False, [], ["iam:PutRolePolicy"], {"iam:PutRolePolicy": "allowed"})
    assert res == es.INFO and "would confirm" in text


def test_entry_split_finds_requires_for_the_passrole_entry() -> None:
    from infragraph_slicer import access
    entry = next(e for e in access.load_escalation() if e.requires)
    names = list(dict.fromkeys([*entry.requires, *entry.actions]))[:20]
    required, any_of = es.entry_split(names)
    assert required == list(entry.requires) and set(any_of) <= set(entry.actions)
    assert es.entry_split(["s3:GetObject"]) == ([], ["s3:GetObject"])


def test_plan_seeds_literal_policies_and_notes_what_it_could_not(tmp_path: Path) -> None:
    plan = _plan(tmp_path, '''
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PassRole", Resource="*"}]})
}
resource "aws_iam_role" "b" {
  name = "b"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "q" {
  name = "q"
  role = aws_iam_role.b.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:*", Resource=var.unknown}]})
}
''')
    a, b = plan.find("role", "a"), plan.find("role", "b")
    assert a is not None and a.complete and "p" in a.inline
    assert b is not None and not b.complete  # an unresolved resource is never guessed into a document


def test_seed_order_creates_policies_before_attaching_them_and_uses_only_validated_names(tmp_path: Path) -> None:
    plan = _plan(tmp_path, '''
resource "aws_iam_policy" "pol" {
  name = "pol"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:Get*", Resource="*"}]})
}
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy_attachment" "att" {
  role = aws_iam_role.a.name
  policy_arn = aws_iam_policy.pol.arn
}
resource "aws_iam_role" "bad" {
  name = "has space; rm -rf"
  assume_role_policy = "{}"
}
''')
    fake = Fake()
    es.Emu(fake).seed(plan)
    assert fake.verbs().index("create-policy") < fake.verbs().index("attach-role-policy")
    assert all("rm -rf" not in " ".join(c) for c in fake.calls)
    attach = next(c for c in fake.calls if c[2] == "attach-role-policy")
    assert attach[attach.index("--policy-arn") + 1] == "arn:aws:iam::000000000000:policy/pol"


def test_refuses_to_seed_when_the_caller_is_not_the_emulator_account() -> None:
    fake = Fake(account="123456789012")
    with pytest.raises(es.EmulatorError):
        es.Emu(fake).require_emulator()
    assert [c for c in fake.calls if c[1] == "iam"] == []


def test_cleanup_spares_the_emulators_built_ins() -> None:
    fake = Fake()
    es.Emu(fake).cleanup()
    deleted = [c for c in fake.calls if c[2].startswith("delete-")]
    names = [c[c.index("--role-name") + 1] for c in deleted if "--role-name" in c and c[2] == "delete-role"]
    assert names == ["r1"]
    assert not any("--user-name" in c and c[2] == "delete-user" for c in deleted)
    assert any(c[2] == "delete-policy" for c in deleted)


def test_simulate_goes_through_the_validated_template() -> None:
    fake = Fake(decisions={"iam:PassRole": "allowed"})
    emu = es.Emu(fake)
    assert emu.simulate("arn:aws:iam::000000000000:role/a", ["iam:PassRole"]) == {"iam:PassRole": "allowed"}
    assert emu.simulate("arn:aws:iam::000000000000:role/a b", ["iam:PassRole"]) is None
    assert emu.simulate("arn:aws:iam::000000000000:role/a", ["iam:PassRole; x"]) is None
    assert len([c for c in fake.calls if c[2] == "simulate-principal-policy"]) == 1


def test_a_failing_aws_call_is_an_emulator_error() -> None:
    def broken(argv: Sequence[str]) -> tuple[int, str, str]:
        return 255, "", "boom"
    with pytest.raises(es.EmulatorError):
        es.Emu(broken).call("iam", "list-roles")


def test_exit_status_is_nonzero_only_on_disagreement(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    rows = [es.Row("c", "simulate", "ACC001", "s", "confirmed", "e", es.AGREE), es.Row("c", "simulate", "ACC001", "s", "possible", "e", es.INFO),
            es.Row("c", "simulate", "ACC001", "s", "confirmed", "e", es.SKIP)]
    monkeypatch.setattr(es, "run_all", lambda *a, **k: rows)
    monkeypatch.setattr(es, "make_runner", lambda e: Fake())
    args = ["--endpoint", "https://127.0.0.1:9297", "--ca", str(ca)]
    assert es.main(args) == 0
    rows.append(es.Row("c", "simulate", "ACC001", "s", "confirmed", "e", es.DISAGREE))
    assert es.main(args) == 1
    monkeypatch.setattr(es, "run_all", lambda *a, **k: (_ for _ in ()).throw(es.EmulatorError("down")))
    assert es.main(args) == 2


def test_a_non_loopback_endpoint_is_refused(tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    assert es.main(["--endpoint", "https://example.com:9297", "--ca", str(ca)]) == 2


def test_an_inline_policy_without_a_name_argument_is_still_seeded(tmp_path: Path) -> None:
    plan = _plan(tmp_path, '''
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PassRole", Resource="*"}]})
}
''')
    a = plan.find("role", "a")
    assert a is not None and a.complete and list(a.inline) == ["tf-p"]


def test_managed_doc_reads_the_default_version_and_refuses_odd_arns() -> None:
    def run(argv: Sequence[str]) -> tuple[int, str, str]:
        if argv[2] == "get-policy":
            return 0, json.dumps({"Policy": {"DefaultVersionId": "v1"}}), ""
        return 0, json.dumps({"PolicyVersion": {"Document": {"Version": "2012-10-17", "Statement": []}}}), ""
    emu = es.Emu(run)
    assert json.loads(emu.managed_doc("arn:aws:iam::aws:policy/AdministratorAccess") or "")["Version"] == "2012-10-17"
    assert emu.managed_doc("arn:aws:iam::aws:policy/x y") is None


def test_unseed_removes_what_seed_wrote_and_nothing_else(tmp_path: Path) -> None:
    plan = _plan(tmp_path, '''
resource "aws_iam_policy" "pol" {
  name = "pol"
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:Get*", Resource="*"}]})
}
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PassRole", Resource="*"}]})
}
resource "aws_iam_role_policy_attachment" "att" {
  role = aws_iam_role.a.name
  policy_arn = aws_iam_policy.pol.arn
}
''')
    fake = Fake()
    es.Emu(fake).unseed(plan)
    assert fake.verbs() == ["delete-role-policy", "detach-role-policy", "delete-role", "delete-policy"]
