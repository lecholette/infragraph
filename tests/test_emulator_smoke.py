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
    assert res == es.INFO and text.endswith(es.EMU_DENIED) and "would confirm" not in text
    res, text = es.judge(False, [], ["iam:PutRolePolicy"], {"iam:PutRolePolicy": "allowed"})
    assert res == es.INFO and text.endswith(es.WOULD_CONFIRM)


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
    assert es.main(args) == 2  # a confirmed finding was skipped: incomplete, not a pass
    rows.pop()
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


def _row(conf: str, result: str, case: str = "c", subject: str = "s") -> es.Row:
    return es.Row(case, "simulate", "ACC001", subject, conf, "e", result)


def _main_with(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, rows: list[es.Row]) -> int:
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    monkeypatch.setattr(es, "run_all", lambda *a, **k: rows)
    monkeypatch.setattr(es, "make_runner", lambda e: Fake())
    return es.main(["--endpoint", "https://127.0.0.1:9297", "--ca", str(ca)])


def test_a_run_that_compared_nothing_is_not_success(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert _main_with(monkeypatch, tmp_path, []) == 2
    assert _main_with(monkeypatch, tmp_path, [_row("confirmed", es.SKIP)]) == 2
    assert _main_with(monkeypatch, tmp_path, [_row("possible", es.INFO)]) == 2


def test_a_skipped_confirmed_finding_is_not_success(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert _main_with(monkeypatch, tmp_path, [_row("confirmed", es.AGREE), _row("confirmed", es.SKIP)]) == 2
    assert _main_with(monkeypatch, tmp_path, [_row("confirmed", es.AGREE), _row("possible", es.SKIP)]) == 0


def test_a_disagreement_still_wins_over_the_incomplete_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert _main_with(monkeypatch, tmp_path, [_row("confirmed", es.DISAGREE), _row("confirmed", es.SKIP)]) == 1


def test_summary_tallies_each_check_separately_and_splits_possible_by_the_emulators_answer() -> None:
    rows = [
        es.Row("c", "simulate", "ACC001", "x", "confirmed", "allowed 3/3", es.AGREE),
        es.Row("c", "analyzer", "ACC001", "x", "confirmed", "grants", es.AGREE),
        es.Row("c", "simulate", "ACC001", "y", "possible", "allowed 3/3; " + es.WOULD_CONFIRM, es.INFO),
        es.Row("c", "simulate", "ACC001", "z", "possible", "allowed 0/3; " + es.EMU_DENIED, es.INFO),
        es.Row("c", "analyzer", "ACC001", "z", "possible", "no grant; " + es.EMU_DENIED, es.INFO),
        es.Row("c", "no-finding", "ACC001", "role n", "no ACC001", "denied", es.AGREE),
    ]
    out = es.summarize(rows)
    assert "simulate: agree 1 DISAGREE 0" in out and "analyzer: agree 1 DISAGREE 0" in out
    assert "no-finding: agree 1 DISAGREE 0" in out
    assert "simulate 1 would confirm / 1 denied" in out and "analyzer 0 would confirm / 1 denied" in out
    assert "info" not in out  # no neutral bucket


def test_only_finding_comparisons_count_as_compared(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    drift_only = [es.Row("drift_fixture", "drift", "-", "s", "all match", "exit 0", es.AGREE),
                  es.Row("c", "no-finding", "ACC001", "role n", "no ACC001", "denied", es.AGREE)]
    assert _main_with(monkeypatch, tmp_path, drift_only) == 2
    assert _main_with(monkeypatch, tmp_path, [*drift_only, es.Row("c", "role-caps", "ACC002", "s", "confirmed", "e", es.AGREE)]) == 0


def test_cases_that_were_not_compared_are_listed_as_skips(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    (corpus / "plain").mkdir(parents=True)
    (corpus / "plain" / "main.tf").write_text(ACCT)
    (corpus / "plain" / "expect.json").write_text("{}")
    (corpus / "delta" / "base").mkdir(parents=True)
    (corpus / "delta" / "head").mkdir(parents=True)
    (corpus / "delta" / "expect.json").write_text("{}")
    (corpus / "delta" / "base" / "main.tf").write_text(ACCT)
    (corpus / "delta" / "head" / "main.tf").write_text(ACCT)
    rows = es.run_all([corpus], None, es.Emu(Fake()), "https://127.0.0.1:9297", "x")
    skips = {r.case: r.emulator for r in rows if r.check == "case"}
    assert "plain" in skips and "delta" in skips
    assert "two trees" in skips["delta"] and "nothing to compare" in skips["plain"]


NEAR_MISS = Path(__file__).parent / "emulator" / "cases"


def test_near_miss_case_holds_no_acc001_for_the_scoped_roles(tmp_path: Path) -> None:
    """The premise of the deny rows: infragraph itself reports no ACC001 on these roles (replay expect.json)."""
    from infragraph_slicer.cli import main
    assert main(["replay", str(NEAR_MISS)]) == 0


def test_an_identity_with_no_acc001_must_be_denied_by_the_emulator() -> None:
    rows = es.run_all([NEAR_MISS], None, es.Emu(Fake()), "https://127.0.0.1:9297", "x")
    neg = {r.subject: r for r in rows if r.check == "no-finding"}
    assert {"role ig-near-passrole", "role ig-near-launch"} <= set(neg)
    assert all(r.result == es.AGREE and r.infragraph == "no ACC001" for r in neg.values())
    assert "role ig-near-denied" not in neg  # infragraph reports (possible) ACC001 there: compared as a finding


def test_an_infragraph_false_negative_shows_as_disagree() -> None:
    """If the emulator lets a role with no ACC001 finish an escalation entry, infragraph missed it."""
    fake = Fake(decisions={"iam:PassRole": "allowed", "lambda:CreateFunction": "allowed"})
    rows = es.run_all([NEAR_MISS], None, es.Emu(fake), "https://127.0.0.1:9297", "x")
    bad = [r for r in rows if r.check == "no-finding" and r.result == es.DISAGREE]
    assert bad and all("ESC-PASSROLE-COMPUTE" in r.emulator for r in bad)


def test_acc002_rows_name_the_verified_role_and_say_the_hop_is_not_tested(tmp_path: Path) -> None:
    from infragraph_slicer.exposure import Finding
    plan = es.SeedPlan(identities=[es.SeedIdentity("role", "admin", "/", inline={"p": "{}"})])
    cmd = ["aws", "iam", "simulate-principal-policy", "--policy-source-arn", "arn:aws:iam::111122223333:role/admin",
           "--action-names", "iam:PutRolePolicy", "--resource-arns", "*"]
    f = Finding("ACC002", "high", "t", "aws_lambda_function.fn", [], "r", access={"simulate_cmd": cmd})
    rows = es.check_findings("c", [f], plan, es.Emu(Fake(decisions={"iam:PutRolePolicy": "allowed"})))
    assert [r.check for r in rows] == ["role-caps"]
    assert "role/admin" in rows[0].subject and "hop not tested" in rows[0].subject


def test_a_role_flagged_only_through_another_holder_gets_no_deny_row(tmp_path: Path) -> None:
    """oidc_ci_reaches_admin: ACC001 is anchored on `ci`, but the grant is held by `admin`. `ci` holds nothing itself,
    so a deny row for it would claim infragraph said "no ACC001" when it reported one."""
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "c").symlink_to(Path(__file__).parent / "incidents" / "oidc_ci_reaches_admin")
    rows = es.run_all([corpus], None, es.Emu(Fake()), "https://127.0.0.1:9297", "x")
    assert not [r for r in rows if r.check == "no-finding" and r.subject == "role ci"]


def test_aws_managed_documents_and_analyzer_verdicts_are_asked_once() -> None:
    fake = Fake()
    emu = es.Emu(fake)
    for _ in range(3):
        emu.managed_doc("arn:aws:iam::aws:policy/AdministratorAccess")
        emu.grants('{"Version": "2012-10-17"}', ["iam:PutRolePolicy"])
    assert fake.verbs().count("get-policy") == 1 and fake.verbs().count("check-access-not-granted") == 1
    emu.managed_doc("arn:aws:iam::000000000000:policy/mine")
    emu.managed_doc("arn:aws:iam::000000000000:policy/mine")
    assert fake.verbs().count("get-policy") == 3  # customer policies are re-seeded per case: never cached


CHOICE_TF = '''
variable "use_read" {
  default = true
}
data "aws_iam_policy_document" "read" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}
resource "aws_iam_policy" "choice" {
  name   = "choice"
  policy = var.use_read ? data.aws_iam_policy_document.read.json : data.aws_iam_policy_document.trust.json
}
resource "aws_iam_role" "a" {
  name               = "a"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.a.name
  policy_arn = aws_iam_policy.choice.arn
}
resource "aws_iam_role" "b" {
  name               = "b"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
resource "aws_iam_role_policy" "b" {
  name   = "pick"
  role   = aws_iam_role.b.id
  policy = var.use_read ? data.aws_iam_policy_document.read.json : data.aws_iam_policy_document.trust.json
}
'''


def test_a_choice_between_documents_is_never_seeded_as_their_union(tmp_path: Path) -> None:
    plan = _plan(tmp_path, CHOICE_TF)
    arn = f"arn:aws:iam::{es.EMULATOR_ACCOUNT}:policy/choice"
    assert arn not in plan.policies  # seeding both branches as one document is a policy no one wrote
    assert "chooses between" in plan.unseeded[arn][1]
    a, b = plan.find("role", "a"), plan.find("role", "b")
    assert a is not None and not a.complete and a.attached == []
    assert any("choice" in n and "chooses between" in n for n in a.notes), a.notes
    assert b is not None and not b.complete and b.inline == {}
    assert any("chooses between" in n for n in b.notes), b.notes
    assert a.trust is not None and b.trust is not None  # a whole document is still read


def test_an_unseeded_policy_is_a_skip_row_and_an_identity_using_it_is_never_compared(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    (corpus / "choice").mkdir(parents=True)
    (corpus / "choice" / "main.tf").write_text(ACCT + CHOICE_TF)
    (corpus / "choice" / "expect.json").write_text("{}")
    fake = Fake()
    rows = es.run_all([corpus], None, es.Emu(fake), "https://127.0.0.1:9297", "x")
    seeds = [r for r in rows if r.check == "seed"]
    assert [(r.subject, r.result) for r in seeds] == [("policy choice", es.SKIP)]
    assert "chooses between" in seeds[0].emulator
    assert not any(c[2] == "create-policy" for c in fake.calls if len(c) > 2)
    assert {r.subject: r.result for r in rows if r.check == "no-finding"} == {"role a": es.SKIP, "role b": es.SKIP}


def test_a_condition_key_that_is_still_an_interpolation_is_never_seeded() -> None:
    # Statement.holes() calls it a hole (exposure says the same of an OIDC `sub` key); seeding it would hand the
    # emulator a key no one can evaluate (the real smoke failed create-role on exactly this)
    cond = {"StringEquals": {"${var.issuer}:sub": ["system:serviceaccount:app:web"]}}
    assert es.policy_json([_stmt(actions=["sts:AssumeRoleWithWebIdentity"], conditions=cond)]) is None
    assert es.policy_json([_stmt(actions=["sts:AssumeRoleWithWebIdentity"], conditions={"StringEquals": {"aws:SourceAccount": ["1"]}})])


def test_a_principal_that_waits_for_the_caller_account_is_never_seeded() -> None:
    # `arn:aws:iam::${data.aws_caller_identity.current.account_id}:root` is kept as an account ARN to fill in, not a
    # principal: writing the statement without it is a trust policy with no Principal (the emulator refused create-role)
    held = [{"prefix": "arn:aws:iam::", "suffix": ":root", "source": "data.aws_caller_identity.current.account_id"}]
    assert es.policy_json([_stmt(actions=["sts:AssumeRole"], account_arns=held)]) is None
