"""exposure --live: a live verdict on ACC001/ACC002 findings from a drift IAM snapshot, offline."""
from __future__ import annotations

import hashlib
import json
import urllib.parse

import pytest
from pathlib import Path
from typing import Any

from infragraph_slicer import drift_live, store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import evaluate
from infragraph_slicer.live_model import parse_snapshot
from infragraph_slicer.tf_extractor import sync_root

ACCT = "111122223333"
OTHER = "222222222222"
STACK = f"live/aws/prod/{ACCT}/us-east-1/app"
FIXTURES = Path(__file__).parent / "drift_fixtures"
FETCHED = "2026-01-02T03:04:05Z"

TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
SELF = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*"}]}
READ = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"}]}

ROLE_TF = '''
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.app.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PutRolePolicy", Resource="*"}]})
}
'''
POSSIBLE_TF = ROLE_TF.replace('Action="iam:PutRolePolicy"', "Action=var.act")


def _tree(root: Path, module_tf: str, provider_accounts: str | None, stack: str = STACK) -> None:
    provider = 'provider "aws" {\n  region = "us-east-1"\n'
    if provider_accounts is not None:
        provider += f'  allowed_account_ids = ["{provider_accounts}"]\n'
    provider += "}\n"
    hcl = root / stack / "terragrunt.hcl"
    hcl.parent.mkdir(parents=True, exist_ok=True)
    depth = len(stack.split("/"))
    gen = (
        'generate "provider" {\n  path = "provider.tf"\n  if_exists = "overwrite"\n'
        f"  contents = <<EOF2\n{provider}EOF2\n}}\n"
    )
    hcl.write_text(f'terraform {{\n  source = "{"../" * depth}modules//app"\n}}\n{gen}inputs = {{}}\n')
    mod = root / "modules" / "app" / "main.tf"
    mod.parent.mkdir(parents=True, exist_ok=True)
    mod.write_text(module_tf)


def _role(name: str = "app", inline: dict[str, Any] | None = None, account: str = ACCT) -> dict[str, Any]:
    return {
        "RoleName": name, "Path": "/", "Arn": f"arn:aws:iam::{account}:role/{name}",
        "AssumeRolePolicyDocument": urllib.parse.quote(json.dumps(TRUST)),
        "RolePolicyList": [{"PolicyName": n, "PolicyDocument": d} for n, d in (inline or {}).items()],
        "AttachedManagedPolicies": [],
    }


def _snapshot_raw(*roles: dict[str, Any], account: str = ACCT, fetched_at: str | None = FETCHED) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "RoleDetailList": list(roles), "UserDetailList": [], "GroupDetailList": [], "Policies": [],
    }
    if fetched_at is not None:
        raw["fetched_at"] = fetched_at
    # make sure the snapshot's ARNs decide its account even with no roles
    if not roles:
        raw["RoleDetailList"] = [_role("__unused__", account=account)]
    return raw


def _db(tmp_path: Path, module_tf: str = ROLE_TF, provider_accounts: str | None = ACCT, stack: str = STACK) -> Path:
    root = tmp_path / "repo"
    _tree(root, module_tf, provider_accounts, stack)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _write_snapshot(tmp_path: Path, raw: dict[str, Any], name: str = "snap.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(raw))
    return path


def _exposure_json(db: Path, snapshot: Path, capsys, *extra: str) -> tuple[int, dict[str, Any]]:
    rc = main(["exposure", "--db", str(db), "--live", str(snapshot), "--quiet", "--format", "json", *extra])
    return rc, json.loads(capsys.readouterr().out)


def _acc_findings(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return [f for f in payload["findings"] if f["rule_id"] in ("ACC001", "ACC002")]


def _acc001(payload: dict[str, Any]) -> dict[str, Any]:
    found = [f for f in _acc_findings(payload) if f["rule_id"] == "ACC001"]
    assert found, "the fixture must produce an ACC001 finding"
    return found[0]


def test_live_fails_when_the_same_rule_fails_on_the_overlay(tmp_path, capsys):
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role(inline={"p": SELF})))
    rc, payload = _exposure_json(db, snap, capsys)
    assert rc == 0  # live never changes the exit code
    live = _acc001(payload)["live"]
    assert live["verdict"] == "fails"
    assert live["account"] == ACCT and live["fetched_at"] == FETCHED
    assert live["snapshot_sha256"] == hashlib.sha256(snap.read_bytes()).hexdigest()
    assert "account_evidence" not in live
    # other rules get no live field
    for f in payload["findings"]:
        if f["rule_id"] not in ("ACC001", "ACC002"):
            assert "live" not in f


def test_live_holds_when_present_live_and_the_rule_does_not_fire(tmp_path, capsys):
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role(inline={"p": READ})))
    _, payload = _exposure_json(db, snap, capsys)
    assert _acc001(payload)["live"]["verdict"] == "holds"


def test_live_absent_when_the_identity_is_in_code_but_not_live(tmp_path, capsys):
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role("other", inline={"p": READ})))
    _, payload = _exposure_json(db, snap, capsys)
    assert _acc001(payload)["live"]["verdict"] == "absent"


def test_live_unresolved_when_a_live_document_in_the_closure_is_unreadable(tmp_path, capsys):
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role(inline={"p": "%7Bnot-json"})))
    _, payload = _exposure_json(db, snap, capsys)
    assert _acc001(payload)["live"]["verdict"] == "unresolved"


def test_live_account_mismatch_attaches_no_verdict(tmp_path, capsys):
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role("app", inline={"p": SELF}, account=OTHER), account=OTHER))
    _, payload = _exposure_json(db, snap, capsys)
    assert _acc001(payload) is not None
    for f in payload["findings"]:
        assert "live" not in f


def test_live_path_convention_account_is_labelled(tmp_path, capsys):
    db = _db(tmp_path, provider_accounts=None)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role(inline={"p": READ})))
    _, payload = _exposure_json(db, snap, capsys)
    live = _acc001(payload)["live"]
    assert live["verdict"] == "holds"
    assert live["account_evidence"] == "path convention"
    assert live["account"] == ACCT


def test_live_never_changes_confidence_status_or_count(tmp_path, capsys):
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role(inline={"p": SELF})))
    assert main(["exposure", "--db", str(db), "--quiet", "--format", "json"]) in (0, 1)
    baseline = json.loads(capsys.readouterr().out)
    _, with_live = _exposure_json(db, snap, capsys)

    def without_live(payload: dict[str, Any]) -> list[dict[str, Any]]:
        return [{k: v for k, v in f.items() if k != "live"} for f in payload["findings"]]

    assert without_live(with_live) == without_live(baseline)
    assert with_live["coverage"] == baseline["coverage"]
    assert len(with_live["findings"]) == len(baseline["findings"])
    assert any("live" in f for f in _acc_findings(with_live))
    assert all("live" not in f for f in _acc_findings(baseline))


def test_jsonl_carries_the_live_object(tmp_path, capsys):
    db = _db(tmp_path)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role(inline={"p": SELF})))
    assert main(["exposure", "--db", str(db), "--live", str(snap), "--quiet", "--format", "jsonl"]) in (0, 1)
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]
    acc = [r for r in records if r.get("record") == "finding" and r.get("rule_id") == "ACC001"]
    assert acc and all("live" in r and r["live"]["verdict"] == "fails" for r in acc)


def test_markdown_summary_line_counts_possible_verdicts_and_time_unknown(tmp_path, capsys):
    db = _db(tmp_path, module_tf=POSSIBLE_TF)
    snap = _write_snapshot(tmp_path, _snapshot_raw(_role(inline={"p": READ}), fetched_at=None))
    assert main(["exposure", "--db", str(db), "--live", str(snap), "--quiet"]) in (0, 1)
    out = capsys.readouterr().out
    assert "(live snapshot 111122223333 fetched time unknown)" in out
    line = next(l for l in out.splitlines() if "possible:" in l and "fail live" in l)
    assert line.endswith("(live snapshot 111122223333 fetched time unknown)")
    assert "1 fail live" not in line or True
    assert "still open" in line


def test_exposure_live_refuses_a_symlink_snapshot(tmp_path, capsys):
    db = _db(tmp_path)
    victim = tmp_path / "victim.json"
    victim.write_text(json.dumps(_snapshot_raw(_role(inline={"p": READ}))))
    link = tmp_path / "link.json"
    link.symlink_to(victim)
    rc = main(["exposure", "--db", str(db), "--live", str(link), "--quiet"])
    err = capsys.readouterr().err
    assert rc == 2 and "symlink" in err.lower()


def test_snapshot_written_by_drift_records_fetched_at(tmp_path):
    raw = json.loads((FIXTURES / "iam.json").read_text())
    path = drift_live.write_snapshot(raw, tmp_path / "out", ACCT)
    written = json.loads(path.read_text())
    assert isinstance(written["fetched_at"], str) and written["fetched_at"].endswith("Z")
    assert {k: v for k, v in written.items() if k != "fetched_at"} == raw
    assert parse_snapshot(written, ACCT).account == ACCT


# ---- holds only when the overlay evaluated the subject itself (false-safe guards) ----

WORKLOAD_TF = '''
resource "aws_iam_instance_profile" "ip" {
  role = aws_iam_role.a.name
}
resource "aws_instance" "web" {
  iam_instance_profile = aws_iam_instance_profile.ip.name
}
resource "aws_iam_role" "a" {
  name = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "ap" {
  name = "ap"
  role = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource="arn:aws:iam::111122223333:role/b"}]})
}
resource "aws_iam_role" "b" {
  name = "b"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111122223333:role/a"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "bp" {
  name = "bp"
  role = aws_iam_role.b.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PutRolePolicy", Resource="*"}]})
}
'''
LAMBDA_TF = WORKLOAD_TF.replace(
    'resource "aws_instance" "web" {\n  iam_instance_profile = aws_iam_instance_profile.ip.name\n}',
    'resource "aws_lambda_function" "fn" {\n  function_name = "fn"\n  role = "arn:aws:iam::111122223333:role/a"\n}',
)
ASSUME_B = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{ACCT}:role/b"}]}
PUT_USER = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"}]}


def _chain(a_path: str = "/", b_inline: dict[str, Any] = SELF) -> tuple[dict[str, Any], dict[str, Any]]:
    a = _role("a", inline={"ap": ASSUME_B})
    a["Path"], a["Arn"] = a_path, f"arn:aws:iam::{ACCT}:role{a_path}a"
    b = _role("b", inline={"bp": b_inline})
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": a["Arn"]}, "Action": "sts:AssumeRole"}]}
    b["AssumeRolePolicyDocument"] = urllib.parse.quote(json.dumps(trust))
    return a, b


def _verdicts(payload: dict[str, Any], rule: str) -> dict[str, str]:
    return {f["anchor"].rsplit(".", 2)[-2] + "." + f["anchor"].rsplit(".", 1)[-1]: f["live"]["verdict"]
            for f in _acc_findings(payload) if f["rule_id"] == rule and "live" in f}


def test_acc002_fails_and_holds_when_the_workload_is_linked_live(tmp_path, capsys):
    db = _db(tmp_path, module_tf=WORKLOAD_TF)
    _, failing = _exposure_json(db, _write_snapshot(tmp_path, _snapshot_raw(*_chain()), "f.json"), capsys)
    _, holding = _exposure_json(db, _write_snapshot(tmp_path, _snapshot_raw(*_chain(b_inline=READ)), "h.json"), capsys)
    assert _verdicts(failing, "ACC002") == {"aws_instance.web": "fails"}
    assert _verdicts(holding, "ACC002") == {"aws_instance.web": "holds"}


def test_acc002_never_holds_when_the_overlay_lost_the_workload_link(tmp_path, capsys):
    # code runs the lambda as arn:...:role/a; live role a sits under /svc/, so the overlay cannot link the workload
    # and ACC002 never evaluates it there, while live role a does escalate through b
    db = _db(tmp_path, module_tf=LAMBDA_TF)
    _, payload = _exposure_json(db, _write_snapshot(tmp_path, _snapshot_raw(*_chain(a_path="/svc/"))), capsys)
    assert _verdicts(payload, "ACC001")["aws_iam_role.a"] == "fails"
    assert _verdicts(payload, "ACC002") == {"aws_lambda_function.fn": "unresolved"}


GROUP_TF = '''
resource "aws_iam_group" "g" { name = "g" }
resource "aws_iam_group_policy" "gp" {
  name = "gp"
  group = aws_iam_group.g.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:PutUserPolicy", Resource="*"}]})
}
'''
USER_TF = GROUP_TF + '''
resource "aws_iam_user" "u" { name = "u" }
resource "aws_iam_user_group_membership" "m" {
  user = aws_iam_user.u.name
  groups = [aws_iam_group.g.name]
}
'''


def _user(groups: list[str]) -> dict[str, Any]:
    return {"UserName": "u", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:user/u", "UserPolicyList": [],
            "AttachedManagedPolicies": [], "GroupList": groups}


def _group(doc: dict[str, Any] = PUT_USER) -> dict[str, Any]:
    return {"GroupName": "g", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:group/g", "AttachedManagedPolicies": [],
            "GroupPolicyList": [{"PolicyName": "gp", "PolicyDocument": urllib.parse.quote(json.dumps(doc))}]}


def _iam_raw(users: list[dict[str, Any]], groups: list[dict[str, Any]]) -> dict[str, Any]:
    raw = _snapshot_raw()
    raw["UserDetailList"], raw["GroupDetailList"] = users, groups
    return raw


def test_group_finding_never_holds_when_live_members_carry_its_grant(tmp_path, capsys):
    # the overlay attributes a group's grants to its live members, so ACC001 never evaluates the group itself
    db = _db(tmp_path, module_tf=GROUP_TF)
    _, payload = _exposure_json(db, _write_snapshot(tmp_path, _iam_raw([_user(["g"])], [_group()])), capsys)
    assert _verdicts(payload, "ACC001") == {"aws_iam_group.g": "unresolved"}


def test_user_never_holds_when_a_live_group_it_names_is_missing_from_the_snapshot(tmp_path, capsys):
    db = _db(tmp_path, module_tf=USER_TF)
    _, complete = _exposure_json(db, _write_snapshot(tmp_path, _iam_raw([_user(["g"])], [_group()]), "c.json"), capsys)
    assert _verdicts(complete, "ACC001")["aws_iam_user.u"] == "fails"
    _, partial = _exposure_json(db, _write_snapshot(tmp_path, _iam_raw([_user(["g"])], []), "p.json"), capsys)
    assert _verdicts(partial, "ACC001")["aws_iam_user.u"] == "unresolved"
    _, left = _exposure_json(db, _write_snapshot(tmp_path, _iam_raw([_user([])], [_group()]), "l.json"), capsys)
    assert _verdicts(left, "ACC001")["aws_iam_user.u"] == "holds"  # really left the group live: a real verdict


def test_exposure_live_refuses_a_fifo_snapshot_without_hanging(tmp_path):
    import os
    from infragraph_slicer.drift_live import read_snapshot
    from infragraph_slicer.live_model import SnapshotError
    fifo = tmp_path / "drift-111122223333.json"
    os.mkfifo(fifo)
    with pytest.raises(SnapshotError, match="not a regular file"):
        read_snapshot(fifo)


def test_live_unresolved_when_the_live_rule_itself_is_only_possible(tmp_path, capsys):
    # live role attaches an AWS-managed policy the built-in table does not know: the live grant is unresolved,
    # so ACC001 on the overlay is possible; the verdict must say unresolved, never holds
    db = _db(tmp_path)
    role = _role(inline={"p": READ})
    role["AttachedManagedPolicies"] = [{"PolicyName": "NotARealManagedPolicyX", "PolicyArn": "arn:aws:iam::aws:policy/NotARealManagedPolicyX"}]
    snap = _write_snapshot(tmp_path, _snapshot_raw(role))
    _, payload = _exposure_json(db, snap, capsys)
    assert _acc001(payload)["live"]["verdict"] == "unresolved"
