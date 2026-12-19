"""drift CLI end to end: --from (offline, zero aws calls), live via the fake aws, output shape, exit codes."""
from __future__ import annotations

import json
import os
import stat
import sys
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import deploy, store
from infragraph_slicer.cli import main
from infragraph_slicer.tf_extractor import sync_root

ACCT = "111122223333"
FAKE = Path(__file__).parent / "fakeaws" / "aws"
TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
TF = '''
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy_attachment" "ro" {
  role = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
'''
RO = "arn:aws:iam::aws:policy/ReadOnlyAccess"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def role(name: str = "app", attached: tuple[str, ...] = (RO,), inline: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "RoleName": name, "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:role/{name}",
        "AssumeRolePolicyDocument": urllib.parse.quote(json.dumps(TRUST)),
        "RolePolicyList": [{"PolicyName": n, "PolicyDocument": d} for n, d in (inline or {}).items()],
        "AttachedManagedPolicies": [{"PolicyName": a.rsplit("/", 1)[1], "PolicyArn": a} for a in attached],
    }


def snap(*roles: dict[str, Any]) -> dict[str, Any]:
    return {"RoleDetailList": list(roles), "UserDetailList": [], "GroupDetailList": [], "Policies": []}


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "main.tf").write_text(TF)
    return root


def write(tmp_path: Path, raw: dict[str, Any], name: str = "s.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(raw))
    return p


def drift(argv: list[str], capsys) -> tuple[int, str, str]:
    rc = main(["drift", *argv])
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def test_from_match_exits_0_and_makes_zero_aws_calls(tmp_path, tree, capsys, monkeypatch):
    empty = tmp_path / "emptybin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))  # no aws anywhere: any call would be a FileNotFoundError, exit 2
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, snap(role())))], capsys)
    assert rc == 0, out
    assert "no drift found" in out and f"account {ACCT}" in out


def test_from_extra_admin_is_drift_exit_1(tmp_path, tree, capsys):
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, snap(role(attached=(RO, ADMIN))))), "--json"], capsys)
    assert rc == 1
    payload = json.loads(out)
    assert payload["exit"] == 1
    assert any(i["kind"] == "role" and i["name"] == "app" and i["status"] == "drift" for i in payload["items"])


def test_json_schema_keys_are_stable(tmp_path, tree, capsys):
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, snap(role()))), "--json"], capsys)
    p = json.loads(out)
    assert sorted(p) == ["account", "controls", "exit", "incomplete", "items", "live_only_classes", "needs_a_look", "rules", "schema", "snapshot", "summary", "unattributed", "unplaced"]
    assert p["schema"] == 1 and p["snapshot"] == {"origin": "file"}
    assert sorted(p["summary"]["role"]) == ["code_only", "drift", "live_only", "match", "unresolved"]
    assert p["summary"]["role"]["match"] == 1
    assert all(sorted(i) == ["detail", "facet", "kind", "name", "status"] for i in p["items"])  # "class" appears only on live-only identities
    assert all(sorted(c) == ["identity", "live", "relation", "rule", "source"] for c in p["controls"])
    assert out == json.dumps(p, separators=(",", ":"), sort_keys=True) + "\n"


def test_database_source_works_like_a_root(tmp_path, tree, capsys):
    db = tmp_path / "g.db"
    sync_root(tree, db)
    rc, out, _ = drift([str(db), "--from", str(write(tmp_path, snap(role())))], capsys)
    assert rc == 0, out


def test_live_only_selfgrant_role_is_a_live_control_failure_exit_1(tmp_path, tree, capsys):
    selfgrant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": f"arn:aws:iam::{ACCT}:role/ops"}]}
    raw = snap(role(), role("ops", attached=(), inline={"p": selfgrant}))
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, raw)), "--json"], capsys)
    p = json.loads(out)
    assert rc == 1
    assert any(c["rule"] == "ACC001" and c["identity"] == "role:ops" and c["live"] == "fails" for c in p["controls"])


def test_unresolved_source_exits_3_and_says_incomplete(tmp_path, capsys):
    root = tmp_path / "t"
    root.mkdir()
    (root / "main.tf").write_text(TF.replace('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="ec2.amazonaws.com"}, Action="sts:AssumeRole"}]})', "var.trust"))
    rc, out, _ = drift([str(root), "--from", str(write(tmp_path, snap(role())))], capsys)
    assert rc == 3
    assert "INCOMPLETE" in out and "unresolved role app" in out
    assert "match role app" not in out
    why = "source policy is not one document: the value is var.trust, which does not resolve to a document here"
    assert f"Unresolved by reason: {why} x1." in out  # identity and trust facets of one role count once
    assert f"- unresolved role app [trust] {why}" in out
    rc, out, _ = drift([str(root), "--from", str(write(tmp_path, snap(role()))), "--json"], capsys)
    p = json.loads(out)
    assert rc == 3 and p["summary"]["unresolved_by_reason"] == {why: 1}


@pytest.mark.parametrize("argv_extra", [["--account", "222222222222"]])
def test_from_with_a_different_account_is_exit_2(tmp_path, tree, capsys, argv_extra):
    rc, _, err = drift([str(tree), "--from", str(write(tmp_path, snap(role()))), *argv_extra], capsys)
    assert rc == 2 and "222222222222" in err


def test_bad_snapshot_and_bad_source_are_exit_2(tmp_path, tree, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert drift([str(tree), "--from", str(bad)], capsys)[0] == 2
    wrong = write(tmp_path, {"hello": 1}, "wrong.json")
    assert drift([str(tree), "--from", str(wrong)], capsys)[0] == 2
    assert drift([str(tmp_path / "nope"), "--from", str(write(tmp_path, snap(role())))], capsys)[0] == 2
    assert drift([str(tree), "--from", str(tmp_path / "missing.json")], capsys)[0] == 2


def test_terminal_control_chars_in_names_never_reach_output(tmp_path, tree, capsys):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    raw = snap(role(inline={"x\x1b[31my\nINJECT": doc}))
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, raw))], capsys)
    assert rc == 1 and "live-only role app" in out  # the run happened; the name is what is hostile
    assert "\x1b" not in out and "\nINJECT" not in out and "INJECT" in out
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, raw)), "--json"], capsys)
    assert rc == 1 and "\x1b" not in out


def test_verify_is_an_alias_of_drift(tmp_path, tree, capsys):
    rc = main(["verify", str(tree), "--from", str(write(tmp_path, snap(role())))])
    assert rc == 0 and "no drift found" in capsys.readouterr().out


def test_live_requires_account(tmp_path, tree, capsys):
    rc, _, err = drift([str(tree)], capsys)
    assert rc == 2 and "--account" in err
    with pytest.raises(SystemExit):
        main(["drift", str(tree), "--account", "123"])


@pytest.fixture
def fake(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "aws").write_text(FAKE.read_text().replace("#!/usr/bin/env python3", f"#!{sys.executable}", 1))
    (bindir / "aws").chmod(0o755)
    log = tmp_path / "calls.log"

    def configure(raw: dict[str, Any], caller: str = ACCT, **extra: Any) -> None:
        cfg = {"log": str(log), "sts_stdout": json.dumps({"Account": caller, "Arn": f"arn:aws:iam::{caller}:user/u", "UserId": "X"}),
               "iam_stdout": json.dumps(raw), **extra}
        (bindir / "fakeaws.json").write_text(json.dumps(cfg))

    monkeypatch.setenv("PATH", str(bindir))
    for key in [k for k in os.environ if k.startswith("AWS_")]:
        monkeypatch.delenv(key)
    calls = lambda: [json.loads(x)["argv"] for x in log.read_text().splitlines()] if log.exists() else []  # noqa: E731
    return configure, calls


def test_live_run_makes_exactly_two_calls_and_writes_a_0600_snapshot(tmp_path, tree, capsys, fake):
    configure, calls = fake
    configure(snap(role(attached=(RO, ADMIN))))
    out_dir = tmp_path / "out"
    rc, out, err = drift([str(tree), "--account", ACCT, "--out", str(out_dir), "--json"], capsys)
    assert rc == 1 and json.loads(out)["snapshot"] == {"origin": "live"}
    assert [c[:2] for c in calls()] == [["sts", "get-caller-identity"], ["iam", "get-account-authorization-details"]]
    snapfile = out_dir / f"drift-{ACCT}.json"
    assert stat.S_IMODE(snapfile.stat().st_mode) == 0o600
    assert json.loads(snapfile.read_text())["RoleDetailList"][0]["RoleName"] == "app"
    # the saved file replays offline with zero calls
    before = len(calls())
    rc2, out2, _ = drift([str(tree), "--from", str(snapfile), "--json"], capsys)
    assert rc2 == 1 and len(calls()) == before
    assert json.loads(out2)["items"] == json.loads(out)["items"]


def test_live_account_mismatch_is_exit_2_and_no_iam_call(tmp_path, tree, capsys, fake):
    configure, calls = fake
    configure(snap(role()), caller="999999999999")
    rc, _, err = drift([str(tree), "--account", ACCT, "--out", str(tmp_path / "o")], capsys)
    assert rc == 2 and "999999999999" in err
    assert [c[:2] for c in calls()] == [["sts", "get-caller-identity"]]
    assert not (tmp_path / "o").exists()


def test_live_access_denied_names_the_permission(tmp_path, tree, capsys, fake):
    configure, _ = fake
    configure(snap(role()), iam_rc=254, iam_stderr="An error occurred (AccessDenied) ...", iam_stdout="")
    rc, _, err = drift([str(tree), "--account", ACCT, "--out", str(tmp_path / "o")], capsys)
    assert rc == 2 and "iam:GetAccountAuthorizationDetails" in err


def test_live_missing_aws_cli_is_exit_2(tmp_path, tree, capsys, monkeypatch):
    empty = tmp_path / "e"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    rc, _, err = drift([str(tree), "--account", ACCT, "--out", str(tmp_path / "o")], capsys)
    assert rc == 2 and "aws" in err


def test_deploy_verification_points_at_drift():
    assert "drift" in deploy.VERIFICATION["note"] and "(verify)" not in deploy.VERIFICATION["note"]
    assert deploy.VERIFICATION["live_verified"] is False


def test_oversize_snapshot_file_is_refused(tmp_path, tree, capsys, monkeypatch):
    from infragraph_slicer import drift_cmd

    monkeypatch.setattr(drift_cmd, "MAX_SNAPSHOT_BYTES", 10)
    rc, _, err = drift([str(tree), "--from", str(write(tmp_path, snap(role())))], capsys)
    assert rc == 2 and "64 MiB" in err


# ---- review round: crashes, truncated snapshots, unreadable live policy ----

def test_deeply_nested_snapshot_is_exit_2_not_a_crash(tmp_path, tree, capsys):
    deep = tmp_path / "deep.json"
    deep.write_text('{"RoleDetailList": [], "x": ' + "[" * 100000)
    rc, _, err = drift([str(tree), "--from", str(deep), "--account", ACCT], capsys)
    assert rc == 2 and "Traceback" not in err


def test_deeply_nested_policy_document_is_unreadable_not_a_crash(tmp_path, tree, capsys):
    raw = snap(role())
    raw["RoleDetailList"][0]["AssumeRolePolicyDocument"] = urllib.parse.quote('{"Statement":' + "[" * 3000 + "]" * 3000 + "}")
    rc, out, err = drift([str(tree), "--from", str(write(tmp_path, raw)), "--json"], capsys)
    assert rc == 3 and "Traceback" not in err  # unknown, never 0 (clean) or 1 (drift)
    assert json.loads(out)["incomplete"] is True


def test_snapshot_missing_an_identity_list_is_refused(tmp_path, tree, capsys):
    for key in ("RoleDetailList", "UserDetailList", "GroupDetailList", "Policies"):
        raw = snap(role())
        del raw[key]
        rc, _, err = drift([str(tree), "--from", str(write(tmp_path, raw)), "--account", ACCT], capsys)
        assert rc == 2 and key in err, key


def test_unreadable_live_policy_is_exit_3_not_clean(tmp_path, capsys):
    root = tmp_path / "t"
    root.mkdir()
    (root / "main.tf").write_text(TF + '''
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.app.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="s3:GetObject", Resource="*"}]})
}
''')
    raw = snap(role(inline={"p": "%7Bnot-json"}))
    rc, out, _ = drift([str(root), "--from", str(write(tmp_path, raw)), "--json"], capsys)
    assert rc == 3, out
    assert json.loads(out)["exit"] == 3
    # drift still wins over unknown
    raw2 = snap(role(attached=(RO, ADMIN), inline={"p": "%7Bnot-json"}))
    rc2, _, _ = drift([str(root), "--from", str(write(tmp_path, raw2, "s2.json"))], capsys)
    assert rc2 == 1


def test_live_expired_sso_exits_2_with_the_login_hint(tmp_path, tree, capsys, fake):
    configure, calls = fake
    configure(snap(role()), sts_rc=255, sts_stdout="", sts_stderr="Error when retrieving token from sso: Token has expired and refresh failed")
    rc, _, err = drift([str(tree), "--account", ACCT, "--profile", "prod-ro", "--out", str(tmp_path / "o")], capsys)
    assert rc == 2 and "Run: aws sso login --profile prod-ro" in err
    assert [c[:2] for c in calls()] == [["sts", "get-caller-identity"]]


# ---- --emulator: explicit opt-in, loopback https only, emulator CA, account 000000000000 ----

EMU = "000000000000"


@pytest.fixture
def emu(tmp_path, fake):
    configure, calls = fake
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n")
    configure(json.loads(json.dumps(snap(role())).replace(ACCT, EMU)), caller=EMU)
    last = lambda: json.loads((tmp_path / "calls.log").read_text().splitlines()[-1])  # noqa: E731
    return ca, calls, last


def test_emulator_reads_only_through_the_allowlisted_endpoint(tmp_path, tree, capsys, emu, monkeypatch):
    ca, calls, last = emu
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://evil.example")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAREALREAL")
    monkeypatch.setenv("AWS_PROFILE", "prod")
    rc, out, err = drift([str(tree), "--emulator", "--emulator-endpoint", "https://127.0.0.1:4566",
                          "--emulator-ca", str(ca), "--out", str(tmp_path / "o"), "--json"], capsys)
    assert rc in (0, 1), err
    assert json.loads(out)["snapshot"] == {"origin": "emulator"} and json.loads(out)["account"] == EMU
    assert [c[:2] for c in calls()] == [["sts", "get-caller-identity"], ["iam", "get-account-authorization-details"]]
    vals = last()["vals"]
    assert vals == {"AWS_ENDPOINT_URL": "https://127.0.0.1:4566", "AWS_CA_BUNDLE": str(ca.resolve()), "AWS_ACCESS_KEY_ID": "test"}


@pytest.mark.parametrize("endpoint", [
    "http://127.0.0.1:4566", "https://example.com:4566", "https://127.0.0.1", "https://127.0.0.1:4566/", "https://127.0.0.1:4566/x",
    "https://127.0.0.1:99999", "https://127.0.0.1:0", "https://user@127.0.0.1:4566", "https://127.0.0.1.evil.com:4566",
    "https://127.0.0.1:4566\n", "https://[::1]:4566", "https://localhost.evil.com:4566", "https://127.0.0.2:4566", "",
])
def test_emulator_endpoint_allowlist_refuses_before_any_call(tmp_path, tree, capsys, emu, endpoint):
    ca, calls, _ = emu
    rc, _, err = drift([str(tree), "--emulator", "--emulator-endpoint", endpoint, "--emulator-ca", str(ca)], capsys)
    assert rc == 2 and "--emulator-endpoint" in err and calls() == []


def test_localhost_endpoint_is_allowed(tmp_path, tree, capsys, emu):
    ca, calls, last = emu
    rc, _, err = drift([str(tree), "--emulator", "--emulator-endpoint", "https://localhost:4566", "--emulator-ca", str(ca),
                        "--out", str(tmp_path / "o")], capsys)
    assert rc in (0, 1), err
    assert last()["vals"]["AWS_ENDPOINT_URL"] == "https://localhost:4566"


def test_emulator_needs_ca_and_the_emulator_account_and_no_profile_or_from(tmp_path, tree, capsys, emu):
    ca, calls, _ = emu
    ep = ["--emulator-endpoint", "https://127.0.0.1:4566"]
    rc, _, err = drift([str(tree), "--emulator", *ep], capsys)
    assert rc == 2 and "--emulator-ca" in err
    rc, _, err = drift([str(tree), "--emulator", *ep, "--emulator-ca", str(tmp_path / "missing.pem")], capsys)
    assert rc == 2 and "--emulator-ca" in err
    rc, _, err = drift([str(tree), "--emulator", *ep, "--emulator-ca", str(ca), "--account", ACCT], capsys)
    assert rc == 2 and EMU in err
    rc, _, err = drift([str(tree), "--emulator", *ep, "--emulator-ca", str(ca), "--profile", "prod"], capsys)
    assert rc == 2 and "--profile" in err
    rc, _, err = drift([str(tree), "--emulator", *ep, "--emulator-ca", str(ca), "--from", str(tmp_path / "s.json")], capsys)
    assert rc == 2 and "--from" in err
    assert calls() == []


def test_endpoint_flags_without_emulator_are_refused(tmp_path, tree, capsys, emu):
    ca, calls, _ = emu
    rc, _, err = drift([str(tree), "--account", ACCT, "--emulator-endpoint", "https://127.0.0.1:4566"], capsys)
    assert rc == 2 and "--emulator" in err and calls() == []


def test_default_drift_still_strips_endpoint_and_keeps_real_env(tmp_path, tree, capsys, fake, monkeypatch):
    configure, calls = fake
    configure(snap(role()))
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://127.0.0.1:4566")
    monkeypatch.setenv("AWS_PROFILE", "audit")
    rc, _, _ = drift([str(tree), "--account", ACCT, "--out", str(tmp_path / "o")], capsys)
    last = json.loads((tmp_path / "calls.log").read_text().splitlines()[-1])
    assert rc in (0, 1) and "AWS_ENDPOINT_URL" not in last["env"] and last["vals"] == {"AWS_PROFILE": "audit"}


SSO = "AWSReservedSSO_Admin_0123456789abcdef"
SLR = "AWSServiceRoleForSupport"
ESCALATE = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*"}]}


def _with_path(r: dict[str, Any], path: str) -> dict[str, Any]:
    r["Path"] = path
    r["Arn"] = f"arn:aws:iam::{ACCT}:role{path}{r['RoleName']}"
    return r


def _sso_by_name(name: str) -> dict[str, Any]:
    """A role in path / that only the name and the Identity Center SAML trust mark as reserved."""
    r = role(name, attached=())
    saml = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{ACCT}:saml-provider/AWSSSO_0123abcd_DO_NOT_DELETE"},
                                                     "Action": "sts:AssumeRoleWithSAML"}]}
    r["AssumeRolePolicyDocument"] = urllib.parse.quote(json.dumps(saml))
    return r


def _reserved(name: str, path: str = "/aws-reserved/sso.amazonaws.com/", **kw: Any) -> dict[str, Any]:
    """An Identity Center role as AWS makes it: reserved path and the SAML trust."""
    r = _sso_by_name(name)
    r["RolePolicyList"] = [{"PolicyName": n, "PolicyDocument": d} for n, d in (kw.get("inline") or {}).items()]
    return _with_path(r, path)


def _foreign_trust(r: dict[str, Any], principal: dict[str, Any] | None = None) -> dict[str, Any]:
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal or {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "sts:AssumeRole"}]}
    r["AssumeRolePolicyDocument"] = urllib.parse.quote(json.dumps(doc))
    return r


def classed(tmp_path, tree, capsys, *extra_roles):
    raw = snap(role(), *extra_roles)
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, raw)), "--json"], capsys)
    return rc, json.loads(out)


def test_reserved_and_service_linked_live_only_roles_are_classed_and_do_not_drive_exit_1(tmp_path, tree, capsys):
    rc, p = classed(tmp_path, tree, capsys,
                    _reserved(SSO),
                    _reserved("ByNameOnly", "/aws-reserved/sso.amazonaws.com/us-west-2/"),
                    _with_path(role(SLR, attached=()), "/aws-service-role/support.amazonaws.com/"))
    assert p["live_only_classes"] == {"aws-reserved": 2, "service-linked": 1, "not-in-code": 0}
    by = {i["name"]: i.get("class") for i in p["items"] if i["facet"] == "identity" and i["status"] == "live-only"}
    assert by == {SSO: "aws-reserved", "ByNameOnly": "aws-reserved", SLR: "service-linked"}
    assert rc == 0 and p["exit"] == 0 and p["needs_a_look"] == []
    assert p["summary"]["role"]["live_only"] == 3  # nothing hidden: JSON keeps every identity
    # the AWSReservedSSO_ name with the SAML trust but outside the Identity Center path is not exempt (test_drift_live_class.py)


def test_not_in_code_live_only_still_exits_1_and_escalation_leads_the_look_list(tmp_path, tree, capsys):
    rc, p = classed(tmp_path, tree, capsys, role("plain", attached=()), role("ops", attached=(), inline={"p": ESCALATE}))
    assert rc == 1 and p["live_only_classes"]["not-in-code"] == 2
    look = {(n["kind"], n["name"]): n["why"] for n in p["needs_a_look"]}
    assert ("role", "ops") in look and "escalat" in look[("role", "ops")]
    assert ("role", "plain") not in look  # live-only without escalation stays counted and keeps exit 1, but is not in the look list


def test_reserved_role_that_escalates_live_still_fails_the_control(tmp_path, tree, capsys):
    rc, p = classed(tmp_path, tree, capsys, _reserved(SSO, inline={"p": ESCALATE}))
    assert rc == 1 and any(c["rule"] == "ACC001" and c["live"] == "fails" for c in p["controls"])
    assert any(n["name"] == SSO for n in p["needs_a_look"])


def test_drifted_identity_is_in_the_look_list(tmp_path, tree, capsys):
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, snap(role(attached=(RO, ADMIN))))), "--json"], capsys)
    p = json.loads(out)
    assert rc == 1 and [(n["kind"], n["name"]) for n in p["needs_a_look"]] == [("role", "app")]


def test_markdown_leads_with_needs_a_look_and_lists_reserved_in_their_own_section(tmp_path, tree, capsys):
    raw = snap(role(), _reserved(SSO),
               _with_path(role(SLR, attached=()), "/aws-service-role/support.amazonaws.com/"), role("ops", attached=(), inline={"p": ESCALATE}))
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, raw))], capsys)
    assert rc == 1
    assert out.index("## Needs a look") < out.index("## Summary") < out.index("## AWS-managed live-only")
    section = out[out.index("## AWS-managed live-only"):]
    assert SSO in section and SLR in section and "aws-reserved 1" in out and "service-linked 1" in out and "not-in-code 1" in out
    assert SSO not in out[:out.index("## AWS-managed live-only")].split("## Items that are not a match")[-1]  # not repeated among the items


def test_markdown_with_only_reserved_live_only_says_no_drift(tmp_path, tree, capsys):
    raw = snap(role(), _reserved(SSO))
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, raw))], capsys)
    assert rc == 0 and "no drift found" in out and "Needs a look\n\nNothing." in out


def test_live_run_through_the_fake_aws_classes_live_only_roles(tmp_path, tree, capsys, fake):
    configure, _calls = fake
    configure(snap(role(), _reserved(SSO)))
    rc, out, _ = drift([str(tree), "--account", ACCT, "--out", str(tmp_path / "o"), "--json"], capsys)
    assert rc == 0 and json.loads(out)["live_only_classes"]["aws-reserved"] == 1


def test_a_role_that_only_borrows_the_reserved_name_is_not_exempt(tmp_path, tree, capsys):
    """The name is free for anyone to pick: without the path or the Identity Center SAML trust it is not-in-code and drives exit 1."""
    rc, p = classed(tmp_path, tree, capsys, role("AWSReservedSSO_Admin_deadbeef", attached=()))
    assert rc == 1 and p["live_only_classes"] == {"aws-reserved": 0, "service-linked": 0, "not-in-code": 1}


def test_reserved_or_service_role_path_with_a_foreign_trust_is_not_exempt(tmp_path, tree, capsys):
    """A path anyone can pick moves nothing out of the exit code: the trust must be what AWS itself creates."""
    backdoor = [
        _foreign_trust(_with_path(role("backdoor", attached=("arn:aws:iam::aws:policy/AmazonS3FullAccess",)), "/aws-reserved/sso.amazonaws.com/")),
        _foreign_trust(_with_path(role("backdoor2", attached=()), "/aws-service-role/evil.amazonaws.com/")),
        _foreign_trust(_with_path(role("mixed", attached=()), "/aws-service-role/x.amazonaws.com/"), {"Service": "x.amazonaws.com", "AWS": "arn:aws:iam::999999999999:root"}),
        _with_path(role("svc_on_reserved_path", attached=()), "/aws-reserved/sso.amazonaws.com/"),  # service trust on the SSO path
    ]
    for r in backdoor:
        rc, p = classed(tmp_path, tree, capsys, r)
        assert rc == 1 and p["live_only_classes"] == {"aws-reserved": 0, "service-linked": 0, "not-in-code": 1}, r["RoleName"]
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, snap(role(), backdoor[0])))], capsys)
    assert rc == 1 and "no drift found" not in out


def test_reserved_path_on_a_user_or_policy_is_not_exempt(tmp_path, tree, capsys):
    raw = snap(role())
    raw["UserDetailList"] = [{"UserName": "u", "Path": "/aws-reserved/sso.amazonaws.com/", "Arn": f"arn:aws:iam::{ACCT}:user/aws-reserved/sso.amazonaws.com/u", "AttachedManagedPolicies": [], "UserPolicyList": [], "GroupList": []}]
    rc, out, _ = drift([str(tree), "--from", str(write(tmp_path, raw)), "--json"], capsys)
    p = json.loads(out)
    assert rc == 1 and p["live_only_classes"]["not-in-code"] >= 1 and p["live_only_classes"]["aws-reserved"] == 0
