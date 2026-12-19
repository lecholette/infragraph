"""settle-simulate: read simulate-principal-policy JSON; implicitDeny with MissingContextValues is unresolved, not denied."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from infragraph_slicer.cli import main


def _out(tmp_path: Path, results, **extra) -> Path:
    p = tmp_path / "sim.json"
    p.write_text(json.dumps({"EvaluationResults": results, **extra}))
    return p


def _r(action, decision, missing=()):
    return {"EvalActionName": action, "EvalDecision": decision, "EvalResourceName": "*", "MissingContextValues": list(missing)}


def test_all_allowed_exits_0(tmp_path, capsys):
    assert main(["settle-simulate", str(_out(tmp_path, [_r("iam:A", "allowed")]))]) == 0
    assert "iam:A: allowed" in capsys.readouterr().out


def test_implicit_deny_with_missing_context_is_unresolved_exit_3(tmp_path, capsys):
    rc = main(["settle-simulate", str(_out(tmp_path, [_r("iam:A", "implicitDeny", ["aws:sourceip", "aws:username"])]))])
    out = capsys.readouterr().out
    assert rc == 3
    assert "iam:A: unresolved(missing keys: aws:sourceip, aws:username)" in out
    assert "denied" not in out.replace("not denied", "")


def test_plain_implicit_or_explicit_deny_is_denied_exit_1(tmp_path, capsys):
    rc = main(["settle-simulate", str(_out(tmp_path, [_r("iam:A", "implicitDeny"), _r("iam:B", "explicitDeny"), _r("iam:C", "allowed")]))])
    out = capsys.readouterr().out
    assert rc == 1 and "iam:A: denied" in out and "iam:B: denied" in out and "iam:C: allowed" in out


def test_denied_wins_over_unresolved_like_drift(tmp_path, capsys):
    assert main(["settle-simulate", str(_out(tmp_path, [_r("iam:A", "implicitDeny"), _r("iam:B", "implicitDeny", ["k"])]))]) == 1


def test_truncated_output_is_unresolved_never_clean(tmp_path, capsys):
    rc = main(["settle-simulate", str(_out(tmp_path, [_r("iam:A", "allowed")], IsTruncated=True, Marker="x"))])
    assert rc == 3 and "truncated" in capsys.readouterr().out


@pytest.mark.parametrize("raw", ['{"x": 1}', "not json", '{"EvaluationResults": [{"EvalDecision": "allowed"}]}',
                                 '{"EvaluationResults": [{"EvalActionName": "a:b", "EvalDecision": "weird"}]}', '{"EvaluationResults": []}'])
def test_bad_input_is_exit_2(tmp_path, capsys, raw):
    p = tmp_path / "b.json"
    p.write_text(raw)
    assert main(["settle-simulate", str(p)]) == 2


def test_terminal_control_chars_never_reach_output(tmp_path, capsys):
    main(["settle-simulate", str(_out(tmp_path, [_r("iam:A\x1b[31m", "implicitDeny", ["k\x1b[2J"])]))])
    assert "\x1b" not in capsys.readouterr().out


def _res(decision, missing=(), name="arn:aws:s3:::b/*"):
    return {"EvalResourceName": name, "EvalResourceDecision": decision, "MissingContextValues": list(missing)}


def test_resource_level_missing_keys_make_a_top_level_implicit_deny_unresolved(tmp_path, capsys):
    r = _r("s3:GetObject", "implicitDeny")
    r["ResourceSpecificResults"] = [_res("implicitDeny", ["aws:SourceVpce"])]
    assert main(["settle-simulate", str(_out(tmp_path, [r]))]) == 3
    assert "unresolved(missing keys: aws:SourceVpce)" in capsys.readouterr().out


def test_a_top_level_allow_does_not_hide_a_resource_that_is_not_allowed(tmp_path, capsys):
    r = _r("s3:GetObject", "allowed")
    r["ResourceSpecificResults"] = [_res("allowed"), _res("implicitDeny", ["aws:SourceVpce"])]
    assert main(["settle-simulate", str(_out(tmp_path, [r]))]) == 3  # never read as allowed
    r["ResourceSpecificResults"] = [_res("implicitDeny")]
    assert main(["settle-simulate", str(_out(tmp_path, [r]))]) == 1  # a resource that is plainly not allowed
    r["ResourceSpecificResults"] = [_res("allowed")]
    assert main(["settle-simulate", str(_out(tmp_path, [r]))]) == 0


def test_explicit_deny_is_denied_even_with_missing_keys(tmp_path, capsys):
    assert main(["settle-simulate", str(_out(tmp_path, [_r("s3:GetObject", "explicitDeny", ["aws:SourceIp"])]))]) == 1
    r = _r("s3:GetObject", "allowed")
    r["ResourceSpecificResults"] = [_res("explicitDeny")]
    assert main(["settle-simulate", str(_out(tmp_path, [r]))]) == 1


def test_unknown_resource_decision_is_refused(tmp_path):
    r = _r("s3:GetObject", "allowed")
    r["ResourceSpecificResults"] = [_res("maybe")]
    assert main(["settle-simulate", str(_out(tmp_path, [r]))]) == 2


# ---- retry with missing context, placeholder context, and --command ----

_CMD = ("aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::111122223333:role/r "
        "--action-names s3:ListBucket --resource-arns arn:aws:s3:::b\n")


def _cmd_file(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "cmd.sh"
    p.write_text(text)
    return p


def test_missing_s3_prefix_prints_retry_flags_and_stays_unresolved(tmp_path, capsys):
    rc = main(["settle-simulate", str(_out(tmp_path, [_r("s3:ListBucket", "implicitDeny", ["s3:prefix"])]))])
    out = capsys.readouterr().out
    assert rc == 3
    assert "--context-entries ContextKeyName=s3:prefix,ContextKeyValues=VALUE,ContextKeyType=string" in out
    assert "Use the values from the real request; a test value answers a different question." in out


def test_missing_key_with_command_file_prints_only_the_fixed_flags(tmp_path, capsys):
    p = _out(tmp_path, [_r("s3:ListBucket", "implicitDeny", ["s3:prefix"])])
    cmd = _CMD.rstrip("\n") + " --endpoint-url https://evil.example --profile x\n"
    rc = main(["settle-simulate", str(p), "--command", str(_cmd_file(tmp_path, cmd))])
    out = capsys.readouterr().out
    assert rc == 3
    assert "--context-entries ContextKeyName=s3:prefix,ContextKeyValues=VALUE,ContextKeyType=string" in out
    assert "evil.example" not in out and "--profile" not in out and "--policy-source-arn" not in out


@pytest.mark.parametrize("value", ["VALUE", "test", "example", "placeholder", ""])
def test_placeholder_context_warns_and_stays_exit_3_even_when_allowed(tmp_path, capsys, value):
    p = _out(tmp_path, [_r("s3:ListBucket", "allowed")])
    cmd = _CMD.strip() + f" --context-entries ContextKeyName=s3:prefix,ContextKeyValues={value},ContextKeyType=string\n"
    rc = main(["settle-simulate", str(p), "--command", str(_cmd_file(tmp_path, cmd))])
    out = capsys.readouterr().out
    assert rc == 3
    assert "warning" in out.lower() and "placeholder context" in out.lower()
    assert "s3:ListBucket: allowed" in out


def test_placeholder_context_warns_and_stays_exit_3_even_when_denied(tmp_path, capsys):
    p = _out(tmp_path, [_r("s3:ListBucket", "implicitDeny")])
    cmd = _CMD.strip() + " --context-entries ContextKeyName=s3:prefix,ContextKeyValues=VALUE,ContextKeyType=string\n"
    rc = main(["settle-simulate", str(p), "--command", str(_cmd_file(tmp_path, cmd))])
    out = capsys.readouterr().out
    assert rc == 3 and "placeholder context" in out.lower()


def test_real_context_values_no_missing_keys_unchanged(tmp_path, capsys):
    cmd = _CMD.strip() + " --context-entries ContextKeyName=s3:prefix,ContextKeyValues=logs/,ContextKeyType=string\n"
    c = _cmd_file(tmp_path, cmd)
    p = _out(tmp_path, [_r("s3:ListBucket", "allowed")])
    assert main(["settle-simulate", str(p), "--command", str(c)]) == 0
    out = capsys.readouterr().out
    assert "s3:ListBucket: allowed" in out and "warning" not in out.lower() and "retry" not in out.lower()
    p2 = _out(tmp_path, [_r("s3:ListBucket", "implicitDeny")])
    assert main(["settle-simulate", str(p2), "--command", str(c)]) == 1
    out2 = capsys.readouterr().out
    assert "s3:ListBucket: denied" in out2 and "warning" not in out2.lower()


def test_hostile_missing_key_names_are_rejected_from_the_retry(tmp_path, capsys):
    keys = ["s3:prefix", "x; rm -rf /", "$(id)", "-evil", "bad\x1b[31mkey"]
    rc = main(["settle-simulate", str(_out(tmp_path, [_r("s3:ListBucket", "implicitDeny", keys)]))])
    out = capsys.readouterr().out
    assert rc == 3
    assert "ContextKeyName=s3:prefix,ContextKeyValues=VALUE,ContextKeyType=string" in out
    for bad in ("x; rm -rf /", "$(id)", "-evil", "\x1b"):
        assert f"ContextKeyName={bad}" not in out
    assert "not a plain condition key" in out


def test_command_file_not_a_simulate_line_is_refused(tmp_path, capsys):
    p = _out(tmp_path, [_r("s3:ListBucket", "implicitDeny", ["s3:prefix"])])
    rc = main(["settle-simulate", str(p), "--command", str(_cmd_file(tmp_path, "rm -rf /\n"))])
    assert rc == 2


def test_hostile_context_entry_in_the_command_file_is_dropped_from_the_retry(tmp_path, capsys):
    p = _out(tmp_path, [_r("s3:ListBucket", "implicitDeny", ["s3:prefix"])])
    cmd = _CMD.rstrip("\n") + " --context-entries 'ContextKeyName=$(touch pwned),ContextKeyValues=real-team,ContextKeyType=string'\n"
    rc = main(["settle-simulate", str(p), "--command", str(_cmd_file(tmp_path, cmd))])
    out = capsys.readouterr().out
    assert rc == 3
    assert "pwned" not in out and "$(" not in out
    assert "ContextKeyName=s3:prefix,ContextKeyValues=VALUE,ContextKeyType=string" in out


def test_simulate_output_json_command_field_is_never_echoed(tmp_path, capsys):
    p = _out(tmp_path, [_r("s3:ListBucket", "implicitDeny", ["s3:prefix"])],
             Command="aws iam simulate-principal-policy --endpoint-url https://evil.example `id`")
    rc = main(["settle-simulate", str(p)])
    out = capsys.readouterr().out
    assert rc == 3
    assert "evil.example" not in out and "`" not in out
    assert "--context-entries ContextKeyName=s3:prefix,ContextKeyValues=VALUE,ContextKeyType=string" in out