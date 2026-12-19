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
