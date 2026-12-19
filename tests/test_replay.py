"""Incident replay: every case under tests/incidents, plus the harness's own guards."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from infragraph_slicer import replay
from infragraph_slicer.cli import main

INCIDENTS = Path(__file__).parent / "incidents"
CASES = replay.case_dirs(INCIDENTS)


def _param(case: Path):
    pending = json.loads((case / "expect.json").read_text()).get("pending")
    marks = [pytest.mark.xfail(strict=True, reason=f"pending step {pending}")] if pending else []
    return pytest.param(case, id=case.name, marks=marks)


@pytest.mark.parametrize("case", [_param(c) for c in CASES])
def test_incident_case(case: Path):
    result = replay.run_case(case)
    assert result.status == "PASS", result.detail


def _copy(tmp_path: Path, name: str) -> Path:
    root = tmp_path / "cases"
    shutil.copytree(INCIDENTS / name, root / name)
    return root


def test_seed_cases_exist():
    names = {c.name for c in CASES}
    assert {"tg_dependency_link", "passrole_lambda", "secret_hop", "tg_literal_link", "tg_account",
            "oidc_scoped_ci_role", "oidc_wildcard_sub", "oidc_ci_reaches_admin", "delta_unparseable_head",
            "delta_sg_unresolved_cidr"} <= names


def test_replay_passes_on_passing_cases(tmp_path, capsys):
    root = _copy(tmp_path, "passrole_lambda")
    assert main(["replay", str(root)]) == 0
    assert capsys.readouterr().out.startswith("PASS passrole_lambda")


def test_edited_expect_naming_a_rule_that_does_not_fire_exits_nonzero(tmp_path, capsys):
    root = _copy(tmp_path, "passrole_lambda")
    path = root / "passrole_lambda" / "expect.json"
    data = json.loads(path.read_text())
    data["findings"][0]["rule"] = "ACC002"  # a real rule, but it does not fire on this anchor
    path.write_text(json.dumps(data))
    assert main(["replay", str(root)]) == 1
    assert "FAIL passrole_lambda" in capsys.readouterr().out


def test_present_false_fails_when_the_finding_fires(tmp_path):
    root = _copy(tmp_path, "passrole_lambda")
    path = root / "passrole_lambda" / "expect.json"
    data = json.loads(path.read_text())
    data["findings"][0]["present"] = False
    path.write_text(json.dumps(data))
    assert main(["replay", str(root)]) == 1


@pytest.mark.parametrize("edit", [
    {"bogus": 1},
    {"findings": [{"rule": "NOPE999", "anchor": "x", "present": True}]},
    {"findings": [{"rule": "ACC001", "anchor": "x", "present": True, "extra": 1}]},
    {"findings": [{"rule": "ACC001", "anchor": "x"}]},
])
def test_invalid_expect_json_is_an_error(tmp_path, capsys, edit):
    root = _copy(tmp_path, "passrole_lambda")
    (root / "passrole_lambda" / "expect.json").write_text(json.dumps(edit))
    assert main(["replay", str(root)]) == 1
    assert "invalid expect.json" in capsys.readouterr().out


def test_pending_case_that_starts_passing_fails_loudly(tmp_path, capsys):
    root = _copy(tmp_path, "passrole_lambda")
    path = root / "passrole_lambda" / "expect.json"
    data = json.loads(path.read_text())
    data["pending"] = "later"
    path.write_text(json.dumps(data))
    assert main(["replay", str(root)]) == 1
    assert "now passes" in capsys.readouterr().out


def test_pending_case_that_still_mismatches_is_not_a_failure(tmp_path, capsys):
    # every shipped case passes now, so build a pending one: a real case whose expectation cannot hold yet
    root = _copy(tmp_path, "passrole_lambda")
    path = root / "passrole_lambda" / "expect.json"
    data = json.loads(path.read_text())
    data["findings"][0]["present"] = False
    data["pending"] = "later"
    path.write_text(json.dumps(data))
    assert main(["replay", str(root)]) == 0
    out = capsys.readouterr().out
    assert "PENDING passrole_lambda" in out and "FAIL" not in out
    assert main(["replay", str(INCIDENTS)]) == 0


def test_empty_dir_is_exit_2(tmp_path):
    assert main(["replay", str(tmp_path)]) == 2


def test_symlink_out_of_the_case_dir_fails_instead_of_syncing_the_outside_tree(tmp_path, capsys):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n')
    case = tmp_path / "cases" / "c1"
    case.mkdir(parents=True)
    (case / "tf").symlink_to(outside)
    (case / "expect.json").write_text(json.dumps({"findings": []}))
    assert main(["replay", str(tmp_path / "cases")]) == 1
    assert "FAIL c1: path leaves the case directory" in capsys.readouterr().out


def test_symlinked_case_dir_leaving_the_replay_root_fails(tmp_path, capsys):
    real = tmp_path / "elsewhere" / "c2"
    real.mkdir(parents=True)
    (real / "expect.json").write_text(json.dumps({"findings": []}))
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases" / "c2").symlink_to(real)
    assert main(["replay", str(tmp_path / "cases")]) == 1
    assert "FAIL c2" in capsys.readouterr().out


def _drift_case(tmp_path, expect, raw=None):
    import shutil

    case = tmp_path / "c"
    shutil.copytree(INCIDENTS / "drift_extra_admin", case)
    (case / "expect.json").write_text(json.dumps(expect))
    return case


def test_drift_expectation_mismatch_fails(tmp_path):
    from infragraph_slicer.replay import run_case

    ok = {"account": "111122223333", "drift": {"items": [{"kind": "role", "name": "app", "facet": "identity", "status": "drift"}], "exit_code": 1}}
    assert run_case(_drift_case(tmp_path, ok)).status == "PASS"
    import shutil

    shutil.rmtree(tmp_path / "c")
    bad = {"account": "111122223333", "drift": {"items": [{"kind": "role", "name": "app", "facet": "identity", "status": "match"}], "exit_code": 0}}
    res = run_case(_drift_case(tmp_path, bad))
    assert res.status == "FAIL" and len(res.detail) == 2


@pytest.mark.parametrize("block", [
    {"drift": {"items": [{"kind": "role", "name": "a", "facet": "identity", "status": "weird"}]}},
    {"drift": {"nope": 1}},
    {"controls": [{"rule": "EXP001", "identity": "role:a"}]},
    {"account": "12"},
])
def test_drift_expectation_validation(tmp_path, block):
    from infragraph_slicer.replay import ExpectError, load_expectation

    p = tmp_path / "expect.json"
    p.write_text(json.dumps(block))
    with pytest.raises(ExpectError):
        load_expectation(p)


def test_drift_expectation_without_live_json_fails(tmp_path):
    import shutil

    from infragraph_slicer.replay import run_case

    case = _drift_case(tmp_path, {"drift": {"items": []}})
    (case / "live.json").unlink()
    assert run_case(case).status == "FAIL"


def test_live_json_symlink_leaving_the_case_fails(tmp_path):
    from infragraph_slicer.replay import run_case

    case = _drift_case(tmp_path, {"account": "111122223333", "drift": {"exit_code": 1}})
    outside = tmp_path / "outside.json"
    outside.write_text((case / "live.json").read_text())
    (case / "live.json").unlink()
    (case / "live.json").symlink_to(outside)
    assert run_case(case).status == "FAIL"


def test_drift_control_expectation_mismatch_fails(tmp_path):
    from infragraph_slicer.replay import run_case

    case = tmp_path / "c"
    shutil.copytree(INCIDENTS / "drift_live_only_selfgrant", case)
    expect = json.loads((case / "expect.json").read_text())
    expect["controls"][0]["live"] = "holds"
    (case / "expect.json").write_text(json.dumps(expect))
    res = run_case(case)
    assert res.status == "FAIL" and any("ACC001" in d and "live" in d for d in res.detail)
    expect["controls"] = [{"rule": "ACC001", "identity": "role:ghost"}]
    (case / "expect.json").write_text(json.dumps(expect))
    assert run_case(case).status == "FAIL"


@pytest.mark.parametrize("block", [
    {"attributes": {"address": "a", "attr": "b", "resolved": True}},
    {"attributes": [{"address": "a", "attr": "b"}]},
    {"attributes": [{"address": "a", "attr": "b", "resolved": "yes"}]},
    {"attributes": [{"address": "", "attr": "b", "resolved": True}]},
    {"attributes": [{"address": "a", "attr": "b", "resolved": True, "extra": 1}]},
])
def test_attribute_expectation_validation(tmp_path, block):
    from infragraph_slicer.replay import ExpectError, load_expectation

    p = tmp_path / "expect.json"
    p.write_text(json.dumps(block))
    with pytest.raises(ExpectError):
        load_expectation(p)


def test_attribute_expectation_mismatch_fails_in_show_and_coverage(tmp_path):
    root = _copy(tmp_path, "policy_views_follow_iam_authority")
    expect = root / "policy_views_follow_iam_authority" / "expect.json"
    raw = json.loads(expect.read_text())
    raw["attributes"] = [{"address": "aws_iam_policy.hole", "attr": "policy", "resolved": True},
                         {"address": "aws_iam_policy.inline", "attr": "nope", "resolved": True}]
    expect.write_text(json.dumps(raw))
    result = replay.run_case(root / "policy_views_follow_iam_authority")
    assert result.status == "FAIL"
    assert any(d.startswith("show aws_iam_policy.hole policy: expected resolved, got unresolved") for d in result.detail)
    assert "coverage aws_iam_policy.hole policy: expected resolved" in result.detail
    assert "show aws_iam_policy.inline nope: no such attribute" in result.detail


def test_attribute_expectation_on_a_drift_or_delta_case_fails(tmp_path):
    for name in ("drift_match", "delta_sg_unresolved_cidr"):
        root = _copy(tmp_path / name, name)
        expect = root / name / "expect.json"
        raw = json.loads(expect.read_text())
        raw["attributes"] = [{"address": "a", "attr": "b", "resolved": True}]
        expect.write_text(json.dumps(raw))
        result = replay.run_case(root / name)
        assert result.status == "FAIL" and "attributes apply to tree cases only" in result.detail[0], name
