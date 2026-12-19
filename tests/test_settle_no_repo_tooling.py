"""Settle commands never run the scanned repo's tooling.

terraform / tofu / terragrunt in a scanned stack load its backend and providers (terragrunt also evaluates run_cmd and
hooks), so a settle step that runs them executes the repo's code. A settle COMMAND is only a read-only AWS CLI call,
the fixed kubectl listing, or this tool's own command; anything that needs a stack's state is an INPUT step that says
which value to read from a state or plan JSON the user trusts and how to pass it to sync."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Iterator

import pytest

from infragraph_slicer import access, settle, store
from infragraph_slicer.exposure import Finding, Hop, _Graph, evaluate  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.tf_extractor import sync_root

FIX = Path(__file__).parent / "incidents"
CORPUS = Path(os.environ.get("INFRAGRAPH_CORPUS_DB") or "/nonexistent/infragraph-corpus.sqlite")  # set INFRAGRAPH_CORPUS_DB to run the corpus check
Q = access.GapQuestion

ALLOWED_ARGV0 = frozenset({"aws", "kubectl", "infragraph-slicer"})
REPO_TOOLING = frozenset({"terraform", "terragrunt", "tofu", "sh", "bash", "zsh", "python", "python3", "make", "npx", "env"})
AWS_READ_VERBS = ("get-", "list-", "describe-", "simulate-")
RUNS_REPO = ("terraform state", "terraform output", "terragrunt output", "terragrunt run", "terraform plan", "terraform init",
             "tofu state", "tofu output")


def _mk(reason: str) -> Finding:
    return Finding("EXP001", "high", "t", "aws_x.y", [Hop("a", "f.tf", 1, "w")], "r", confidence="possible", possible_reason=reason)


def _settled(reason: str) -> list[settle.Step]:
    f = _mk(reason)
    settle.complete(f)
    return f.settle


@pytest.mark.parametrize("reason, addr", [
    ("aws_s3_bucket.b.arn is known after apply", "aws_s3_bucket.b"),
    ("data.aws_iam_role.r is a data source (read at plan time)", "data.aws_iam_role.r"),
    ("module.m.out is unresolved (module output not resolved)", "module.m"),
])
def test_state_reads_are_input_steps_naming_the_address_and_the_sync_flag(reason, addr):
    step = _settled(reason)[0]
    assert step.kind == settle.INPUT and step.cmd == ()
    assert addr in step.text and "sync --state" in step.text and "trust" in step.text
    assert not any(bad in step.text for bad in RUNS_REPO)


def test_link_and_federated_trust_steps_are_inputs():
    step = settle.link_step("aws_lambda_function.fn")
    assert step.kind == settle.INPUT and not step.cmd and "aws_lambda_function.fn" in step.text
    f = _mk("federated principal in the trust statement at main.tf:3")
    f.anchor = "aws_iam_role.r"
    settle.complete(f)
    assert f.settle[0].kind == settle.INPUT and not f.settle[0].cmd


def test_dependency_and_var_texts_name_no_repo_command():
    dep = _settled("var.x is fed by a Terragrunt dependency output that does not resolve")[0]
    var = _settled("var.cidrs has no value (no default; no caller or input passes it)")[0]
    for step in (dep, var):
        assert not step.cmd and not any(bad in step.text for bad in RUNS_REPO), step.text


def test_arn_unresolved_gap_has_no_command_and_says_to_pass_trusted_state():
    assert access.gap_cmd(Q.ARN_UNRESOLVED, "aws_iam_role.x") is None
    rec = access._record(None, access.Gap("aws_iam_role.x", "attachment principal not resolved", "m.tf", 3, Q.ARN_UNRESOLVED), True)  # pyright: ignore[reportArgumentType,reportPrivateUsage]
    assert rec.settle_cmd is None and rec.settle_cmds == ()
    assert "sync --state" in rec.evidence_needed and not any(bad in rec.evidence_needed for bad in RUNS_REPO)


@pytest.mark.parametrize("good", ["aws_s3_bucket.b", "data.aws_iam_role.r", "module.m[0].aws_iam_role.r", 'module.m["us-east-1"].aws_x.y["k.v_1"]'])
def test_plain_addresses_still_match(good):
    assert settle._ADDR_RE.fullmatch(good)  # pyright: ignore[reportPrivateUsage]
    assert settle.state_step("x", good).kind == settle.INPUT


@pytest.mark.parametrize("bad", ['aws_x.y["a b"]', "aws_x.y[foo]", 'aws_x.y["a"', "aws_x.y[0", 'module.m["a b"].aws_x.y',
                                 "aws_x.y[ 0]", "aws_x.y\t", "aws_x.y\n"])
def test_address_with_a_space_or_an_unquoted_bracket_is_refused(bad):
    assert settle._ADDR_RE.fullmatch(bad) is None  # pyright: ignore[reportPrivateUsage]
    step = settle.state_step("x", bad)
    assert step.kind == settle.NONE and not step.cmd


# ---- invariant: every argv the tool emits, on the replay cases and the corpus ----

_CMD_KEYS = ("cmd", "settle_cmd", "simulate_cmd")


def _argvs(obj: Any) -> Iterator[list[str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _CMD_KEYS and isinstance(v, list) and v and all(isinstance(a, str) for a in v):
                yield v
            elif k == "settle_cmds" and isinstance(v, list):
                yield from (c for c in v if isinstance(c, list))
            else:
                yield from _argvs(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _argvs(v)


def _check(argv: list[str] | tuple[str, ...], where: str) -> None:
    assert argv and argv[0] not in REPO_TOOLING and argv[0] in ALLOWED_ARGV0, (where, argv)
    if argv[0] == "aws":
        assert len(argv) >= 3 and argv[2].startswith(AWS_READ_VERBS), (where, argv)
    if argv[0] == "kubectl":
        assert tuple(argv) == settle.KUBECTL_SA, (where, argv)


def _texts(obj: Any) -> Iterator[str]:
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _texts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _texts(v)
    elif isinstance(obj, str):
        yield obj


def _assert_db(conn: Any, where: str) -> int:
    result = evaluate(conn)
    n = 0
    for f in result.findings:
        d = f.to_dict()
        for argv in _argvs(d):
            _check(argv, f"{where} {f.rule_id} {f.anchor}")
            n += 1
        for step in d.get("settle", ()):
            assert not any(bad in step.get("text", "") for bad in RUNS_REPO), (where, step)
    for rec in access.gap_records(_Graph(conn)):
        for argv in rec.settle_cmds:
            _check(argv, f"{where} gap {rec.resource}")
            n += 1
        assert not any(bad in rec.evidence_needed for bad in RUNS_REPO), (where, rec.evidence_needed)
    return n


def test_replay_cases_emit_only_allowlisted_read_only_commands():
    total = 0
    for case in sorted(FIX.iterdir()):
        tf = case / "tf"
        if not tf.is_dir():
            continue
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "g.db"
            sync_root(tf, db)
            conn = store.connect(db)
            try:
                total += _assert_db(conn, case.name)
            finally:
                conn.close()
    assert total


@pytest.mark.skipif(not CORPUS.exists(), reason="fmt corpus db not present")
def test_corpus_emits_only_allowlisted_read_only_commands():
    conn = store.connect(CORPUS)
    try:
        assert _assert_db(conn, "corpus") > 100
    finally:
        conn.close()
