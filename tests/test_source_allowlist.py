"""One allowlist parser reads every source (`tg_source.safe_source`). Canary spellings of credentials in sources
must be absent from every database, every command's output, and every prepare-modules artifact."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from test_modules_prep import _args, _build, _report

from infragraph_slicer import tg_source
from infragraph_slicer.cli import main

C = "CANARY"
CANARY_SOURCES = [
    # scp, with and without user and password, '@' in the password
    f"user:p@{C}@github.com:org/repo.git",
    f"user:{C}@github.com:org/repo.git",
    f"{C}user@github.com:org/repo.git",
    f"git::user:p@{C}@github.com:org/repo.git?ref=v1",
    f"user:{C}@github.com:org/repo.git//sub?ref=v1",
    # https and ssh userinfo with ':' '/' '%40' '@' in the password, token@host
    f"https://user:{C}@github.com/org/repo.git",
    f"https://user:pa:{C}@github.com/org/repo.git",
    f"https://user:pa/{C}@github.com/org/repo.git",
    f"https://user:pa%40{C}@github.com/org/repo.git",
    f"https://user:p@{C}@github.com/org/repo.git",
    f"ssh://user:{C}@github.com/org/repo.git",
    f"ssh://{C}@github.com/org/repo.git",
    f"https://{C}@github.com/org/repo.git",
    f"git::https://{C}tok@github.com/org/repo.git?ref=v1",
    # case and ports
    f"HTTPS://USER:{C}@GITHUB.COM/org/repo.git",
    f"GIT::HTTPS://USER:{C}@GITHUB.COM:8443/org/repo.git",
    f"https://user:{C}@github.com:8443/org/repo.git",
    # query keys and values
    f"git::https://github.com/org/repo.git?sshkey={C}",
    f"git::https://github.com/org/repo.git?SShKey={C}&ref=v1",
    f"git::https://github.com/org/repo.git?ref=v1&sshkey={C}",
    f"git::https://github.com/org/repo.git?sshkey=PW?{C}",
    f"git::https://github.com/org/repo.git?ref=v1&sshkey%3D{C}",
    f"git::https://github.com/org/repo.git?ref=v1%26sshkey%3D{C}",
    f"git::https://github.com/org/repo.git?ref={C}%26y%3D1",
    f"git::https://github.com/org/repo.git?ref=v1?{C}",
    f"git::https://github.com/org/repo.git?ref=v1%23{C}",
    f"git::https://github.com/org/repo.git?ref=v1 {C}",
    f"git::https://github.com/org/repo.git?ref=a,{C}",
    f"git::https://github.com/org/repo.git?ref=v1&ref={C}%26x",
    f"git::https://github.com/org/repo.git?ref={C}%2526x",
    f"git::https://github.com/org/repo.git?ref=a&depth={C}&version={C}&archive={C}",
    f"git::https://github.com/org/repo.git?{C}",
    f"git@github.com:org/repo.git?sshkey={C}",
    f"git::git@github.com:org/repo.git?ref=v1&token={C}",
    f"github.com/org/repo?ref=v1&sshkey={C}",
]
NORMAL = "git::ssh://git@github.com/org/repo.git//sub?ref=v1.4.0"


def _all_text(db: Path) -> bytes:
    data = db.read_bytes()
    for suffix in ("-wal", "-shm"):
        side = db.with_name(db.name + suffix)
        if side.exists():
            data += side.read_bytes()
    return data


def _tree(tmp_path: Path, sources: list[str]) -> tuple[Path, Path]:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    mod = tmp_path / "mod"
    (mod / "sub").mkdir(parents=True)
    (mod / "sub" / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  bucket = "bkt"\n}\n')
    for i, source in enumerate([NORMAL, *sources]):
        stack = root / "live" / f"s{i:02d}"
        stack.mkdir(parents=True)
        (stack / "terragrunt.hcl").write_text(f'terraform {{\n  source = "{source}"\n}}\ninputs = {{\n  u = "{source}"\n}}\n')
    for i, source in enumerate(sources):
        (root / f"m{i:02d}.tf").write_text(f'module "m{i}" {{\n  source = "{source}"\n}}\n')
    return root, mod


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> str:
    assert main(list(argv)) in (0, 1)
    got = capsys.readouterr()
    return got.out + got.err


def _leaks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> list[str]:
    """Every place a canary shows up after syncing the canary tree and running every reading command."""
    root, mod = _tree(tmp_path, CANARY_SOURCES)
    db = tmp_path / "g.db"
    found: list[str] = []
    out = _run(capsys, "sync", str(root), "--db", str(db), "--module-source", f"github.com/org/repo@v1.4.0={mod}",
               "--module-source", f"github.com/org/repo={mod}")
    if C.encode() in _all_text(db):
        found.append("graph db")
    texts = {"sync": out}
    ids = _run(capsys, "query", "--db", str(db), "--format", "ids").split()
    stacks = [i for i in ids if i.startswith("module.stack_") and "." not in i[len("module."):]]
    for fmt in ("markdown", "ids", "json"):
        texts[f"query-{fmt}"] = _run(capsys, "query", "--db", str(db), "--kind", "module", "--format", fmt)
    for fmt in ("markdown", "json"):
        texts[f"map-{fmt}"] = _run(capsys, "map", "--db", str(db), "--format", fmt, "--stacks")
        for stack in stacks:
            texts[f"show-{fmt}-{stack}"] = _run(capsys, "show", "--db", str(db), stack, "--format", fmt)
    for fmt in ("markdown", "json", "text"):
        texts[f"coverage-{fmt}"] = _run(capsys, "coverage", "--db", str(db), "--format", fmt)
    found += [name for name, text in texts.items() if C in text]
    return found


def test_no_canary_reaches_the_graph_or_any_command_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _leaks(tmp_path, capsys) == []


def test_normal_stacks_still_resolve_through_a_mapping(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, mod = _tree(tmp_path, [])
    db = tmp_path / "g.db"
    _run(capsys, "sync", str(root), "--db", str(db), "--module-source", f"github.com/org/repo@v1.4.0={mod}")
    shown = _run(capsys, "show", "--db", str(db), "module.stack_live__s00", "--format", "json")
    meta = json.loads(shown)
    stack = meta.get("stack") or meta
    assert stack["source"] == NORMAL and stack["mapping"]["kind"] == "exact"
    assert "aws_s3_bucket" in _run(capsys, "query", "--db", str(db), "--kind", "resource", "--format", "markdown")


def test_mutation_accepting_userinfo_leaks_a_canary(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    """The canary test has teeth: loosen the userinfo rule and it fails."""
    host = tg_source._HOST
    monkeypatch.setattr(tg_source, "_AUTH_RE", re.compile(rf"^(?:([^/]+)@)?({host})(?::([0-9]{{1,5}}))?$"))
    monkeypatch.setattr(tg_source, "_SCP_RE", re.compile(rf"^(?:([^/]+)@)?({host}):(?!//)(.+)$", re.S))
    assert _leaks(tmp_path, capsys) != []


@pytest.mark.parametrize("raw", CANARY_SOURCES)
def test_canary_sources_never_display_a_canary(raw: str) -> None:
    parsed = tg_source.safe_source(raw)
    texts = [tg_source.display_of(raw)]
    if " " not in raw and ("://" in raw or ("@" in raw and ":" in raw)):  # free text: only URL-shaped tokens are read as sources
        texts += [tg_source.safe_text(raw), tg_source.safe_text(f"curl {raw} -o x")]
    if parsed is not None:
        texts += [parsed.display(), parsed.identity(), parsed.compact(), parsed.form_text(), str(parsed.ref), repr(parsed.params)]
    assert not any(C in t for t in texts), texts


@pytest.mark.parametrize("raw", [
    f"user:p@{C}@github.com:org/repo.git", f"https://user:{C}@github.com/o/r.git", f"ssh://user:{C}@github.com/o/r.git",
    f"https://{C}@github.com/o/r.git", "git::ssh://x@github.com/o/r.git", "https://github.com/o/r@v1", "https://exa mple.com/x",
    "https://example.com/x#frag", "", "git::", "https://[::1]/x",
])
def test_outside_the_grammar_is_none(raw: str) -> None:
    assert tg_source.safe_source(raw) is None
    assert tg_source.display_of(raw) == tg_source.WITHHELD


@pytest.mark.parametrize(("raw", "shown"), [
    (NORMAL, NORMAL),
    ("https://github.com/org/repo", "https://github.com/org/repo"),
    ("git@github.com:org/repo.git//sub?ref=v1", "git@github.com:org/repo.git//sub?ref=v1"),
    ("HTTPS://GitHub.com:8443/o/r.git?ref=feature/x", "HTTPS://GitHub.com:8443/o/r.git?ref=feature/x"),
    ("hashicorp/consul/aws", "hashicorp/consul/aws"),
    ("tfr:///terraform-aws-modules/vpc/aws?version=5.0.0", "tfr:///terraform-aws-modules/vpc/aws?version=5.0.0"),
    ("s3::https://s3.amazonaws.com/bkt/mod.zip", "s3::https://s3.amazonaws.com/bkt/mod.zip"),
    ("../../modules//vpc", "../../modules//vpc"),
    ("/abs/path/mod", "/abs/path/mod"),
    ("github.com/org/repo?ref=v1%2Fx", "github.com/org/repo?ref=v1/x"),
])
def test_ordinary_sources_display_verbatim(raw: str, shown: str) -> None:
    assert tg_source.display_of(raw) == shown


def test_dropped_params_mark_the_source_withheld() -> None:
    got = tg_source.require_source("github.com/org/repo?ref=v1&foo=bar")
    assert got.withheld and got.ref == "v1" and got.display() == "github.com/org/repo?ref=v1"
    assert not tg_source.require_source("github.com/org/repo?ref=v1").withheld


def test_prepare_modules_leaks_no_canary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    info = _build(tmp_path, stacks=26)
    live = Path(str(info["live"]))
    for i, source in enumerate(CANARY_SOURCES):
        sdir = live / "prod" / "canary" / f"c{i:02d}"
        sdir.mkdir(parents=True)
        (sdir / "terragrunt.hcl").write_text(f'terraform {{\n  source = "{source}"\n}}\n')
    for label, extra in (("real", ("--all-forms", "--no-substitute")), ("dry", ("--dry-run", "--all-forms"))):
        out = tmp_path / f"w-{label}"
        assert main(_args(info, out, *extra)) == 0
        got = capsys.readouterr()
        files = {"stdout": got.out, "stderr": got.err, "report": (out / "prepare_report.json").read_text()}
        args_file = out / "module_sources.args"
        if args_file.exists():
            files["args"] = args_file.read_text()
        for name, text in files.items():
            assert C not in text, (label, name)
        assert C.encode() not in _all_text(out / "discovery.db"), label
    assert _report(tmp_path / "w-real")["discovery"]["withheld"] >= 1


@pytest.mark.parametrize("raw", [
    f"git::https://user:{C}?x@github.com/acme/x.git//m?ref=v1",
    f"git::https://{C}?@github.com/acme/x.git",
    f"user:{C}?x@github.com:acme/x.git",
    f"https://user:{C}?x@github.com/acme/x.git",
])
def test_password_holding_a_question_mark_is_withheld(raw: str) -> None:
    assert tg_source.safe_source(raw) is None
    assert C not in tg_source.display_of(raw)


@pytest.mark.parametrize("raw", [
    f"https://user:pa)ss{C}@host/x", f"see https://user:p ass{C}@host/x", f'https://u:p"{C}@h/x',
    f"https://u:p'{C}@h/x", f"https://u:p<{C}@h/x", f"https://u:p[{C}@h/x", f"https://u:p{{{C}@h/x",
])
def test_safe_text_withholds_a_url_cut_by_its_password(raw: str) -> None:
    assert C not in tg_source.safe_text(raw)


def test_safe_text_keeps_text_before_the_url() -> None:
    assert tg_source.safe_text("see https://github.com/o/r.git ok") == "see https://github.com/o/r.git ok"


@pytest.mark.parametrize("raw", [
    "git::https://org@dev.azure.com/org/proj/_git/repo//m?ref=v1",
    "git::https://my_host.example.com/o/r.git",
])
def test_ordinary_sources_with_azure_login_or_underscore_host_parse(raw: str) -> None:
    assert tg_source.display_of(raw) == raw
    assert tg_source.identity_of(raw) in ("dev.azure.com/org/proj/_git/repo", "my_host.example.com/o/r")


@pytest.mark.parametrize("raw", [
    "https://org@dev.azure.com/other/proj/_git/repo", "https://org@example.com/org/x", f"https://{C}@dev.azure.com/org/x",
    f"https://user:{C}",
])
def test_other_logins_stay_outside_the_grammar(raw: str) -> None:
    assert C not in tg_source.display_of(raw)
    if C not in raw:
        assert tg_source.safe_source(raw) is None


def test_safe_text_withholds_an_scp_login_cut_by_its_password():
    from infragraph_slicer.tg_source import safe_text

    for text in ['user:pa ssCANARY@host:org/repo.git', 'see user:p"aCANARY@host:org/x', 'x u:p(CANARY@h:o/r']:
        out = safe_text(text)
        assert "CANARY" not in out and ":p" not in out, out  # neither the tail nor the password prefix
    assert safe_text("plain text, no logins") == "plain text, no logins"
