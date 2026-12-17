"""`prepare-modules`: URL-form normalization, ref resolution and failure classes, commit dedupe, sparse
materialization, disk estimate, dry run, idempotence, scan reuse, and the mappings it writes feeding `sync`."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest
import scale_corpus as corpus

from infragraph_slicer import modules_prep, tg_source
from infragraph_slicer.cli import main

FORMS = [
    "git::ssh://git@github.com/acme/infra-modules.git",
    "git@github.com:acme/infra-modules.git",
    "git::git@github.com:acme/infra-modules.git",
    "ssh://git@github.com:22/acme/infra-modules.git",
    "git::ssh://git@github.com:acme/infra-modules.git",
    "https://GitHub.com/acme/infra-modules",
    "https://github.com:443/acme/infra-modules.git/",
    "github.com/acme/infra-modules",
    "GITHUB.COM/acme/infra-modules.git",
]


def test_every_spelling_of_a_repository_normalizes_to_one_identity() -> None:
    assert {tg_source.identity_of(f) for f in FORMS} == {"github.com/acme/infra-modules"}
    assert tg_source.identity_of("https://github.com:8443/acme/x") == "github.com:8443/acme/x"  # a real port stays
    assert tg_source.identity_of("github.com/acme/other") != tg_source.identity_of(FORMS[0])


@pytest.mark.parametrize("spelling", FORMS)
def test_one_mapping_matches_a_source_in_every_form(spelling: str) -> None:
    mappings = (("github.com/acme/infra-modules@v1.0.0", Path("/m/v1")),)
    parts = tg_source.require_source(f"{spelling}//modules/m001?ref=v1.0.0")
    found = tg_source.map_remote(parts, mappings)
    assert found is not None and found.exact and found.module_dir == Path("/m/v1/modules/m001")
    # and the mapping may itself be written in any form
    for form in FORMS:
        found = tg_source.map_remote(parts, ((f"{form}@v1.0.0", Path("/m/v1")),))
        assert found is not None, form
    other = tg_source.require_source(f"{spelling}//modules/m001?ref=v1.1.0")
    assert tg_source.map_remote(other, mappings) is None  # an exact mapping is for its own ref only


def _build(tmp_path: Path, stacks: int = 52) -> dict[str, Any]:
    info = corpus.build(tmp_path / "c", stacks=stacks)
    return info


def _args(info: dict[str, Any], out: Path, *extra: str) -> list[str]:
    return [
        "prepare-modules", "--live", str(info["live"]), "--out", str(out),
        "--repo", f"git@github.com:acme/infra-modules.git={info['modules']}", *extra,
    ]


def _report(out: Path) -> dict[str, Any]:
    return json.loads((out / "prepare_report.json").read_text())


def test_failures_are_classified_with_stack_counts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    info = _build(tmp_path)
    out = tmp_path / "w"
    assert main(_args(info, out)) == 0
    report = _report(out)
    by = {(f["code"], f["ref"]): f for f in report["failures"]}
    assert set(by) == {
        (modules_prep.TAG_MISSING, corpus.MISSING_TAG),
        (modules_prep.BRANCH_MISSING, corpus.MISSING_BRANCH),
        (modules_prep.COMMIT_MISSING, corpus.MISSING_COMMIT),
        (modules_prep.REF_AMBIGUOUS, corpus.AMBIGUOUS),
        (modules_prep.REPO_NOT_PROVIDED, "v1.0.0"),
    }
    for key, f in by.items():
        assert f["stacks"] == 2, key
        assert f["example_stacks"], key
    assert by[(modules_prep.REF_AMBIGUOUS, corpus.AMBIGUOUS)]["detail"].count("->") == 2
    assert by[(modules_prep.REPO_NOT_PROVIDED, "v1.0.0")]["repo"] == "github.com/acme/other-modules"
    summary = report["failure_summary"]
    assert summary[modules_prep.TAG_MISSING] == {"refs": 1, "stacks": 2}
    text = capsys.readouterr().out
    assert "TAG_MISSING" in text and "disk estimate" in text


def test_three_url_forms_one_repo_and_commits_are_deduplicated(tmp_path: Path) -> None:
    info = _build(tmp_path)
    out = tmp_path / "w"
    assert main(_args(info, out)) == 0
    report = _report(out)
    repos = {r["identity"]: r for r in report["repos"]}
    assert len(repos["github.com/acme/infra-modules"]["forms"]) == 3  # three spellings, one repository
    commits = report["commits"]
    tags = {t: c for t, c in info["named"].items()}
    v1 = [c for c in commits if c["commit"] == tags["v1.0.0"]]
    assert len(v1) == 1 and sorted(v1[0]["refs"]) == sorted(["v1.0.0", tags["v1.0.0"]])  # tag and sha: one checkout
    assert len(list((out / "modules").glob("*/*/"))) == len(commits)
    lines = (out / "module_sources.args").read_text().splitlines()
    assert all(line.startswith("--module-source=github.com/acme/infra-modules") for line in lines if "@" in line)
    assert len(lines) == report["mappings"]


def test_sparse_checkout_holds_only_used_dirs_and_what_they_reference(tmp_path: Path) -> None:
    info = _build(tmp_path, stacks=26)
    out = tmp_path / "w"
    assert main(_args(info, out, "--no-substitute")) == 0
    report = _report(out)
    row = next(c for c in report["commits"] if "v1.1.0" in c["refs"])
    dest = Path(row["dest"])
    used = {d for d in row["dirs"]}
    assert "shared" in used  # m000/m004 reach ../../shared through a relative source
    assert (dest / "shared" / "main.tf").is_file()
    present = {p.name for p in (dest / "modules").iterdir()}
    assert present and len(present) < 8  # not every module of the repo
    assert (dest / "README.md").is_file()  # cone mode keeps root files
    assert not (dest / "docs").exists()
    on_disk = sum(p.stat().st_size for p in dest.rglob("*") if p.is_file() and ".git" not in p.parts[len(dest.parts):][:1])
    assert on_disk == row["est_bytes"]  # the estimate is the bytes written
    assert row["est_bytes"] < row["full_tree_bytes"]


def test_dry_run_writes_no_checkouts_and_prints_an_estimate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    info = _build(tmp_path, stacks=26)
    out = tmp_path / "w"
    assert main(_args(info, out, "--dry-run")) == 0
    text = capsys.readouterr().out
    assert "dry run" in text and "new checkouts" in text and "one full tree/ref" in text
    assert not (out / "modules").exists() and not (out / "module_sources.args").exists()
    report = _report(out)
    assert report["dry_run"] is True and report["disk"]["estimated_new_bytes"] > 0
    assert not list(Path(str(info["modules"])).joinpath(".git", "worktrees").glob("*"))  # the clone was not touched


def test_rerun_reuses_scan_and_checkouts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    info = _build(tmp_path, stacks=26)
    out = tmp_path / "w"
    assert main(_args(info, out)) == 0
    first = _report(out)
    assert first["discovery"]["reused_scan"] is False
    markers = {p: p.stat().st_mtime_ns for p in (out / "modules").rglob("*.prep.json")}
    args_text = (out / "module_sources.args").read_text()
    import infragraph_slicer.tf_extractor as tfx

    def boom(*a: object, **k: object) -> None:
        raise AssertionError("second full sync")

    monkeypatch.setattr(tfx, "sync_root", boom)
    assert main(_args(info, out)) == 0
    second = _report(out)
    assert second["discovery"]["reused_scan"] is True
    assert all(c["reused"] for c in second["commits"])
    assert second["disk"]["estimated_new_bytes"] == 0
    assert {p: p.stat().st_mtime_ns for p in (out / "modules").rglob("*.prep.json")} == markers
    assert (out / "module_sources.args").read_text() == args_text
    # a changed live tree invalidates the cached scan
    monkeypatch.undo()
    (Path(str(info["live"])) / "root.hcl").write_text((Path(str(info["live"])) / "root.hcl").read_text() + "\n# edit\n")
    assert main(_args(info, out)) == 0
    assert _report(out)["discovery"]["reused_scan"] is False


def test_mappings_make_sync_match_every_form(tmp_path: Path) -> None:
    info = _build(tmp_path, stacks=26)
    out = tmp_path / "w"
    assert main(_args(info, out, "--no-substitute")) == 0
    flags = (out / "module_sources.args").read_text().split()
    db = tmp_path / "g.db"
    assert main(["sync", str(info["live"]), "--db", str(db), *flags]) == 0
    conn = sqlite3.connect(db)
    left = conn.execute("select count(*) from diagnostics where code = 'REMOTE_MODULE'").fetchone()[0]
    stacks = {json.loads(r[0]).get("__stack__", {}).get("path") for r in conn.execute("select attrs_json from nodes where module_path = '' and kind = 'module'")}
    report = _report(out)
    # only the stacks whose refs failed (4 refs x 2 stacks) and the unprovided repo (2 stacks) stay unmapped
    assert left == sum(f["stacks"] for f in report["failures"])
    assert len(stacks) == 28


@pytest.mark.parametrize("method", ["full", "archive"])
def test_other_materialization_methods(tmp_path: Path, method: str) -> None:
    info = _build(tmp_path, stacks=26)
    out = tmp_path / "w"
    assert main(_args(info, out, "--method", method)) == 0
    report = _report(out)
    row = next(c for c in report["commits"] if "v1.1.0" in c["refs"])
    dest = Path(row["dest"])
    assert (dest / "shared" / "main.tf").is_file()
    assert (dest / "docs").exists() == (method == "full")
    assert main(_args(info, out, "--method", method)) == 0  # idempotent
    assert all(c["reused"] for c in _report(out)["commits"])


def test_nothing_is_fetched_unless_asked(tmp_path: Path) -> None:
    info = _build(tmp_path, stacks=26)
    origin = Path(str(info["modules"]))
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True)
    corpus._git(origin, "commit", "-q", "--allow-empty", "-m", "late")
    corpus._git(origin, "tag", corpus.MISSING_TAG)
    live = Path(str(info["live"]))
    out = tmp_path / "w"
    base = ["prepare-modules", "--live", str(live), "--out", str(out), "--repo", f"https://github.com/acme/infra-modules={clone}", "--no-substitute"]
    live_refs = {corpus.MISSING_TAG}
    assert main(base) == 0
    failures = {f["ref"]: f["code"] for f in _report(out)["failures"]}
    assert failures[corpus.MISSING_TAG] == modules_prep.TAG_MISSING
    assert corpus.MISSING_TAG not in subprocess.run(["git", "-C", str(clone), "tag"], capture_output=True, text=True).stdout
    assert main([*base, "--fetch"]) == 0
    failures = {f["ref"]: f["code"] for f in _report(out)["failures"]}
    assert corpus.MISSING_TAG not in failures and live_refs
    assert corpus.MISSING_TAG in subprocess.run(["git", "-C", str(clone), "tag"], capture_output=True, text=True).stdout


def test_usage_errors_and_strict(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    info = _build(tmp_path, stacks=26)
    out = tmp_path / "w"
    assert main(["prepare-modules", "--live", str(info["live"]), "--out", str(out), "--repo", "nonsense"]) == 2
    assert "URL=LOCAL_CLONE" in capsys.readouterr().err
    assert main(["prepare-modules", "--live", str(tmp_path / "nope"), "--out", str(out)]) == 2
    assert main(_args(info, out, "--dry-run", "--strict")) == 1  # failures exist
    not_a_clone = tmp_path / "plain"
    not_a_clone.mkdir()
    code = main(["prepare-modules", "--live", str(info["live"]), "--out", str(out), "--repo", f"github.com/acme/infra-modules={not_a_clone}", "--dry-run"])
    assert code == 0
    codes = {f["code"] for f in _report(out)["failures"]}
    assert modules_prep.REPO_NOT_CLONED in codes and modules_prep.TAG_MISSING not in codes


def test_subdir_missing_and_nested_remote_sources(tmp_path: Path) -> None:
    live = tmp_path / "live"
    mods = tmp_path / "mods"
    other = tmp_path / "other"
    for repo in (mods, other):
        repo.mkdir()
        corpus._git(repo, "init", "-q", "-b", "main")
    corpus._w(other / "modules" / "x" / "main.tf", 'resource "aws_sns_topic" "t" {\n  name = "x"\n}\n')
    corpus._w(other / "unrelated" / "big.tf", "# not needed\n")
    corpus._git(other, "add", "-A")
    corpus._git(other, "commit", "-q", "-m", "o")
    corpus._git(other, "tag", "v2.0.0")
    corpus._w(
        mods / "modules" / "a" / "main.tf",
        'module "x" {\n  source = "git::ssh://git@github.com/acme/other.git//modules/x?ref=v2.0.0"\n}\n'
        'resource "aws_s3_bucket" "b" {\n  bucket = file("${path.module}/../tpl/name.txt")\n}\n',
    )
    corpus._w(mods / "modules" / "tpl" / "name.txt", "bucket-name")
    corpus._w(mods / "modules" / "zzz" / "main.tf", "# unused\n")
    corpus._git(mods, "add", "-A")
    corpus._git(mods, "commit", "-q", "-m", "m")
    corpus._git(mods, "tag", "v1.0.0")
    for i, (sub, ref) in enumerate([("modules/a", "v1.0.0"), ("modules/a", "v1.0.0"), ("modules/gone", "v1.0.0")]):
        corpus._w(live / f"s{i}" / "terragrunt.hcl", f'terraform {{\n  source = "git@github.com:acme/mods.git//{sub}?ref={ref}"\n}}\n')
    out = tmp_path / "w"
    base = ["prepare-modules", "--live", str(live), "--out", str(out), "--repo", f"github.com/acme/mods={mods}"]
    assert main(base) == 0
    report = _report(out)
    by = {f["code"]: f for f in report["failures"]}
    assert by[modules_prep.REPO_NOT_PROVIDED]["nested"] is True and by[modules_prep.REPO_NOT_PROVIDED]["stacks"] == 2
    assert by[modules_prep.SUBDIR_MISSING]["stacks"] == 1
    row = next(c for c in report["commits"])
    assert (Path(row["dest"]) / "modules" / "tpl" / "name.txt").is_file()  # a path.module/../ reference came along
    assert not (Path(row["dest"]) / "modules" / "zzz").exists()
    assert main([*base, "--repo", f"https://github.com/acme/other={other}", "--out", str(tmp_path / "w2")]) == 0
    report = _report(tmp_path / "w2")
    assert modules_prep.REPO_NOT_PROVIDED not in {f["code"] for f in report["failures"]}
    nested = [r for r in report["refs"] if r["nested"]]
    assert nested and nested[0]["repo"] == "github.com/acme/other" and nested[0]["stacks"] == 2
    other_row = next(c for c in report["commits"] if c["repo"] == "github.com/acme/other")
    assert (Path(other_row["dest"]) / "modules" / "x" / "main.tf").is_file()
    assert not (Path(other_row["dest"]) / "unrelated").exists()


def test_sparse_checkout_grows_when_a_later_run_needs_more_dirs(tmp_path: Path) -> None:
    info = _build(tmp_path, stacks=26)
    clone = Path(str(info["modules"]))
    commit = corpus._git(clone, "rev-parse", "v1.1.0")
    tree = modules_prep.Clone(clone).tree(commit)
    dest = tmp_path / "out" / "modules" / "r" / commit[:12]
    out = tmp_path / "out"
    assert modules_prep.materialize(clone, commit, ["modules/m001"], tree, dest, out, "sparse") == "sparse"
    assert (dest / "modules" / "m001").is_dir() and not (dest / "modules" / "m002").exists()
    assert modules_prep.materialize(clone, commit, ["modules/m002"], tree, dest, out, "sparse") == "sparse"
    assert (dest / "modules" / "m001").is_dir() and (dest / "modules" / "m002").is_dir()  # grown, not replaced
    assert modules_prep._reusable(dest, commit, ["modules/m001", "modules/m002"], "sparse")
    assert not modules_prep._reusable(dest, commit, ["modules/m003"], "sparse")
    assert not modules_prep._reusable(dest, commit, ["modules/m001"], "full")


def test_a_clone_hook_does_not_run_during_checkout(tmp_path: Path) -> None:
    info = _build(tmp_path, stacks=26)
    clone = Path(str(info["modules"]))
    hook = clone / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch {tmp_path}/HOOK_RAN\n")
    hook.chmod(0o755)
    assert main(_args(info, tmp_path / "w")) == 0
    assert not (tmp_path / "HOOK_RAN").exists()


CANARY_SOURCES = {
    "userinfo": "https://user:CANARY@github.com/acme/infra-modules.git//modules/m000?ref=v1.0.0",
    "token": "git::https://github.com/acme/infra-modules.git//modules/m001?token=CANARY&ref=v1.0.0",
    "encoded": "git::https://github.com/acme/infra-modules.git//modules/m002?tok%65n=CANARY&ref=v1.0.0",
    "badref": "git::https://github.com/acme/infra-modules.git//modules/m003?ref=v1/CANARY%3Fx",
}


def test_source_spellings_and_refs_are_scrubbed_everywhere(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    info = _build(tmp_path, stacks=26)
    live = Path(str(info["live"]))
    for name, source in CANARY_SOURCES.items():
        sdir = live / "prod" / "canary" / name
        sdir.mkdir(parents=True)
        (sdir / "terragrunt.hcl").write_text(f'terraform {{\n  source = "{source}"\n}}\n')
    out = tmp_path / "w"
    assert main(_args(info, out, "--all-forms", "--no-substitute")) == 0
    captured = capsys.readouterr()
    args_file = out / "module_sources.args"
    for label, text in (
        ("report", (out / "prepare_report.json").read_text()), ("stdout", captured.out),
        ("stderr", captured.err), ("args", args_file.read_text()),
    ):
        assert "CANARY" not in text, label
    report = _report(out)
    assert report["discovery"]["withheld"] == 1  # the user:CANARY@ source; its stack is never mapped
    lines = args_file.read_text().splitlines()
    assert any(line.startswith("--module-source=github.com/acme/infra-modules@v1.0.0=") for line in lines)
    # the mapping still resolves the stacks whose spelling or query was sensitive
    db = tmp_path / "g.db"
    assert main(["sync", str(live), "--db", str(db), *args_file.read_text().split()]) == 0
    conn = sqlite3.connect(db)
    for name in ("token", "encoded"):
        left = conn.execute(
            "select count(*) from diagnostics where code = 'REMOTE_MODULE' and file like ?", (f"%/canary/{name}/%",)
        ).fetchone()[0]
        assert left == 0, name


def test_spellings_with_credentials_do_not_parse_and_refs_are_plain() -> None:
    need = modules_prep.Need("github.com/acme/infra-modules", "v1")
    for raw in (
        "git@github.com:acme/infra-modules.git", "git::ssh://git@github.com/acme/infra-modules.git",
        "github.com/acme/infra-modules",
    ):
        parts = tg_source.require_source(raw)
        assert parts is not None
        need.add_form(parts)
    assert len(need.forms) == 3
    for raw in ("https://user:CANARY@github.com/acme/infra-modules.git", "git::https://tok@github.com/acme/infra-modules.git"):
        assert tg_source.safe_source(raw) is None
    # a ref is plain or the parameter is dropped: there is no way to get a non-plain ref out
    for raw in ("github.com/a/m?ref=v1/CANARY%3Fx", "github.com/a/m?ref=v1%26CANARY", "github.com/a/m?ref=a b"):
        got = tg_source.require_source(raw)
        assert got is not None and got.ref is None and got.withheld
