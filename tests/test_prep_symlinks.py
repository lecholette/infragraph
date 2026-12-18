"""`prepare-modules` and committed symlinks: in-repository targets travel with the module, anything that would
leave the repository (`../` out of it, absolute) is never followed, and `sync` then reads the tree with no
FILE_UNREADABLE and a complete snapshot."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest
import scale_corpus as corpus

from infragraph_slicer import modules_prep, store
from infragraph_slicer.cli import main

SHARED = 'resource "aws_sns_topic" "shared" {\n  name = "shared-topic"\n}\n'
SECRET = 'resource "aws_sns_topic" "secret" {\n  name = "HOST-SECRET"\n}\n'


def _repo(tmp_path: Path, links: dict[str, str], files: dict[str, str] | None = None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    corpus._git(repo, "init", "-q", "-b", "main")
    base = {"modules/a/main.tf": 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n', "modules/common/shared.tf": SHARED}
    for rel, text in {**base, **(files or {})}.items():
        corpus._w(repo / rel, text)
    for rel, target in links.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, repo / rel)
    corpus._git(repo, "add", "-A")
    corpus._git(repo, "commit", "-q", "-m", "init")
    corpus._git(repo, "tag", "v1.0.0")
    return repo


def _prepare(tmp_path: Path, repo: Path, method: str = "archive") -> tuple[Path, dict]:
    live = tmp_path / "live"
    corpus._w(
        live / "s1" / "terragrunt.hcl",
        'terraform {\n  source = "git@github.com:acme/links.git//modules/a?ref=v1.0.0"\n}\n',
    )
    out = tmp_path / "w"
    argv = [
        "prepare-modules", "--live", str(live), "--out", str(out), "--no-substitute", "--method", method,
        "--repo", f"git@github.com:acme/links.git={repo}",
    ]
    assert main(argv) == 0
    report = json.loads((out / "prepare_report.json").read_text())
    return out, report


def _sync(tmp_path: Path, out: Path) -> sqlite3.Connection:
    db = tmp_path / "g.db"
    flags = (out / "module_sources.args").read_text().split()
    assert main(["sync", str(tmp_path / "live"), "--db", str(db), *flags]) == 0
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    return conn


def _dest(report: dict) -> Path:
    return Path(report["commits"][0]["dest"])


def _unreadable(conn: sqlite3.Connection) -> int:
    return conn.execute("select count(*) from diagnostics where code = 'FILE_UNREADABLE'").fetchone()[0]


def _complete(conn: sqlite3.Connection) -> bool:
    return store.incomplete_codes(conn) == []


@pytest.mark.parametrize("method", ["archive", "sparse", "full"])
def test_sibling_dir_tf_link_target_is_prepared_and_sync_is_complete(tmp_path: Path, method: str) -> None:
    repo = _repo(tmp_path, {"modules/a/shared.tf": "../common/shared.tf"})
    out, report = _prepare(tmp_path, repo, method)
    dest = _dest(report)
    assert (dest / "modules" / "a" / "shared.tf").is_symlink()
    assert (dest / "modules" / "common" / "shared.tf").read_text() == SHARED
    conn = _sync(tmp_path, out)
    assert _unreadable(conn) == 0
    assert _complete(conn)
    assert report["commits"][0]["symlink_diagnostics"] == []


def test_link_to_a_directory_brings_the_directory(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"modules/a/vendor": "../common"})
    out, report = _prepare(tmp_path, repo)
    assert (_dest(report) / "modules" / "a" / "vendor" / "shared.tf").read_text() == SHARED
    conn = _sync(tmp_path, out)
    assert _unreadable(conn) == 0 and _complete(conn)


def test_chain_of_links_across_directories(tmp_path: Path) -> None:
    repo = _repo(
        tmp_path, {"modules/a/x.tf": "../b/y.tf", "modules/b/y.tf": "../common/shared.tf"},
    )
    out, report = _prepare(tmp_path, repo)
    dest = _dest(report)
    assert (dest / "modules" / "a" / "x.tf").resolve().read_text() == SHARED
    conn = _sync(tmp_path, out)
    assert _unreadable(conn) == 0 and _complete(conn)


def test_cycle_terminates_and_is_reported_by_link_path(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"modules/a/p.tf": "q.tf", "modules/a/q.tf": "p.tf"})
    _out, report = _prepare(tmp_path, repo)
    notes = report["commits"][0]["symlink_diagnostics"]
    assert {n["link"] for n in notes} == {"modules/a/p.tf", "modules/a/q.tf"}
    assert {n["code"] for n in notes} == {modules_prep.LINK_TOO_DEEP}


@pytest.mark.parametrize("method", ["archive", "sparse", "full"])
def test_escaping_and_absolute_links_are_not_followed(
    tmp_path: Path, method: str, capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "outside.tf").write_text(SECRET)
    repo = _repo(
        tmp_path,
        {"modules/a/esc.tf": "../../../outside.tf", "modules/a/abs.tf": str(tmp_path / "outside.tf"),
         "modules/a/up.tf": "../../../../../../etc/hosts"},
    )
    out, report = _prepare(tmp_path, repo, method)
    dest = _dest(report)
    notes = {n["link"]: n["code"] for n in report["commits"][0]["symlink_diagnostics"]}
    assert notes == {
        "modules/a/esc.tf": modules_prep.LINK_ESCAPES, "modules/a/abs.tf": modules_prep.LINK_ABSOLUTE,
        "modules/a/up.tf": modules_prep.LINK_ESCAPES,
    }
    for name in ("esc.tf", "abs.tf", "up.tf"):
        assert not os.path.lexists(dest / "modules" / "a" / name)
    assert (dest / "modules" / "a" / "main.tf").is_file()
    text = capsys.readouterr().out + (out / "prepare_report.json").read_text() + (out / "module_sources.args").read_text()
    assert "HOST-SECRET" not in text and "modules/a/esc.tf" in text
    assert not any("HOST-SECRET" in p.read_text() for p in dest.rglob("*.tf") if p.is_file())
    conn = _sync(tmp_path, out)
    assert _complete(conn)
    assert conn.execute("select count(*) from nodes where attrs_json like '%HOST-SECRET%'").fetchone()[0] == 0


def test_warm_cache_rebuilds_a_checkout_that_lacks_the_targets(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"modules/a/shared.tf": "../common/shared.tf"})
    out, report = _prepare(tmp_path, repo)
    dest = _dest(report)
    marker = modules_prep._marker(dest)
    info = json.loads(marker.read_text())
    assert "modules/common" in info["dirs"]  # the marker records the targets' directories
    info["dirs"] = ["modules/a"]  # what a pre-fix run recorded
    marker.write_text(json.dumps(info))
    shutil.rmtree(dest / "modules" / "common")
    _out2, report2 = _prepare(tmp_path, repo)
    assert report2["commits"][0]["reused"] is False
    assert (dest / "modules" / "common" / "shared.tf").read_text() == SHARED
    _out3, report3 = _prepare(tmp_path, repo)
    assert report3["commits"][0]["reused"] is True


@pytest.mark.parametrize("method", ["archive", "sparse", "full"])
@pytest.mark.parametrize("target", ["/etc", "../../..", "../../../.."])
def test_link_at_module_dir_itself_is_diagnosed_and_dropped(tmp_path: Path, method: str, target: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    corpus._git(repo, "init", "-q", "-b", "main")
    corpus._w(repo / "modules/common/shared.tf", SHARED)
    (repo / "modules").mkdir(exist_ok=True)
    os.symlink(target, repo / "modules/a")
    corpus._git(repo, "add", "-A")
    corpus._git(repo, "commit", "-q", "-m", "init")
    corpus._git(repo, "tag", "v1.0.0")
    out, report = _prepare(tmp_path, repo, method)
    dest = _dest(report)
    assert not (dest / "modules/a").is_symlink()
    root = dest.resolve()
    for p in dest.rglob("*"):
        if p.is_symlink():
            assert p.resolve().is_relative_to(root), p
    if method == "full":
        notes = {n["link"]: n["code"] for n in report["commits"][0]["symlink_diagnostics"]}
        assert notes.get("modules/a") in (modules_prep.LINK_ESCAPES, modules_prep.LINK_ABSOLUTE)


def test_sweep_keeps_links_inside_and_removes_everything_else(tmp_path: Path) -> None:
    dest = tmp_path / "d"
    corpus._w(dest / "modules" / "common" / "shared.tf", SHARED)
    corpus._w(dest / ".git" / "config", "[core]\n")
    corpus._w(tmp_path / "host" / "secret.tf", SECRET)
    keep = {"modules/a/shared.tf": "../common/shared.tf", "modules/a/dir": "../common", "modules/a/chain.tf": "shared.tf"}
    gone = {
        "modules/a/abs.tf": str(tmp_path / "host" / "secret.tf"),
        "modules/a/up.tf": "../../../host/secret.tf",
        "modules/a/updir": "../../../host",
        "modules/a/dangling.tf": "../common/missing.tf",
        "modules/a/git": "../../.git/config",
        "modules/a/loop.tf": "loop.tf",
    }
    for rel, target in {**keep, **gone}.items():
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, dest / rel)
    assert modules_prep.sweep_links(dest) == sorted(gone)
    assert all((dest / rel).is_symlink() for rel in keep)
    assert not any(os.path.lexists(dest / rel) for rel in gone)


def test_reused_checkout_is_swept_and_pre_sweep_markers_are_rebuilt(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"modules/a/shared.tf": "../common/shared.tf"})
    corpus._w(tmp_path / "host" / "secret.tf", SECRET)
    _out, report = _prepare(tmp_path, repo)
    dest = _dest(report)
    os.symlink(str(tmp_path / "host" / "secret.tf"), dest / "modules" / "a" / "planted.tf")
    _out2, report2 = _prepare(tmp_path, repo)
    assert report2["commits"][0]["reused"] is True
    assert not os.path.lexists(dest / "modules" / "a" / "planted.tf")  # swept on reuse
    marker = modules_prep._marker(dest)
    info = json.loads(marker.read_text())
    info.pop("link_sweep")  # what a v3 run recorded
    marker.write_text(json.dumps(info))
    _out3, report3 = _prepare(tmp_path, repo)
    assert report3["commits"][0]["reused"] is False


@pytest.mark.parametrize("method", ["archive", "full"])
def test_dangling_in_repo_link_is_reported_and_not_left_in_the_tree(tmp_path: Path, method: str) -> None:
    repo = _repo(tmp_path, {"modules/a/gone.tf": "./../common/./missing.tf", "modules/a/ok.tf": "./../common/shared.tf"})
    out, report = _prepare(tmp_path, repo, method)
    notes = report["commits"][0]["symlink_diagnostics"]
    assert [(n["link"], n["code"]) for n in notes] == [("modules/a/gone.tf", modules_prep.LINK_DANGLING)]
    dest = _dest(report)
    assert not os.path.lexists(dest / "modules" / "a" / "gone.tf")
    assert (dest / "modules" / "a" / "ok.tf").read_text() == SHARED  # "./" segments resolve like the plain form
    conn = _sync(tmp_path, out)
    assert _unreadable(conn) == 0 and _complete(conn)
