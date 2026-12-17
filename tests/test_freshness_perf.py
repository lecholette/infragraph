"""Freshness check: stat fast path, path resolution memo, shared check for `batch`."""

import os
import time
from pathlib import Path

import pytest

from infragraph_slicer import confine, store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import _Graph  # pyright: ignore[reportPrivateUsage]

MAIN_TF = 'resource "aws_s3_bucket" "b" {\n  bucket = "bkt"\n}\n'


def _tree(tmp_path: Path, age: bool = True) -> tuple[Path, Path]:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    (root / "main.tf").write_text(MAIN_TF)
    (root / "extra.tf").write_text('resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n')
    if age:  # files older than the racy window are eligible for the stat fast path
        old = time.time() - 3600
        for name in ("main.tf", "extra.tf"):
            os.utime(root / name, (old, old))
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    return root, db


def _stale(db: Path) -> list[str]:
    conn = store.connect(db)
    try:
        return store.is_stale(conn, store.get_meta(conn, "root") or "")
    finally:
        conn.close()


def test_unchanged_files_are_not_read_again(tmp_path, monkeypatch):
    _root, db = _tree(tmp_path)
    reads: list[str] = []
    real = confine.read_confined

    def counting(path, *a, **k):
        reads.append(Path(path).name)
        return real(path, *a, **k)

    monkeypatch.setattr(confine, "read_confined", counting)
    assert _stale(db) == []
    assert "main.tf" not in reads and "extra.tf" not in reads


def test_edit_with_same_size_is_detected(tmp_path):
    root, db = _tree(tmp_path)
    (root / "main.tf").write_text(MAIN_TF.replace("bkt", "bkx"))  # same length, new mtime
    assert _stale(db) == ["main.tf"]


def test_edit_restoring_mtime_but_new_inode_is_detected(tmp_path):
    root, db = _tree(tmp_path)
    before = (root / "main.tf").stat()
    replacement = root / "main.tf.new"
    replacement.write_text(MAIN_TF.replace("bkt", "bkx"))
    os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
    os.replace(replacement, root / "main.tf")
    assert _stale(db) == ["main.tf"]


def test_files_changed_inside_the_racy_window_are_hashed(tmp_path, monkeypatch):
    _root, db = _tree(tmp_path, age=False)  # mtimes are within seconds of the sync
    reads: list[str] = []
    real = confine.read_confined

    def counting(path, *a, **k):
        reads.append(Path(path).name)
        return real(path, *a, **k)

    monkeypatch.setattr(confine, "read_confined", counting)
    assert _stale(db) == []
    assert "main.tf" in reads


def test_snapshot_without_stat_table_still_checks(tmp_path):
    root, db = _tree(tmp_path)
    conn = store.connect(db)
    conn.execute("DROP TABLE file_stats")
    conn.commit()
    conn.close()
    assert _stale(db) == []
    (root / "main.tf").write_text(MAIN_TF + "\n")
    assert _stale(db) == ["main.tf"]


def test_realpath_cache_agrees_with_realpath(tmp_path):
    (tmp_path / "real" / "sub").mkdir(parents=True)
    (tmp_path / "real" / "sub" / "f.tf").write_text("x")
    os.symlink(tmp_path / "real", tmp_path / "link")
    os.symlink("real/sub/f.tf", tmp_path / "filelink")
    os.symlink(tmp_path / "nowhere", tmp_path / "dangling")
    probes = [
        tmp_path / "link" / "sub" / "f.tf",
        tmp_path / "link" / ".." / "real",
        tmp_path / "filelink",
        tmp_path / "dangling",
        tmp_path / "dangling" / "x",
        tmp_path / "real" / "missing" / "f.tf",
        tmp_path / "real" / "sub" / ".." / "sub" / "f.tf",
    ]
    with confine.realpath_cache():
        for probe in probes:
            assert confine.real_path(probe) == os.path.realpath(probe)
        for probe in probes:  # second pass answers from the memo
            assert confine.real_path(probe) == os.path.realpath(probe)


def test_batch_checks_freshness_once(tmp_path, monkeypatch, capsys):
    _root, db = _tree(tmp_path)
    calls = []
    real = store.is_stale
    monkeypatch.setattr(store, "is_stale", lambda *a, **k: calls.append(1) or real(*a, **k))
    script = tmp_path / "q.txt"
    script.write_text(
        "# comment\nquery --kind resource --count\nquery --kind resource --type aws_sqs_queue --format ids\n"
        "show module.nothing\nmap --format json\n"
    )
    rc = main(["batch", "--db", str(db), str(script)])
    out = capsys.readouterr().out
    assert len(calls) == 1
    assert "=== [1] query --kind resource --count" in out and "=== [1] rc=0" in out
    assert "aws_sqs_queue.q" in out
    assert "=== [3] rc=2" in out  # unknown address fails alone
    assert "=== [4] rc=0" in out
    assert rc == 2
    main(["map", "--db", str(db)])  # after the batch the next command checks again
    assert len(calls) == 2


def test_batch_refuses_stale_snapshot_and_runs_nothing(tmp_path, capsys):
    root, db = _tree(tmp_path)
    (root / "main.tf").write_text(MAIN_TF + "\n")
    script = tmp_path / "q.txt"
    script.write_text("query --kind resource --count\n")
    assert main(["batch", "--db", str(db), str(script)]) == 2
    captured = capsys.readouterr()
    assert "StaleSnapshotError" in captured.err
    assert "===" not in captured.out


def test_batch_rejects_db_override_and_unknown_commands(tmp_path, capsys):
    _root, db = _tree(tmp_path)
    script = tmp_path / "q.txt"
    script.write_text("query --db /elsewhere.db --count\nsync /tmp/x --db y\nquery --kind nope\n")
    assert main(["batch", "--db", str(db), str(script)]) == 2
    out = capsys.readouterr().out
    assert out.count("rc=2") == 3


def test_policy_attachment_index_matches_ref_and_literal_forms(tmp_path):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    (root / "main.tf").write_text(
        'resource "aws_iam_role" "r1" {\n  name = "r1"\n  assume_role_policy = "{}"\n}\n'
        'resource "aws_iam_role" "r2" {\n  name = "r2"\n  assume_role_policy = "{}"\n}\n'
        'resource "aws_iam_role" "r3" {\n  name = "r3"\n  assume_role_policy = "{}"\n}\n'
        'resource "aws_iam_policy" "a" {\n  name = "pol-a"\n  policy = "{}"\n}\n'
        'resource "aws_iam_policy" "b" {\n  name = "pol-b"\n  policy = "{}"\n}\n'
        'resource "aws_iam_role_policy_attachment" "x1" {\n  role = aws_iam_role.r1.name\n  policy_arn = aws_iam_policy.a.arn\n}\n'
        'resource "aws_iam_role_policy_attachment" "x2" {\n  role = aws_iam_role.r2.name\n  policy_arn = "arn:aws:iam::123456789012:policy/b"\n}\n'
        'resource "aws_iam_role_policy_attachment" "x3" {\n  role = aws_iam_role.r3.name\n  policy_arn = "pol-b"\n}\n'
    )
    db = tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    conn = store.connect(db)
    try:
        graph = _Graph(conn)
        pol = {n.name: n for n in graph.nodes if n.type == "aws_iam_policy"}
        assert [p.name for p in graph.attached_policy_principals(pol["a"])] == ["r1"]
        assert [p.name for p in graph.attached_policy_principals(pol["b"])] == ["r2", "r3"]
    finally:
        conn.close()


@pytest.mark.parametrize("text", ["plain ascii", "café", "a​b", "x‮y", "\U000e0041tag"])
def test_strip_invisible_matches_reference(text):
    from infragraph_slicer import safe_text

    reference = "".join(ch for ch in text if not safe_text._is_invisible.__wrapped__(ord(ch)))  # pyright: ignore[reportFunctionMemberAccess,reportPrivateUsage]
    assert safe_text.strip_invisible(text) == reference
