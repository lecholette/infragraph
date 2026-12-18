"""`infragraph-slicer prepare-modules`: find the module repos and refs a Terragrunt live repo pins, and check out
just enough of each to analyse it.

One discovery scan (reused on re-runs) lists every stack's remote module source. Sources are grouped by
NORMALIZED repository identity (`host/org/repo`: ssh, scp, https and bare spellings, with or without `.git`,
any host case all land together), each ref is resolved to a commit with git in the local clone (nothing is
fetched unless `--fetch`), and each distinct commit is materialized once, as a sparse worktree holding only the
module directories that are used plus whatever they reference through relative sources. The result is a
`module_sources.args` file for `sync` and a JSON report that classifies every failure with affected-stack counts.

Everything read from git is data: no hook, filter or script of a clone is run on purpose, refs and paths are
passed after `--`, and nothing outside `--out` is written except the worktree registration inside the clone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from infragraph_slicer import progress, store, tg_source
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps

REPO_NOT_PROVIDED = "REPO_NOT_PROVIDED"
REPO_NOT_CLONED = "REPO_NOT_CLONED"
TAG_MISSING = "TAG_MISSING"
BRANCH_MISSING = "BRANCH_MISSING"
COMMIT_MISSING = "COMMIT_MISSING"
REF_AMBIGUOUS = "REF_AMBIGUOUS"
REF_INVALID = "REF_INVALID"
SUBDIR_MISSING = "SUBDIR_MISSING"
MATERIALIZE_FAILED = "MATERIALIZE_FAILED"
FAILURE_CODES = (
    REPO_NOT_PROVIDED, REPO_NOT_CLONED, TAG_MISSING, BRANCH_MISSING, COMMIT_MISSING,
    REF_AMBIGUOUS, REF_INVALID, SUBDIR_MISSING, MATERIALIZE_FAILED,
)

MAX_NESTED_ROUNDS = 5
MAX_TF_BYTES = 1024 * 1024
GIT_TIMEOUT = 600
STAMP_SUFFIXES = (".hcl", ".tf", ".tf.json", ".tfvars", ".tfvars.json", ".sh", ".bash")
SKIP_DIRS = {".git", ".terraform", ".terragrunt-cache"}
_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_PLAIN_REF_RE = re.compile(r"^[A-Za-z0-9._/+-]+$")
_TAG_SHAPE_RE = re.compile(r"^(?:v|V)?[0-9]+(?:\.[0-9]+)+(?:[-+._][0-9A-Za-z._-]*)?$")
_TF_SOURCE_RE = re.compile(r'(?m)^\s*"?source"?\s*[=:]\s*"([^"\n]+)"')
_PATH_MODULE_RE = re.compile(r"path\.module\}?(/(?:\.\./)+[^\"'\s)}$,]*)")
_NON_GIT_GETTERS = {"s3", "gcs", "hg", "http", "https", "file", "smb"}
_ARCHIVE_RE = re.compile(r"\.(zip|tar|tgz|tar\.gz|tar\.bz2|tar\.xz|tbz2|txz|gz|bz2|xz)$")
_SOURCE_CAPABLE = ("git", "remote")


class PrepError(Exception):
    """A usage error: reported on stderr, exit code 2."""


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("GIT_SSH_COMMAND", "ssh -o BatchMode=yes -o ConnectTimeout=20")
    return env


def _git(clone: Path | str, *args: str, check: bool = False, timeout: int = GIT_TIMEOUT) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(clone), *args], capture_output=True, text=True,
        env=_git_env(), timeout=timeout,
        errors="replace",
    )
    if check and done.returncode:
        raise PrepError(f"git {args[0]} failed in {clone}: {_last_line(done.stderr)}")
    return done


def _last_line(text: str) -> str:
    lines = [ln for ln in text.strip().splitlines() if ln.strip()]
    return lines[-1] if lines else "error"


def human(n: float) -> str:
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


# ------------------------------------------------------------------ discovery


@dataclass
class Need:
    """One (repository, ref) pair some stack, or some module a stack uses, pins."""

    identity: str
    ref: str | None
    pairs: dict[str, set[str]] = field(default_factory=dict)  # module subdir -> stacks that use it
    forms: Counter[str] = field(default_factory=Counter)  # spelling of the repo URL as written -> uses
    nested: bool = False

    @property
    def subdirs(self) -> set[str]:
        return set(self.pairs)

    @property
    def stacks(self) -> set[str]:
        return {s for group in self.pairs.values() for s in group}

    def add(self, subdir: str, stacks: set[str]) -> None:
        self.pairs.setdefault(subdir, set()).update(stacks)

    def add_form(self, parts: tg_source.SafeSource) -> None:
        """Record one spelling of the repo URL, as the allowlist parser renders it."""
        self.forms[parts.form_text()] += 1


@dataclass
class Discovery:
    needs: dict[tuple[str, str | None], Need]
    counts: dict[str, int]
    reused: bool
    db: Path
    seconds: float


def _tree_stamp(live: Path) -> str:
    """Digest of (path, size, mtime) of every file a sync reads, plus the tool version: when it matches, the
    cached discovery scan is still the scan of this tree."""
    from infragraph_slicer import __version__

    h = hashlib.sha256(f"{__version__}\0{store.SCHEMA_VERSION}\0".encode())
    for dirpath, dirnames, filenames in os.walk(live):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if name.endswith(STAMP_SUFFIXES) or name == "terragrunt.hcl":
                full = os.path.join(dirpath, name)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                h.update(f"{os.path.relpath(full, live)}\0{st.st_size}\0{st.st_mtime_ns}\n".encode(errors="replace"))
    return h.hexdigest()


def _is_git_source(parts: tg_source.SafeSource) -> bool:
    if parts.kind == "git":
        return True
    if parts.kind != "remote" or parts.getter in _NON_GIT_GETTERS:
        return False
    if _ARCHIVE_RE.search(parts.path) or parts.scheme and parts.scheme_lower not in ("ssh", "git", "http", "https"):
        return False
    host = parts.identity().partition("/")[0]
    return "." in host  # `ns/name/provider` registry shorthand has no host


def discover(live: Path, work: Path, scan_db: Path | None, rescan: bool) -> Discovery:
    start = time.monotonic()
    reused = False
    if scan_db is not None:
        db = scan_db
        reused = True
        if not db.is_file():
            raise PrepError(f"--scan-db {db} does not exist")
    else:
        from infragraph_slicer.tf_extractor import sync_root

        db = work / "discovery.db"
        stamp_file = work / "discovery.stamp"
        stamp = _tree_stamp(live)
        if not rescan and db.is_file() and stamp_file.is_file() and stamp_file.read_text().strip() == stamp:
            reused = True
        else:
            stamp_file.unlink(missing_ok=True)  # a half-finished scan never counts as reusable
            sync_root(live, db)
            stamp_file.write_text(stamp + "\n")
    needs: dict[tuple[str, str | None], Need] = {}
    counts: Counter[str] = Counter()
    conn = store.connect(db)
    try:
        rows = conn.execute(
            "SELECT attrs_json FROM nodes WHERE kind = 'module' AND module_path = '' AND attrs_json LIKE ?",
            ('%"__stack__"%',),
        ).fetchall()
    finally:
        conn.close()
    for (raw,) in rows:
        try:
            meta = json.loads(raw).get("__stack__")
        except ValueError:
            continue
        if not isinstance(meta, dict):
            continue
        counts["stacks"] += 1
        stack = str(meta.get("path") or "")
        kind = str(meta.get("source_kind") or "")
        source = meta.get("source")
        if kind in ("local", "stack-dir", "none", "unresolved") or not isinstance(source, str):
            counts[kind if kind in ("local", "unresolved", "none") else "local" if kind == "stack-dir" else "unresolved"] += 1
            continue
        parts = tg_source.safe_source(source)
        if parts is None:
            counts["withheld"] += 1
            continue
        if parts.kind == "tfr" or not _is_git_source(parts):
            counts["registry_or_non_git"] += 1
            continue
        counts["remote"] += 1
        identity = parts.identity()
        key = (identity, parts.ref)
        need = needs.setdefault(key, Need(identity, parts.ref))
        need.add(parts.subdir, {stack})
        need.add_form(parts)
    return Discovery(needs, dict(counts), reused, db, time.monotonic() - start)


# ------------------------------------------------------------------ git: clones, refs, trees


class Clone:
    """A local clone: its refs (one for-each-ref pass) and commit lookups."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.valid = False
        self.error = ""
        self.tags: dict[str, set[str]] = {}
        self.branches: dict[str, set[str]] = {}
        self.fetched: str = ""
        self._trees: dict[str, Tree] = {}
        self.reload()

    def reload(self) -> None:
        self.tags, self.branches, self._trees = {}, {}, {}
        if not self.path.is_dir():
            self.error = "path does not exist"
            return
        probe = _git(self.path, "rev-parse", "--git-dir")
        if probe.returncode:
            self.error = _last_line(probe.stderr)
            return
        self.valid = True
        done = _git(self.path, "for-each-ref", "--format=%(refname)%09%(objecttype)%09%(objectname)%09%(*objectname)")
        for line in done.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) != 4:
                continue
            name, otype, obj, peeled = parts
            commit = peeled or obj
            if otype not in ("commit", "tag"):
                continue
            if name.startswith("refs/tags/"):
                self.tags.setdefault(name[len("refs/tags/"):], set()).add(commit)
            elif name.startswith("refs/heads/"):
                self.branches.setdefault(name[len("refs/heads/"):], set()).add(commit)
            elif name.startswith("refs/remotes/"):
                short = name[len("refs/remotes/"):].partition("/")[2]
                if short and short != "HEAD":
                    self.branches.setdefault(short, set()).add(commit)

    def resolve(self, ref: str) -> tuple[str, str, str]:
        """(commit, kind, "") or ("", failure code, detail). Fetches nothing."""
        if not _PLAIN_REF_RE.match(ref) or ref.startswith(("-", "/")) or ".." in ref:
            return "", REF_INVALID, "not a plain git ref name"
        tag = self.tags.get(ref, set())
        branch = self.branches.get(ref, set())
        if len(tag | branch) > 1:
            def show(commits: set[str]) -> str:
                return ",".join(sorted(c[:12] for c in commits))
            bits = []
            if tag:
                bits.append(f"tag -> {show(tag)}")
            if branch:
                bits.append(f"branch -> {show(branch)}")
            return "", REF_AMBIGUOUS, "; ".join(bits)
        if tag:
            return next(iter(tag)), "tag", ""
        if branch:
            return next(iter(branch)), "branch", ""
        if ref.startswith("refs/"):
            found = _git(self.path, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
            if found.returncode == 0 and found.stdout.strip():
                return found.stdout.strip(), "ref", ""
            return "", BRANCH_MISSING, "no such full ref"
        if _HEX_RE.match(ref):
            found = _git(self.path, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
            if found.returncode == 0 and found.stdout.strip():
                return found.stdout.strip(), "commit", ""
            if "ambiguous" in found.stderr:
                return "", REF_AMBIGUOUS, "abbreviated commit id matches several objects"
            return "", COMMIT_MISSING, "no such commit in the clone"
        if _TAG_SHAPE_RE.match(ref):
            return "", TAG_MISSING, "no such tag in the clone"
        return "", BRANCH_MISSING, "no such branch in the clone"

    def fetch(self) -> str:
        done = _git(self.path, "fetch", "--tags", "--force", "origin")
        self.fetched = "ok" if done.returncode == 0 else f"failed: {_last_line(done.stderr)}"
        self.reload()
        return self.fetched

    def tree(self, commit: str) -> "Tree":
        if commit not in self._trees:
            self._trees[commit] = Tree(self.path, commit)
        return self._trees[commit]


class Tree:
    """Every blob of one commit with its size, from a single `git ls-tree -r -l`."""

    def __init__(self, clone: Path, commit: str) -> None:
        self.sizes: dict[str, int] = {}
        self.dirs: set[str] = {""}
        self.by_dir: dict[str, list[str]] = {}
        self.links: set[str] = set()  # blobs of mode 120000 (symlinks)
        done = subprocess.run(
            ["git", "-C", str(clone), "ls-tree", "-r", "-l", "-z", commit], capture_output=True, env=_git_env(),
            timeout=GIT_TIMEOUT,
        )
        if done.returncode:
            raise PrepError(f"git ls-tree {commit[:12]} failed in {clone}: {_last_line(done.stderr.decode(errors='replace'))}")
        for rec in done.stdout.split(b"\0"):
            head, tab, path = rec.partition(b"\t")
            fields = head.split()
            if not tab or len(fields) < 4 or fields[1] != b"blob":
                continue
            name = path.decode(errors="replace")
            self.sizes[name] = int(fields[3])
            if fields[0] == b"120000":
                self.links.add(name)
            parent = str(PurePosixPath(name).parent)
            parent = "" if parent == "." else parent
            self.by_dir.setdefault(parent, []).append(name)
            while parent and parent not in self.dirs:
                self.dirs.add(parent)
                parent = str(PurePosixPath(parent).parent)
                parent = "" if parent == "." else parent

    @property
    def total(self) -> int:
        return sum(self.sizes.values())

    def selected_bytes(self, dirs: set[str]) -> tuple[int, int]:
        """(bytes, files) a cone-mode sparse checkout of `dirs` writes: everything under them, plus the files
        directly in each of their ancestors and in the root."""
        direct = {""}
        for d in dirs:
            p = PurePosixPath(d)
            for anc in p.parents:
                direct.add("" if str(anc) == "." else str(anc))
        size = files = 0
        for path, n in self.sizes.items():
            parent = str(PurePosixPath(path).parent)
            parent = "" if parent == "." else parent
            if parent in direct or any(path == d or path.startswith(d + "/") for d in dirs):
                size += n
                files += 1
        return size, files


class BlobReader:
    """`git cat-file --batch` for the .tf files of one clone."""

    def __init__(self, clone: Path) -> None:
        self.proc = subprocess.Popen(
            ["git", "-C", str(clone), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=_git_env(),
        )

    def read(self, commit: str, path: str) -> str | None:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(f"{commit}:{path}\n".encode(errors="replace"))
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if len(header) != 3 or header[1] != b"blob":
            return None
        size = int(header[2])
        body = self.proc.stdout.read(size + 1)[:size]
        return body.decode(errors="replace") if size <= MAX_TF_BYTES else ""

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=30)


# ------------------------------------------------------------------ closure of relative references


@dataclass
class CommitPlan:
    identity: str
    commit: str
    refs: set[str] = field(default_factory=set)
    root_stacks: dict[str, set[str]] = field(default_factory=dict)  # module subdir -> stacks that use it
    dirs: set[str] = field(default_factory=set)  # roots plus everything they reference relatively
    edges: dict[str, tuple[set[str], list[tuple[str, str | None, str, tg_source.SafeSource]]]] = field(default_factory=dict)
    closure: dict[str, set[str]] = field(default_factory=dict)  # root -> directories reached from it
    missing_roots: set[str] = field(default_factory=set)
    escaped: int = 0

    @property
    def roots(self) -> set[str]:
        return set(self.root_stacks)

    @property
    def stacks(self) -> set[str]:
        return {s for group in self.root_stacks.values() for s in group}

    def nested(self) -> list[tuple[str, str | None, str, tg_source.SafeSource, set[str]]]:
        """Remote git sources found inside the reached modules, with the stacks that reach them."""
        out: list[tuple[str, str | None, str, tg_source.SafeSource, set[str]]] = []
        for root, reached in self.closure.items():
            for d in reached:
                for ident, ref, sub, form in self.edges.get(d, (set(), []))[1]:
                    out.append((ident, ref, sub, form, self.root_stacks[root]))
        return out


def _join(base: str, rel: str) -> str | None:
    """`base/rel` normalized, or None when it climbs out of the repository."""
    path = os.path.normpath(os.path.join(base, rel)).replace(os.sep, "/")
    if path == ".":
        return ""
    if path == ".." or path.startswith("../") or path.startswith("/"):
        return None
    return path


def _scan_dir(plan: CommitPlan, tree: Tree, reader: BlobReader, d: str) -> None:
    """Parse the .tf files of one directory once: the directories and remote git sources they reference."""
    children: set[str] = set()
    remote: list[tuple[str, str | None, str, tg_source.SafeSource]] = []
    for path in tree.by_dir.get(d, ()):
        if not path.endswith((".tf", ".tf.json")) or tree.sizes[path] > MAX_TF_BYTES:
            continue
        text = reader.read(plan.commit, path)
        if not text:
            continue
        for src in _TF_SOURCE_RE.findall(text):
            if src.startswith(("./", "../")) or src in (".", ".."):
                found = _join(d, src)
                if found is None:
                    plan.escaped += 1
                elif found in tree.dirs:
                    children.add(found)
            elif "${" not in src:
                parts = tg_source.safe_source(src)
                if parts is not None and parts.kind != "local" and _is_git_source(parts):
                    remote.append((parts.identity(), parts.ref, parts.subdir, parts))
        for rel in _PATH_MODULE_RE.findall(text):
            target = _join(d, rel.lstrip("/"))
            if target is None:
                plan.escaped += 1
                continue
            if target not in tree.dirs:
                target = _join(target, "..") or ""
            if target and target in tree.dirs:
                children.add(target)
    plan.edges[d] = (children, remote)


def extend_closure(plan: CommitPlan, tree: Tree, reader: BlobReader) -> None:
    """Fill `plan.closure` and `plan.dirs`: every directory each root reaches through relative `source`s and
    `path.module/../` references. Directories are parsed once, however many roots reach them."""
    for root in plan.roots:
        if root and root not in tree.dirs:
            plan.missing_roots.add(root)
            continue
        seen: set[str] = set()
        queue = [root]
        while queue:
            d = queue.pop()
            if d in seen:
                continue
            seen.add(d)
            if d not in plan.edges:
                _scan_dir(plan, tree, reader, d)
            queue.extend(plan.edges[d][0] - seen)
        plan.closure[root] = seen
    plan.dirs = {d for reached in plan.closure.values() for d in reached}


def minimal_dirs(dirs: set[str]) -> list[str]:
    """The directories to sparse-check-out: root files come with cone mode, descendants of a kept one are implied."""
    keep = sorted(d for d in dirs if d)
    out: list[str] = []
    for d in keep:
        if not any(d == k or d.startswith(k + "/") for k in out):
            out.append(d)
    return out


# ------------------------------------------------------------------ in-repository symlinks

MAX_LINK_HOPS = 16  # links followed to resolve one link (chains); also stops cycles
MAX_LINK_ROUNDS = 16  # growth rounds of the directory set (a linked directory can hold further links)
LINK_ESCAPES = "LINK_ESCAPES_REPO"
LINK_ABSOLUTE = "LINK_ABSOLUTE"
LINK_TOO_DEEP = "LINK_CHAIN_TOO_DEEP_OR_CYCLIC"
LINK_DANGLING = "LINK_TARGET_MISSING"
LINK_UNREADABLE = "LINK_UNREADABLE"
_DROP_CODES = (LINK_ESCAPES, LINK_ABSOLUTE)


def _link_text(clone: Path, commit: str, path: str) -> str | None:
    done = _git(clone, "cat-file", "blob", f"{commit}:{path}")
    return done.stdout if done.returncode == 0 and len(done.stdout) <= 4096 else None


def _read_link(clone: Path, commit: str, path: str) -> tuple[str, list[str]]:
    """(problem code or "", target path segments) of the committed link at `path`; an absolute target is a problem."""
    text = _link_text(clone, commit, path)
    if not text:
        return LINK_UNREADABLE, []
    if text.startswith("/"):
        return LINK_ABSOLUTE, []
    return "", text.split("/")


def _target_needs(tree: Tree, cur: list[str]) -> tuple[str, set[str]]:
    """What a resolved in-repo path needs checked out: a directory itself, a file its parent; missing is dangling."""
    final = "/".join(cur)
    if final in tree.dirs:
        return "", {final}
    if final in tree.sizes:
        return "", {"/".join(cur[:-1])}
    return LINK_DANGLING, set()


def _resolve_link(clone: Path, tree: Tree, commit: str, link: str) -> tuple[str, set[str], str]:
    """Follow one committed symlink inside the repository tree of `commit`: (problem code or "", directories the
    result needs, resolved in-repo path). Only blob contents of that commit are read; the host filesystem is never
    consulted, and a target that leaves the repository or is absolute is a problem, not a path."""
    needs: set[str] = set()
    cur = link.split("/")[:-1]
    code, parts = _read_link(clone, commit, link)
    if code:
        return code, needs, ""
    pending = deque(parts)
    hops = 1
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not cur:
                return LINK_ESCAPES, needs, ""
            cur.pop()
            continue
        cur.append(part)
        if "/".join(cur) not in tree.links:
            continue
        hops += 1
        code, parts = (LINK_TOO_DEEP, []) if hops > MAX_LINK_HOPS else _read_link(clone, commit, "/".join(cur))
        if code:
            return code, needs, ""
        cur.pop()
        needs.add("/".join(cur))
        pending.extendleft(reversed(parts))
    code, target = _target_needs(tree, cur)
    return code, needs | target, "/".join(cur)


def close_symlinks(clone: Path, tree: Tree, commit: str, dirs: list[str], full: bool = False) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """Grow `dirs` with the directories that in-repository symlink targets (and the links of a chain) live in.

    Returns (dirs, [(code, link path)], links to delete from the checkout). A link whose target is absolute or
    climbs out of the repository is never followed: it is reported by its own path and removed from the prepared
    tree. With `full` the whole tree is checked out, so every link is examined, not just those under `dirs`
    (a link standing at a module directory path itself is not under any directory). Only blobs of `commit` are read."""
    have = set(dirs)
    notes: dict[str, str] = {}
    done: set[str] = set()
    for _ in range(MAX_LINK_ROUNDS):
        todo = sorted(l for l in tree.links - done if full or any(l.startswith(d + "/") for d in have))
        if not todo:
            break
        for link in todo:
            done.add(link)
            code, needs, _final = _resolve_link(clone, tree, commit, link)
            if code:
                notes[link] = code
            have.update(n for n in needs if n)
    drop = sorted(l for l, c in notes.items() if c in _DROP_CODES)
    return minimal_dirs(have), sorted((c, l) for l, c in notes.items()), drop


# ------------------------------------------------------------------ materialization


def _slug(identity: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "__", identity)


def _marker(path: Path) -> Path:
    return path.with_name(path.name + ".prep.json")


LINK_SWEEP_VERSION = 1  # bump when the sweep changes, so older checkouts are rebuilt, not reused


def sweep_links(dest: Path) -> list[str]:
    """Fail-closed: remove every symlink under `dest` whose real path is not an existing path inside `dest`.

    Runs on the tree as materialized (and on every reuse), so it holds whatever the git-tree check above concluded:
    links outside the selected dirs, dangling links, over-deep chains and case-folding on the host filesystem."""
    root = dest.resolve()
    removed: list[str] = []
    for dirpath, dirnames, filenames in os.walk(dest):  # os.walk never descends into directory symlinks
        for name in [*dirnames, *filenames]:
            p = Path(dirpath) / name
            if not p.is_symlink():
                continue
            real = Path(os.path.realpath(p))
            if not real.exists() or (real != root and root not in real.parents) or real == root / ".git" or (root / ".git") in real.parents:
                p.unlink()
                removed.append(p.relative_to(dest).as_posix())
    return sorted(removed)


def _reusable(dest: Path, commit: str, dirs: list[str], method: str) -> bool:
    marker = _marker(dest)
    if not dest.is_dir() or not marker.is_file():
        return False
    try:
        info = json.loads(marker.read_text())
    except ValueError:
        return False
    if info.get("commit") != commit or info.get("link_sweep") != LINK_SWEEP_VERSION:
        return False
    if method == "full" and info.get("method") != "full-worktree":
        return False
    have = info.get("dirs") or []
    if info.get("method") not in ("full", "full-worktree") and not all(any(d == h or d.startswith(h + "/") for h in have) for d in dirs):
        return False
    if info.get("method") in ("sparse", "full-worktree"):
        head = _git(dest, "rev-parse", "HEAD")
        if head.returncode or head.stdout.strip() != commit:
            return False
    return True


def _rmtree_owned(dest: Path, out: Path) -> None:
    """Remove a stale checkout, only ever beneath `out/modules`."""
    if dest.exists() and (out / "modules") in dest.parents:
        shutil.rmtree(dest, ignore_errors=True)


def materialize(
    clone: Path, commit: str, dirs: list[str], tree: Tree, dest: Path, out: Path, method: str, drop: list[str] | None = None,
) -> str:
    """Create or extend the checkout of `commit` at `dest`; returns the method actually used."""
    marker = _marker(dest)
    prior: dict[str, Any] = {}
    if marker.is_file():
        try:
            prior = json.loads(marker.read_text())
        except ValueError:
            prior = {}
    union = sorted(set(dirs) | set(prior.get("dirs") or [])) if prior.get("commit") == commit and dest.is_dir() else list(dirs)
    union = minimal_dirs(set(union))
    used = method
    if method == "archive":
        _rmtree_owned(dest, out)
        _archive(clone, commit, union, tree, dest)
    else:
        existing = dest.is_dir() and prior.get("commit") == commit and prior.get("method") in ("sparse", "full-worktree")
        if existing and prior.get("method") == "sparse" and method == "sparse":
            done = _git(dest, "sparse-checkout", "set", "--cone", "--", *union)
            if done.returncode:
                raise PrepError(f"sparse-checkout failed in {dest}: {_last_line(done.stderr)}")
        else:
            if dest.exists():
                _git(clone, "worktree", "remove", "--force", str(dest))
                _rmtree_owned(dest, out)
            _git(clone, "worktree", "prune")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if method == "sparse":
                added = _git(clone, "worktree", "add", "--detach", "--no-checkout", str(dest), commit)
                ok = added.returncode == 0
                if ok:
                    a = _git(dest, "sparse-checkout", "set", "--cone", "--", *union)
                    b = _git(dest, "checkout", "--detach", "--force", commit) if a.returncode == 0 else a
                    ok = a.returncode == 0 and b.returncode == 0
                if not ok:  # fallback: a full worktree
                    _git(clone, "worktree", "remove", "--force", str(dest))
                    _rmtree_owned(dest, out)
                    _git(clone, "worktree", "prune")
                    method = used = "full-worktree"
            if method != "sparse":
                added = _git(clone, "worktree", "add", "--detach", str(dest), commit)
                if added.returncode:
                    raise PrepError(f"git worktree add failed: {_last_line(added.stderr)}")
                used = "full-worktree"
    for rel in drop or ():  # links that leave the repository are not part of a prepared tree
        victim = dest / rel
        if victim.is_symlink():
            victim.unlink()
    sweep_links(dest)
    marker.write_text(json.dumps({"commit": commit, "method": used, "dirs": union, "link_sweep": LINK_SWEEP_VERSION}) + "\n")
    return used


def _data_filter_skipping_links(member: tarfile.TarInfo, path: str) -> tarfile.TarInfo | None:
    """The stdlib `data` filter, except a link it refuses (absolute, or out of the destination) is left out."""
    try:
        return tarfile.data_filter(member, path)
    except tarfile.FilterError:
        if member.issym() or member.islnk():
            return None
        raise


def _archive(clone: Path, commit: str, dirs: list[str], tree: Tree, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    paths = list(dirs)
    direct = {""}
    for d in dirs:
        for anc in PurePosixPath(d).parents:
            direct.add("" if str(anc) == "." else str(anc))
    for parent in direct:
        paths.extend(tree.by_dir.get(parent, ()))
    cmd = ["git", "-C", str(clone), "archive", "--format=tar", commit]
    if dirs:
        cmd += ["--", *paths]
    else:
        cmd += ["--", *tree.by_dir.get("", ())] if tree.by_dir.get("", ()) else []
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_git_env())
    assert proc.stdout is not None
    stream = proc.stdout
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            tar.extractall(dest, filter=_data_filter_skipping_links)
    finally:
        stream.close()
        err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        if proc.wait() != 0:
            raise PrepError(f"git archive failed: {_last_line(err)}")


# ------------------------------------------------------------------ the whole run


def parse_repo_specs(specs: list[str]) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for spec in specs:
        form, sep, path = spec.rpartition("=")
        if not sep or not form or not path:
            raise PrepError("--repo expects URL=LOCAL_CLONE")
        identity = tg_source.identity_of(form)
        if identity is None:
            raise PrepError("--repo URL is not a plain source URL (host, path, optional git@ login; no other userinfo)")
        clone = Path(path).expanduser().resolve()
        if identity in out and out[identity] != clone:
            raise PrepError(f"--repo gives two clones for {identity}: {out[identity]} and {clone}")
        out[identity] = clone
    return out


@dataclass
class Failure:
    code: str
    identity: str
    refs: tuple[str, ...]
    detail: str
    stacks: set[str]
    nested: bool = False


def _example(stacks: set[str], n: int = 5) -> list[str]:
    return sorted(stacks)[:n]


def run(args: argparse.Namespace) -> int:
    live = Path(args.live).expanduser().resolve()
    out = Path(args.out).expanduser().resolve()
    if not live.is_dir():
        raise PrepError(f"--live {live} is not a directory")
    if re.search(r"\s", str(out)):
        raise PrepError(f"--out {out} contains whitespace; pilot.sh splits module_sources.args on it")
    method = args.method
    clones = parse_repo_specs(args.repo)
    out.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    progress.phase("discover", "stacks and remote module sources")
    disc = discover(live, out, Path(args.scan_db).expanduser().resolve() if args.scan_db else None, args.rescan)
    print(
        f"discovery: {disc.counts.get('stacks', 0)} stacks, {disc.counts.get('remote', 0)} with a remote module source "
        f"({'reused scan' if disc.reused else 'scanned once'}, {disc.seconds:.1f}s)"
    )

    needs = disc.needs
    clone_objs: dict[str, Clone] = {ident: Clone(path) for ident, path in clones.items()}
    failures: list[Failure] = []
    resolved: dict[tuple[str, str | None], tuple[str, str]] = {}  # (identity, ref) -> (commit, kind)
    outcome: dict[tuple[str, str | None], tuple[str, str]] = {}  # (identity, ref) -> (failure code, detail)
    plans: dict[tuple[str, str], CommitPlan] = {}
    unpinned: dict[str, set[str]] = {}
    fetched: dict[str, str] = {}

    def settle(key: tuple[str, str | None]) -> None:
        identity, ref = key
        if key in resolved or key in outcome:
            return
        if ref is None:
            outcome[key] = ("UNPINNED", "source has no ?ref=")
            return
        if identity not in clone_objs:
            outcome[key] = (REPO_NOT_PROVIDED, "no --repo for this repository")
            return
        clone = clone_objs[identity]
        if not clone.valid:
            outcome[key] = (REPO_NOT_CLONED, f"{clone.path}: {clone.error}")
            return
        commit, kind, detail = clone.resolve(ref)
        if not commit and args.fetch and clone.fetched == "" and kind in (TAG_MISSING, BRANCH_MISSING, COMMIT_MISSING):
            fetched[identity] = clone.fetch()
            commit, kind, detail = clone.resolve(ref)
        if commit:
            resolved[key] = (commit, kind)
        else:
            outcome[key] = (kind, detail)

    readers: dict[str, BlobReader] = {}
    forms_seen: set[tuple[str, str, str | None, str, str]] = set()

    def signature() -> tuple[int, int, int, int]:
        return (
            len(needs), sum(len(n.subdirs) + len(n.stacks) for n in needs.values()), len(plans),
            sum(len(p.roots) + len(p.stacks) + len(p.dirs) for p in plans.values()),
        )

    try:
        before: tuple[int, int, int, int] | None = None
        for _round in range(MAX_NESTED_ROUNDS + 1):
            progress.phase("resolve", f"refs and module closure, round {_round + 1}")
            for key, need in sorted(needs.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
                settle(key)
                if key in resolved:
                    plan = plans.setdefault((key[0], resolved[key][0]), CommitPlan(key[0], resolved[key][0]))
                    plan.refs.add(key[1] or "")
                    for sub, group in need.pairs.items():
                        plan.root_stacks.setdefault(sub, set()).update(group)
            for n_plan, ((identity, commit), plan) in enumerate(sorted(plans.items()), 1):
                progress.step("closure", n_plan, len(plans), f"{identity}@{commit[:12]}")
                clone = clone_objs[identity]
                reader = readers.get(identity) or readers.setdefault(identity, BlobReader(clone.path))
                extend_closure(plan, clone.tree(commit), reader)
                for ident, ref, sub, form, group in plan.nested():
                    nd = needs.setdefault((ident, ref), Need(ident, ref, nested=True))
                    nd.add(sub, group)
                    mark = (identity, commit, ref, ident, form.form_text() + "//" + sub)
                    if mark not in forms_seen:
                        forms_seen.add(mark)
                        nd.add_form(form)
            now = signature()
            if now == before:
                break
            before = now
    finally:
        for r in readers.values():
            r.close()

    for key, (code, detail) in sorted(outcome.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        need = needs[key]
        if code == "UNPINNED":
            unpinned.setdefault(key[0], set()).update(need.stacks)
        else:
            failures.append(Failure(code, key[0], (key[1],) if key[1] else (), detail, need.stacks, need.nested))
    for plan in plans.values():
        for sub in sorted(plan.missing_roots):
            for ref in sorted(plan.refs):
                hit = set(needs[(plan.identity, ref or None)].pairs.get(sub, set()))
                if hit:
                    failures.append(Failure(SUBDIR_MISSING, plan.identity, (ref,) if ref else (), f"{sub} does not exist at {plan.commit[:12]}", hit))

    # ---- plan the disk use
    commit_rows: list[dict[str, Any]] = []
    naive = 0
    for (identity, commit), plan in sorted(plans.items()):
        tree = clone_objs[identity].tree(commit)
        dirs, link_notes, link_drop = close_symlinks(clone_objs[identity].path, tree, commit, minimal_dirs(plan.dirs), full=method == "full")
        sel_bytes, sel_files = tree.selected_bytes(set(dirs))
        dest = out / "modules" / _slug(identity) / commit[:12]
        full_bytes = tree.total
        naive += full_bytes * len(plan.refs)
        will_write = full_bytes if method == "full" else sel_bytes
        commit_rows.append({
            "repo": identity, "commit": commit, "refs": sorted(plan.refs), "stacks": len(plan.stacks), "dirs": dirs,
            "dir_count": len(dirs), "files": sel_files, "est_bytes": will_write, "full_tree_bytes": full_bytes,
            "dest": str(dest), "reused": _reusable(dest, commit, dirs, method), "escaped_relative_refs": plan.escaped,
            "symlink_diagnostics": [{"code": c, "link": l} for c, l in link_notes], "_drop": link_drop,
            "_plan": plan,
        })
    to_write = sum(int(r["est_bytes"]) for r in commit_rows if not r["reused"])
    already = sum(int(r["est_bytes"]) for r in commit_rows if r["reused"])
    full_equiv = sum(int(r["full_tree_bytes"]) for r in commit_rows)
    print(f"refs: {len(resolved)} resolved to {len(commit_rows)} distinct commits; {len(outcome) - sum(1 for v in outcome.values() if v[0] == 'UNPINNED')} refs failed")
    print(
        f"disk estimate ({'dry run: nothing written' if args.dry_run else 'before writing'}; apparent bytes, "
        f"before filesystem block rounding):"
    )
    print(f"  new checkouts          {human(to_write):>12}  ({sum(1 for r in commit_rows if not r['reused'])} commits)")
    print(f"  already on disk        {human(already):>12}  ({sum(1 for r in commit_rows if r['reused'])} commits)")
    print(f"  one full tree/commit   {human(full_equiv):>12}")
    print(f"  one full tree/ref      {human(naive):>12}  (the old per-ref worktree approach)")
    if args.max_bytes is not None and to_write > args.max_bytes:
        raise PrepError(f"estimated {human(to_write)} exceeds --max-bytes {human(args.max_bytes)}; nothing written")

    # ---- materialize
    mappings: dict[str, str] = {}
    written = 0
    if not args.dry_run:
        progress.phase("materialize", f"{len(commit_rows)} commits")
        for n_row, row in enumerate(commit_rows, 1):
            progress.step("checkout", n_row, len(commit_rows), str(row["repo"]))
            plan = row.pop("_plan")
            drop = row.pop("_drop")
            dest = Path(row["dest"])
            if row["reused"]:
                row["method"] = json.loads(_marker(dest).read_text()).get("method", method)
                sweep_links(dest)  # a reused tree is swept too: nothing escaping survives from any earlier run
                continue
            clone = clone_objs[plan.identity]
            try:
                row["method"] = materialize(clone.path, plan.commit, list(row["dirs"]), clone.tree(plan.commit), dest, out, method, drop)
                written += int(row["est_bytes"])
            except (PrepError, OSError, tarfile.TarError, subprocess.SubprocessError) as exc:
                row["method"] = "failed"
                failures.append(Failure(MATERIALIZE_FAILED, plan.identity, tuple(sorted(plan.refs)), safe_inline(exc), set(plan.stacks)))
                row["failed"] = True
    else:
        for row in commit_rows:
            row.pop("_plan")
            row.pop("_drop")
    failed_commits = {(r["repo"], r["commit"]) for r in commit_rows if r.get("failed")}
    for (identity, ref), (commit, _kind) in sorted(resolved.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        if (identity, commit) in failed_commits:
            continue
        dest = out / "modules" / _slug(identity) / commit[:12]
        spellings = [identity]
        if args.all_forms:
            spellings = sorted({f for f in needs[(identity, ref)].forms} | {identity})
        for spelling in spellings:
            mappings[f"{spelling}@{ref}"] = str(dest)
    lines = [f"--module-source={p}={d}" for p, d in sorted(mappings.items())]
    if not args.no_substitute:
        subs = {ident for ident in clone_objs if clone_objs[ident].valid and (
            ident in unpinned or any(f.identity == ident and f.code != REPO_NOT_PROVIDED for f in failures))}
        lines += [f"--module-source={ident}={clone_objs[ident].path}" for ident in sorted(subs)]
    args_path = out / "module_sources.args"
    if not args.dry_run:
        tmp = args_path.with_name(args_path.name + ".tmp")
        tmp.write_text("\n".join(lines) + ("\n" if lines else ""))
        os.replace(tmp, args_path)

    # ---- report
    summary: dict[str, dict[str, Any]] = {}
    for code in FAILURE_CODES:
        rows = [f for f in failures if f.code == code]
        if rows:
            summary[code] = {
                "refs": len({(f.identity, f.refs) for f in rows}),
                "stacks": len({s for f in rows for s in f.stacks}),
            }
    report: dict[str, Any] = {
        "schema": 1,
        "live": str(live),
        "out": str(out),
        "dry_run": bool(args.dry_run),
        "method": method,
        "discovery": {
            "db": str(disc.db), "reused_scan": disc.reused, "seconds": round(disc.seconds, 2), **disc.counts,
            "distinct_repos": len({k[0] for k in needs}), "distinct_repo_refs": len(needs),
        },
        "repos": [
            {
                "identity": ident,
                "clone": str(clone_objs[ident].path) if ident in clone_objs else None,
                "clone_ok": clone_objs[ident].valid if ident in clone_objs else False,
                "fetched": fetched.get(ident, ""),
                "forms": dict(sum((nd.forms for k, nd in needs.items() if k[0] == ident), Counter())),
                "refs": sorted({str(k[1] or "(none)") for k in needs if k[0] == ident}),
                "stacks": len({s for k, nd in needs.items() if k[0] == ident for s in nd.stacks}),
            }
            for ident in sorted({k[0] for k in needs} | set(clones))
        ],
        "refs": [
            {
                "repo": ident, "ref": ref, "commit": commit, "kind": kind,
                "stacks": len(needs[(ident, ref)].stacks), "nested": needs[(ident, ref)].nested,
            }
            for (ident, ref), (commit, kind) in sorted(resolved.items(), key=lambda kv: (kv[0][0], kv[0][1] or ""))
        ],
        "commits": commit_rows,
        "failures": [
            {
                "code": f.code, "repo": f.identity, "ref": f.refs[0] if len(f.refs) == 1 else None, "refs": list(f.refs), "detail": f.detail, "stacks": len(f.stacks),
                "example_stacks": _example(f.stacks), "nested": f.nested,
            }
            for f in sorted(failures, key=lambda f: (FAILURE_CODES.index(f.code), f.identity, f.refs))
        ],
        "failure_summary": summary,
        "unpinned": {ident: len(s) for ident, s in sorted(unpinned.items())},
        "unused_repo_args": sorted(set(clones) - {k[0] for k in needs}),
        "disk": {
            "estimated_new_bytes": to_write, "already_on_disk_bytes": already, "full_tree_per_commit_bytes": full_equiv,
            "full_tree_per_ref_bytes": naive, "written_bytes_estimate": written,
        },
        "mappings": len(lines),
        "args_file": None if args.dry_run else str(args_path),
        "seconds": round(time.monotonic() - started, 2),
    }
    report_path = Path(args.report).expanduser() if args.report else out / "prepare_report.json"
    report_path.write_text(safe_json_dumps(report, indent=1) + "\n")

    # ---- console
    if failures:
        print("failures (affected stacks, distinct refs):")
        for code, row in summary.items():
            print(f"  {code:<18} {row['stacks']:>5} stacks  {row['refs']:>3} refs")
        shown = 0
        for f in sorted(failures, key=lambda f: -len(f.stacks)):
            if shown >= 12:
                print(f"  ... {len(failures) - shown} more in the report")
                break
            shown += 1
            ex = ", ".join(safe_inline(s, 60) for s in _example(f.stacks, 2))
            print(f"  {f.code} {safe_inline(f.identity, 80)} ref={safe_inline(",".join(f.refs), 60)}: {len(f.stacks)} stacks (e.g. {ex}) {safe_inline(f.detail, 100)}")
    link_rows = [(r, d) for r in commit_rows for d in r["symlink_diagnostics"]]
    if link_rows:
        print(f"symlinks not resolved ({len(link_rows)}):")
        for r, d in link_rows[:12]:
            print(f"  {d['code']} {safe_inline(r['repo'], 60)}@{str(r['commit'])[:12]} link={safe_inline(d['link'], 100)}")
        if len(link_rows) > 12:
            print(f"  ... {len(link_rows) - 12} more in the report")
    if unpinned:
        print("unpinned (no ?ref=): " + ", ".join(f"{safe_inline(i, 60)} {len(s)} stacks" for i, s in unpinned.items()))
    unused = report["unused_repo_args"]
    if unused:
        print("--repo not used by any stack: " + ", ".join(safe_inline(u, 80) for u in unused))
    print(f"{'would write' if args.dry_run else 'wrote'} {len(lines)} mappings" + ("" if args.dry_run else f" to {args_path}"))
    print(f"report: {report_path}")
    return 1 if args.strict and failures else 0


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "prepare-modules",
        help="resolve and check out the module repos and refs a Terragrunt live repo pins",
        description=(
            "Scan the live repo once, group remote module sources by normalized repository, resolve each ref to a "
            "commit in your local clone (nothing is fetched unless --fetch), materialize each commit once and write "
            "module_sources.args for `sync`."
        ),
    )
    p.add_argument("--quiet", action="store_true", help="no progress output on stderr")
    p.add_argument("--live", required=True, help="the Terragrunt live repository root")
    p.add_argument(
        "--repo", action="append", default=[], metavar="URL=CLONE",
        help="local clone of a module repository, URL in any form (git::ssh://git@host/org/repo.git, git@host:org/repo, https://host/org/repo, host/org/repo); repeatable",
    )
    p.add_argument("--out", default=os.path.expanduser("~/infragraph-work"), help="work directory (default ~/infragraph-work)")
    p.add_argument("--dry-run", action="store_true", help="plan and print the disk estimate; create no checkouts and no args file")
    p.add_argument("--fetch", action="store_true", help="git fetch --tags origin in a clone when a ref is missing (the only network use)")
    p.add_argument("--method", choices=("sparse", "full", "archive"), default="sparse",
                   help="sparse worktree of the used module dirs (default; falls back to a full worktree), full worktree, or git archive of the used dirs")
    p.add_argument("--scan-db", default=None, help="use this existing sync database as the discovery scan")
    p.add_argument("--rescan", action="store_true", help="ignore the cached discovery scan")
    p.add_argument("--no-substitute", action="store_true", help="do not add PREFIX=CLONE substitutes for refs that did not resolve")
    p.add_argument("--all-forms", action="store_true", help="also emit one mapping per URL spelling seen (only needed by an older sync)")
    p.add_argument("--max-bytes", type=int, default=None, help="refuse to write more than this many estimated bytes")
    p.add_argument("--report", default=None, help="JSON report path (default OUT/prepare_report.json)")
    p.add_argument("--strict", action="store_true", help="exit 1 when any ref failed")


def cmd(args: argparse.Namespace) -> int:
    try:
        with progress.session(quiet=getattr(args, "quiet", False)):
            return run(args)
    except PrepError as exc:
        print(f"prepare-modules: {safe_inline(exc, 500)}", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired as exc:
        print(f"prepare-modules: git timed out: {safe_inline(exc.cmd, 200)}", file=sys.stderr)
        return 2
