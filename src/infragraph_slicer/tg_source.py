"""Terragrunt `terraform.source` parsing, local-checkout mapping and git ref checks.

Everything here is static: git state is read straight from `.git` files (no git
subprocess, no network).
"""

from __future__ import annotations

import os
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl

from infragraph_slicer import confine

_FORCED_RE = re.compile(r"^([A-Za-z0-9]+)::(.*)$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:/*")
_SCP_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+@)?([A-Za-z0-9.-]+):(?!//)(.+)$")
_HEX_RE = re.compile(r"^[0-9a-f]{7,40}$")


@dataclass(frozen=True)
class SourceParts:
    raw: str
    kind: str  # local | git | tfr | remote
    getter: str
    base: str
    subdir: str
    query: dict[str, str] = field(default_factory=dict)

    @property
    def ref(self) -> str | None:
        return self.query.get("ref")


def _subdir_index(text: str) -> int:
    scheme = _SCHEME_RE.match(text)
    start = scheme.end() if scheme else 0
    return text.find("//", start)


def parse_source(raw: str) -> SourceParts:
    text = raw.strip()
    getter = ""
    forced = _FORCED_RE.match(text)
    if forced:
        getter, text = forced.group(1).lower(), forced.group(2)
    query: dict[str, str] = {}
    cut = text.rfind("?")
    if cut >= 0:
        query = dict(parse_qsl(text[cut + 1 :], keep_blank_values=True))
        text = text[:cut]
    subdir = ""
    idx = _subdir_index(text)
    if idx >= 0:
        subdir, text = text[idx + 2 :], text[:idx]
    if getter == "" and (text.startswith(("/", "./", "../")) or text in (".", "..")):
        kind = "local"
    elif text.startswith("tfr:") or getter == "tfr":
        kind = "tfr"
    elif getter == "git" or (
        getter == "" and (text.endswith(".git") or "git@" in text or text.startswith(("ssh://", "git://")))
    ):
        kind = "git"
    else:
        kind = "remote"
    return SourceParts(raw, kind, getter, text, subdir.strip("/"), query)


def normalize_remote(base: str) -> str:
    """host/path form of a repository URL; ssh, https and scp-style spellings compare equal."""
    text = base.strip()
    forced = _FORCED_RE.match(text)
    if forced:
        text = forced.group(2)
    if "://" not in text:
        scp = _SCP_RE.match(text)
        if scp:
            text = f"ssh://{scp.group(1)}/{scp.group(2)}"
    text = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", text)
    text = re.sub(r"^[^@/]*@", "", text)
    text = text.strip("/")
    if text.endswith(".git"):
        text = text[:-4]
    host, _, rest = text.partition("/")
    return f"{host.lower()}/{rest}" if rest else host.lower()


def map_remote(parts: SourceParts, mappings: tuple[tuple[str, Path], ...]) -> tuple[Path, Path] | None:
    """(checkout root, module dir) standing in for a remote source via --module-source, or None."""
    norm = normalize_remote(parts.base)
    if ".." in norm.split("/") or "." in norm.split("/"):
        return None  # a remote name never climbs around inside its mapping
    best: tuple[int, Path] | None = None
    for prefix, directory in mappings:
        pref = normalize_remote(prefix)
        if norm == pref or norm.startswith(pref + "/"):
            rest = norm[len(pref) :].strip("/")
            target = directory / rest if rest else directory
            if best is None or len(pref) > best[0]:
                best = (len(pref), target)
    if best is None:
        return None
    return best[1], (best[1] / parts.subdir if parts.subdir else best[1])


# ----------------------------------------------------------------- git state


@dataclass(frozen=True)
class GitState:
    known: bool
    reason: str = ""
    head: str = ""
    branch: str = ""
    tags: dict[str, str | None] = field(default_factory=dict)  # tag -> peeled commit (None = unknowable)
    branches: dict[str, str] = field(default_factory=dict)

    def fingerprint(self) -> str:
        if not self.known:
            return f"unknown:{self.reason}"
        tags = ",".join(f"{k}={v}" for k, v in sorted(self.tags.items()))
        return f"{self.head}|{self.branch}|{tags}"


def _read(path: Path) -> str | None:
    """Text of a git metadata file, through the shared confined-read helper (boundary and budget)."""
    result = confine.read_sync(path)
    if result.data is None:
        return None
    return result.data.decode("utf-8", errors="replace").strip()


def _peel(git_dir: Path, sha: str) -> str | None:
    """Commit a tag object points to; the sha itself for a commit; None if unreadable (packed)."""
    obj = git_dir / "objects" / sha[:2] / sha[2:]
    packed = confine.read_sync(obj)
    if packed.data is None:
        return None
    try:
        raw = zlib.decompress(packed.data)
    except zlib.error:
        return None
    header, _, body = raw.partition(b"\0")
    if header.startswith(b"tag "):
        for line in body.decode("utf-8", "replace").splitlines():
            if line.startswith("object "):
                return _peel(git_dir, line.split()[1])
        return None
    return sha


def _walk_refs(base: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not base.is_dir():
        return out
    for dirpath, _dirs, files in os.walk(base):
        for name in files:
            full = Path(dirpath) / name
            text = _read(full)
            if text and re.fullmatch(r"[0-9a-f]{40}", text):
                out[full.relative_to(base).as_posix()] = text
    return out


def _packed_refs(text: str) -> tuple[dict[str, str], dict[str, str]]:
    packed: dict[str, str] = {}
    peeled: dict[str, str] = {}
    last = ""
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith("^") and last:
            peeled[last] = line[1:].strip()
            continue
        sha, _, name = line.partition(" ")
        packed[name.strip()] = sha
        last = name.strip()
    return packed, peeled


def read_git_state(checkout: Path) -> GitState:
    git_dir = checkout / ".git"
    if not git_dir.exists():
        return GitState(False, "checkout has no .git directory")
    if not git_dir.is_dir():
        return GitState(False, ".git is a file (worktree or submodule), not read")
    head_text = _read(git_dir / "HEAD")
    if not head_text:
        return GitState(False, "cannot read .git/HEAD")
    packed_text = _read(git_dir / "packed-refs") or ""
    packed, peeled = _packed_refs(packed_text)
    heads = {f"refs/heads/{k}": v for k, v in _walk_refs(git_dir / "refs" / "heads").items()}
    tag_refs = {f"refs/tags/{k}": v for k, v in _walk_refs(git_dir / "refs" / "tags").items()}
    branch = head = ""
    if head_text.startswith("ref:"):
        ref = head_text[4:].strip()
        branch = ref.removeprefix("refs/heads/")
        head = heads.get(ref) or packed.get(ref) or ""
    elif re.fullmatch(r"[0-9a-f]{40}", head_text):
        head = head_text
    if not head:
        return GitState(False, "HEAD does not resolve to a commit", branch=branch)
    tags: dict[str, str | None] = {}
    all_tags = {**{k: v for k, v in packed.items() if k.startswith("refs/tags/")}, **tag_refs}
    fully_peeled = "fully-peeled" in packed_text
    for ref, sha in all_tags.items():
        name = ref.removeprefix("refs/tags/")
        if ref in peeled:
            tags[name] = peeled[ref]
        else:
            tags[name] = _peel(git_dir, sha)
            if tags[name] is None and fully_peeled and packed.get(ref) == sha:
                tags[name] = sha  # fully-peeled pack-refs: no ^ line means a plain commit
            if tags[name] is None and sha == head:
                tags[name] = sha  # a tag object never shares an id with a commit: this is a lightweight tag at HEAD
    all_heads = {**{k: v for k, v in packed.items() if k.startswith("refs/heads/")}, **heads}
    branches = {k.removeprefix("refs/heads/"): v for k, v in all_heads.items()}
    return GitState(True, "", head, branch, tags, branches)


def check_ref(ref: str | None, state: GitState, where: str) -> str | None:
    """Diagnostic text when ?ref= does not match the checkout's HEAD; None when it matches."""
    if not ref:
        return None
    if not state.known:
        return f"cannot verify ?ref={ref} against {where}: {state.reason}"
    head7 = state.head[:7]
    here = sorted(t for t, sha in state.tags.items() if sha == state.head)
    desc = f"HEAD {head7}" + (f" (tags: {', '.join(here)})" if here else "") + (f", branch {state.branch}" if state.branch else "")
    if ref in state.tags:
        sha = state.tags[ref]
        if sha == state.head:
            return None
        if sha is None:
            return f"cannot verify ?ref={ref} against {where}: tag object is packed, {desc}"
        return f"checkout {where} is at {desc}, but the source pins ?ref={ref} ({sha[:7]})"
    if ref == state.branch or ref == "HEAD":
        return None
    if ref in state.branches:
        if state.branches[ref] == state.head:
            return None
        return f"checkout {where} is at {desc}, but the source pins branch ?ref={ref} ({state.branches[ref][:7]})"
    if _HEX_RE.match(ref):
        return None if state.head.startswith(ref) else f"checkout {where} is at {desc}, but the source pins commit ?ref={ref}"
    return f"checkout {where} is at {desc}; ?ref={ref} is not a tag or branch known to the checkout"


def is_mismatch(problem: str) -> bool:
    """True when check_ref found a checkout at a different version; False when it merely could not verify."""
    return not problem.startswith("cannot verify")


_USERINFO_RE = re.compile(r"(?<=://)([^/\s@]+)(?=@)")


def _userinfo(match: "re.Match[str]") -> str:
    return match.group(1) if match.group(1) == "git" else "<redacted>"
_SECRET_QUERY_RE = re.compile(r"(?i)(pass|pwd|secret|token|key|credential|auth|sig)")


def scrub_source(text: str) -> str:
    """A source or connection URL with its embedded credentials removed (userinfo and secret-looking query values)."""
    out = _USERINFO_RE.sub(_userinfo, text) if "://" in text else text
    if "?" not in out or "://" not in out and "::" not in out:
        return out
    head, _, query = out.partition("?")
    parts = []
    for piece in query.split("&"):
        key, eq, value = piece.partition("=")
        parts.append(f"{key}=<redacted>" if eq and value and _SECRET_QUERY_RE.search(key) and key != "ref" else piece)
    return head + "?" + "&".join(parts)
