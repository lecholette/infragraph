"""Terragrunt `terraform.source` parsing and `--module-source` mapping.

Everything here is static and text-only: no `.git` reading, no subprocess, no network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

_FORCED_RE = re.compile(r"^([A-Za-z0-9]+)::(.*)$", re.S)
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://(.*)$", re.S)
_HOST = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_AUTH_RE = re.compile(rf"^(?:([A-Za-z0-9._-]{{1,64}})@)?({_HOST})(?::([0-9]{{1,5}}))?$")
_SCP_RE = re.compile(rf"^(?:(git)@)?({_HOST}):(?!//)(.+)$", re.S)
_PATH_RE = re.compile(r"^[A-Za-z0-9._~/+=,-]*$")
_LOCAL_RE = re.compile(r"^[A-Za-z0-9._~/+=, -]*$")
_VALUE_RE = re.compile(r"^[A-Za-z0-9._/+-]+$")
_DEFAULT_PORTS = {"http": "80", "https": "443"}
_MAX_LEN = 2048

_PARAM_SHAPES = {
    "depth": re.compile(r"^[0-9]{1,4}$"),
    "archive": re.compile(r"^(?:zip|tar|tgz|tar\.gz|tar\.bz2|tar\.xz|tbz2|txz|gz|bz2|xz)$"),
    "rev": re.compile(r"^[0-9a-fA-F]{7,64}$"),
    "version": re.compile(r"^v?[0-9]+(?:\.[0-9]+){0,2}(?:[-+][0-9A-Za-z.-]+)?$"),
}

# The only query parameters a source may carry into storage or output, and only with a value of this plain shape
# (after ONE percent-decode). Everything else is dropped and the source is marked "params withheld".
ALLOWED_PARAMS = ("ref", "depth", "version", "archive", "rev", "tag", "branch")

WITHHELD = "<source withheld>"


@dataclass(frozen=True)
class SafeSource:
    """A source that matched the allowlist grammar. Nothing outside the grammar is ever kept, so every field,
    `display()` and `identity()` are safe to store and print. There is no raw text on purpose."""

    kind: str  # local | git | tfr | remote
    form: str  # url | scp | plain | local
    getter: str  # lower case, "" when none
    scheme: str  # as written, "" when none
    user: str  # "" or "git"; or, for dev.azure.com only, the organization (the first path segment)
    host: str  # as written
    port: str
    path: str  # url form: with its leading "/"; others: as written
    subdir: str
    params: tuple[tuple[str, str], ...] = ()
    withheld: bool = False  # some query parameter was dropped

    @property
    def ref(self) -> str | None:
        return dict(self.params).get("ref")

    @property
    def scheme_lower(self) -> str:
        return self.scheme.lower()

    def _head(self) -> str:
        out = f"{self.getter}::" if self.getter else ""
        if self.form == "local":
            return out + self.path
        if self.form == "url":
            return f"{out}{self.scheme}://{self.user + '@' if self.user else ''}{self.host}{':' + self.port if self.port else ''}{self.path}"
        if self.form == "scp":
            return f"{out}{self.scheme + '://' if self.scheme else ''}{self.user + '@' if self.user else ''}{self.host}:{self.path}"
        return out + self.host + (f"/{self.path}" if self.path else "")

    def form_text(self) -> str:
        """The repository spelling as written: getter, scheme, login, host, path; no subdir, no query."""
        return self._head()

    def display(self) -> str:
        """The source as written, restricted to the grammar: `git::ssh://git@github.com/org/repo.git//sub?ref=v1`."""
        out = self._head() + (f"//{self.subdir}" if self.subdir else "")
        if self.params:
            out += "?" + "&".join(f"{k}={v}" for k, v in self.params)
        return out

    def identity(self) -> str:
        """host/path form of the repository; every spelling of one repository gives the same text.

        ssh, git and https URLs, scp-style `git@host:org/repo`, a bare `host/org/repo`, with or without `.git` or a
        trailing slash, any case of the host, and an ssh/git port or a default http(s) port reduce to
        `host/org/repo`. The path keeps its case."""
        if self.form == "local":
            return self.path
        path = self.path.strip("/")
        if path.endswith(".git"):
            path = path[:-4]
        host = self.host.lower()
        scheme = self.scheme_lower
        keep_port = self.port and not (scheme.endswith("ssh") or scheme == "git" or _DEFAULT_PORTS.get(scheme) == self.port)
        if keep_port:
            host += ":" + self.port
        return f"{host}/{path}" if host and path else host or path

    def compact(self) -> str:
        """What is stored for mapping and comparison: identity, subdir and ref only."""
        if self.kind == "local":
            return self.path + (f"//{self.subdir}" if self.subdir else "")
        out = self.identity()
        if self.subdir:
            out += f"//{self.subdir}"
        if self.ref:
            out += f"?ref={self.ref}"
        return out


def _split_subdir(text: str) -> tuple[str, str] | None:
    path, sep, sub = text.partition("//")
    if not _PATH_RE.match(path) or not _PATH_RE.match(sub):
        return None
    return path, sub.strip("/")


def _query(query: str) -> tuple[tuple[tuple[str, str], ...], bool]:
    params: dict[str, str] = {}
    withheld = False
    for piece in query.split("&"):
        if not piece:
            continue
        key, eq, value = piece.partition("=")
        decoded = unquote(value) if eq else ""
        if key not in ALLOWED_PARAMS or not eq or not _VALUE_RE.match(decoded) or not _PARAM_SHAPES.get(key, _VALUE_RE).match(decoded):
            withheld = True
            continue
        params[key] = decoded
    return tuple(params.items()), withheld


def safe_source(raw: object) -> SafeSource | None:
    """Parse a source against the allowlist grammar, or None. The one place a source is read.

    `[getter::][scheme://][git@]host[:port]/path[//subdir][?query]`, the scp form `[git@]host:path[//subdir][?query]`,
    a local path, or a registry/`host/path` shorthand. The host is DNS characters; the only userinfo is exactly `git`;
    the query keeps only allowlisted keys whose value is a plain token after one percent-decode, every other
    parameter is dropped and `withheld` is set. Anything that does not match is None."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or len(text) > _MAX_LEN:
        return None
    if "@" in text.partition("?")[2]:
        return None  # a login whose password holds a '?' would otherwise be cut there and kept as a path
    head, _, query = text.partition("?")
    params, withheld = _query(query) if "?" in text else ((), False)
    getter = ""
    forced = _FORCED_RE.match(head)
    if forced:
        getter, head = forced.group(1).lower(), forced.group(2)
    if not getter and (head.startswith(("/", "./", "../")) or head in (".", "..")):
        if not _LOCAL_RE.match(head):
            return None
        idx = head.find("//", 1)
        path, sub = (head[:idx], head[idx + 2 :].strip("/")) if idx >= 0 else (head, "")
        return SafeSource("local", "local", "", "", "", "", "", path, sub, params, withheld)
    scheme = user = host = port = path = ""
    form = "plain"
    found = _SCHEME_RE.match(head)
    if found:
        scheme, rest = found.group(1), found.group(2)
        auth, slash, tail = rest.partition("/")
        auth_m = _AUTH_RE.match(auth)
        if auth_m and not (auth_m.group(3) is None and ":" in auth):
            form, user, host, port, path = "url", auth_m.group(1) or "", auth_m.group(2), auth_m.group(3) or "", slash + tail
            if user and user != "git" and not (host.lower() == "dev.azure.com" and user == tail.partition("/")[0]):
                return None  # the only other login is Azure DevOps' `org@dev.azure.com/org/...`
        elif auth == "" and scheme.lower() in ("file", "tfr"):
            form, path = "url", slash + tail
        else:
            scp = _SCP_RE.match(rest)
            if not scp or scheme.lower() not in ("ssh", "git+ssh"):
                return None
            form, user, host, path = "scp", scp.group(1) or "", scp.group(2), scp.group(3)
    else:
        scp = _SCP_RE.match(head)
        if scp:
            form, user, host, path = "scp", scp.group(1) or "", scp.group(2), scp.group(3)
        else:
            first, _, path = head.partition("/")
            if not _AUTH_RE.match(first) or ":" in first or "@" in first:
                return None
            host = first
    split = _split_subdir(path)
    if split is None:
        return None
    path, sub = split
    if form == "url" and path and not path.startswith("/"):
        return None
    kind = "remote"
    if scheme.lower() == "tfr" or getter == "tfr":
        kind = "tfr"
    elif getter == "git" or (not getter and (path.rstrip("/").endswith(".git") or user or scheme.lower() in ("ssh", "git"))):
        kind = "git"
    return SafeSource(kind, form, getter, scheme, user, host, port, path, sub, params, withheld)


def identity_of(text: str) -> str | None:
    """`safe_source(text).identity()`, or None when `text` is not a source."""
    parsed = safe_source(text)
    return parsed.identity() if parsed else None


def display_of(text: object) -> str:
    """A source as it may be stored or printed: its `display()`, or `<source withheld>`."""
    parsed = safe_source(text)
    return parsed.display() if parsed else WITHHELD


_TOKEN_SPLIT = re.compile(r"([\s\"'()<>\[\]{}]+)")


def safe_text(text: str) -> str:
    """Free text that may quote a source or connection URL: every URL-looking or scp-looking token is replaced by its
    allowlisted `display()`, or `<source withheld>` when it does not parse. Other tokens pass untouched.

    A password may hold whitespace, quotes or brackets, which cut a URL into tokens. So once a token holding ':' is
    seen, an '@' anywhere later in the text withholds everything from that token on."""
    if "://" not in text and "@" not in text:
        return text
    out = []
    pieces = _TOKEN_SPLIT.split(text)
    for i, token in enumerate(pieces):
        if token and not _TOKEN_SPLIT.fullmatch(token):
            # a login may start in any token holding ':' (scheme or scp form) and end at a later '@'
            if ":" in token and "@" in "".join(pieces[i + 1 :]):
                out.append(WITHHELD)
                break
            if "://" in token or ("@" in token and ":" in token):
                token = display_of(token)
        out.append(token)
    return "".join(out)


@dataclass(frozen=True)
class Mapping:
    """A `--module-source` choice for one stack: where the checkout is and what it is asserted to be."""

    checkout: Path
    module_dir: Path
    prefix: str  # normalized host/path prefix that matched
    ref: str | None  # the ref the user asserted the directory holds (exact form), None for a substitute
    exact: bool
    root: Path  # the --module-source directory itself: nothing the mapping yields may leave it


def split_mapping(spec: str) -> tuple[str, str | None]:
    """`PREFIX@REF` -> (PREFIX, REF); `PREFIX` -> (PREFIX, None).

    An `@` is a ref separator only when a path comes before it, so `git@host:org/repo` and
    `ssh://git@host/org/repo` keep their user part."""
    body = _FORCED_RE.sub(r"\2", spec, count=1) if _FORCED_RE.match(spec) else spec
    scheme = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", body)
    body = body[scheme.end() :] if scheme else body
    head, sep, tail = body.rpartition("@")
    if sep and "/" in head and tail:
        return spec[: len(spec) - len(tail) - 1], tail
    return spec, None


def _climbs(text: str) -> bool:
    return any(seg in ("..", ".") for seg in text.replace("\\", "/").split("/"))


def map_remote(parts: SafeSource, mappings: tuple[tuple[str, Path], ...]) -> Mapping | None:
    """The mapping standing in for a remote source, or None.

    An exact mapping (`PREFIX@REF=DIR`) applies only to a source pinned to that very ref; a substitute
    (`PREFIX=DIR`) applies to any ref. The longest prefix wins and an exact mapping beats a substitute
    of equal length. A `..` anywhere in the source name or its //subdir never maps."""
    norm = parts.identity()
    if _climbs(norm) or _climbs(parts.subdir):
        return None  # a remote name never climbs around inside its mapping
    best: tuple[tuple[int, int], Mapping] | None = None
    for spec, directory in mappings:
        raw_prefix, asserted = split_mapping(spec)
        pref = identity_of(raw_prefix)
        if pref is None:
            continue  # a prefix that is not a plain source maps nothing
        if not (norm == pref or norm.startswith(pref + "/")):
            continue
        if asserted is not None and asserted != parts.ref:
            continue  # exact mapping for another ref: says nothing about this source
        rest = norm[len(pref) :].strip("/")
        target = directory / rest if rest else directory
        module_dir = target / parts.subdir if parts.subdir else target
        found = Mapping(target, module_dir, pref, asserted, asserted is not None, directory)
        key = (len(pref), 1 if asserted is not None else 0)
        if best is None or key > best[0]:
            best = (key, found)
    return best[1] if best is not None else None


def require_source(raw: str) -> SafeSource:
    """`safe_source(raw)`, or ValueError (the message never quotes `raw`)."""
    parsed = safe_source(raw)
    if parsed is None:
        raise ValueError("not a plain source")
    return parsed
