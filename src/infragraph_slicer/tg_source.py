"""Terragrunt `terraform.source` parsing and `--module-source` mapping.

Everything here is static and text-only: no `.git` reading, no subprocess, no network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus

_FORCED_RE = re.compile(r"^([A-Za-z0-9]+)::(.*)$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:/*")
_SCP_RE = re.compile(r"^(?:[^/@\s]+@)?([A-Za-z0-9.-]+):(?!//)(.+)$")
_PLAIN_REF_RE = re.compile(r"^[A-Za-z0-9._/+-]+$")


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

    @property
    def shown_ref(self) -> str | None:
        """The ref as it may be stored or printed: a ref is a plain name, anything else may smuggle a secret."""
        ref = self.ref
        return ref if not ref or _PLAIN_REF_RE.match(ref) else "<redacted>"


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


_SCHEME_CAPTURE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
_SCP_IN_SCHEME_RE = re.compile(r"^(?:[^/@\s]+@)?([A-Za-z0-9.-]+):(?![0-9]+(?:/|$))(.+)$")
_DEFAULT_PORTS = {"http": "80", "https": "443"}


def normalize_remote(base: str) -> str:
    """host/path form of a repository URL; every spelling of one repository compares equal.

    ssh, git and https URLs, scp-style `git@host:org/repo`, a scp path wrongly put behind a scheme
    (`ssh://git@host:org/repo`), a bare `host/org/repo`, with or without `.git` or a trailing slash, any case of
    the host, and an ssh/git port or a default http(s) port all reduce to `host/org/repo`. The path keeps its case."""
    text = base.strip()
    forced = _FORCED_RE.match(text)
    if forced:
        text = forced.group(2)
    scheme = "ssh" if "://" not in text and _SCP_RE.match(text) else ""
    if scheme:
        scp = _SCP_RE.match(text)
        assert scp is not None
        text = f"{scp.group(1)}/{scp.group(2)}"
    else:
        found = _SCHEME_CAPTURE_RE.match(text)
        if found:
            scheme = found.group(1).lower()
            text = text[found.end() :]
            in_scheme = _SCP_IN_SCHEME_RE.match(text) if _userinfo_end(text) < 0 else None
            if in_scheme:
                text = f"{in_scheme.group(1)}/{in_scheme.group(2)}"
        else:
            text = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", text)
    at = _userinfo_end(text)
    text = text[at + 1 :] if at >= 0 else text
    text = text.strip("/")
    if text.endswith(".git"):
        text = text[:-4]
    host, _, rest = text.partition("/")
    name, colon, port = host.rpartition(":")
    if colon and port.isdigit() and (scheme.endswith("ssh") or scheme == "git" or _DEFAULT_PORTS.get(scheme) == port):
        host = name
    return f"{host.lower()}/{rest}" if rest else host.lower()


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


def map_remote(parts: SourceParts, mappings: tuple[tuple[str, Path], ...]) -> Mapping | None:
    """The mapping standing in for a remote source, or None.

    An exact mapping (`PREFIX@REF=DIR`) applies only to a source pinned to that very ref; a substitute
    (`PREFIX=DIR`) applies to any ref. The longest prefix wins and an exact mapping beats a substitute
    of equal length. A `..` anywhere in the source name or its //subdir never maps."""
    norm = normalize_remote(parts.base)
    if _climbs(norm) or _climbs(parts.subdir):
        return None  # a remote name never climbs around inside its mapping
    best: tuple[tuple[int, int], Mapping] | None = None
    for spec, directory in mappings:
        raw_prefix, asserted = split_mapping(spec)
        pref = normalize_remote(raw_prefix)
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


def display_source(parts: SourceParts) -> str:
    """What is stored for a source: host/path, subdir and ref only (no userinfo, no other query)."""
    if parts.kind == "local":
        return parts.base + (f"//{parts.subdir}" if parts.subdir else "")
    out = normalize_remote(parts.base)
    if parts.subdir:
        out += f"//{parts.subdir}"
    if parts.ref:
        out += f"?ref={parts.shown_ref}"
    return out


# Query parameters kept when their value has the narrow shape that parameter really has; `ref` is a plain name.
# Every other value is redacted: a token can sit under any name, and a free-form value under an allowed one.
_QUERY_SHAPES = {
    "depth": re.compile(r"^[0-9]{1,4}$"),
    "archive": re.compile(r"^(?:zip|tar|tgz|tar\.gz|tar\.bz2|tar\.xz|tbz2|txz|gz|bz2|xz)$"),
    "rev": re.compile(r"^[0-9a-fA-F]{7,64}$"),
    "version": re.compile(r"^v?[0-9]+(?:\.[0-9]+){0,2}(?:[-+][0-9A-Za-z.-]+)?$"),
}


def original_source(parts: SourceParts) -> str:
    """The source as written, scrubbed: `git::ssh://git@github.com/acme/modules.git//lambda?ref=v1.4.0`.

    Kept as written: forced getter, scheme, host, path, //subdir, a plain `ref` and the query parameters whose
    value has the narrow shape of its parameter (`depth=1`, `archive=zip`, `rev=<hex>`, `version=1.2.3`). The
    `git@` login user is not a credential and stays; any other userinfo (`user:pass@`, `token@`) is redacted,
    and so is every other query value (a token can sit under any name), a ref that is not a plain name, and a
    percent-encoded query is read decoded so `ref%3Dmain%26token%3Dx` cannot hide a pair."""
    out = scrub_source(parts.raw.strip())
    if parts.kind == "local" or "?" not in out:
        return out
    head, _, query = out.rpartition("?")
    if "%" in query:
        query = unquote_plus(query)
    pieces: list[str] = []
    for piece in query.split("&"):
        key, eq, value = piece.partition("=")
        name = unquote_plus(key)
        if not piece or value == "<redacted>":
            pieces.append(piece)
        elif not eq:
            pieces.append("<redacted>")  # a bare word is a value without a name
        elif name == "ref":
            pieces.append(piece if _PLAIN_REF_RE.match(value) else f"{key}=<redacted>")
        elif name in _QUERY_SHAPES and _QUERY_SHAPES[name].match(value):
            pieces.append(piece)
        else:
            pieces.append(f"{key}=<redacted>")
    return head + "?" + "&".join(pieces)


_HOST_AFTER_AT_RE = re.compile(r"@[A-Za-z0-9.-]+(?::[0-9]+)?(?:[/?#]|$)")
_USER_PASS_RE = re.compile(r"[^/@\s:]+:(?![0-9]+(?:@|/|$))")


def _userinfo_end(rest: str) -> int:
    """Index of the `@` that ends the userinfo of `rest` (text after `scheme://`), or -1.

    The userinfo runs to the LAST `@` that is followed by a host, so a password holding `@` is covered whole;
    a password holding `/` is covered when the text starts `user:password` (a `host:port/path` is not one)."""
    stop = re.search(r"[?#\s]", rest)
    seg = rest[: stop.start()] if stop else rest
    first = seg.split("/", 1)[0]
    area = seg if "@" not in first and _USER_PASS_RE.match(seg) else first
    at = area.rfind("@")
    while at >= 0 and not _HOST_AFTER_AT_RE.match(seg, at):
        at = area.rfind("@", 0, at)
    return at
_SCP_USERINFO_RE = re.compile(r"^((?:[A-Za-z0-9]+::)?)([^/@\s]+)@(?=[A-Za-z0-9.-]+:(?!//))")
_SECRET_QUERY_RE = re.compile(r"(?i)(pass|pwd|secret|token|key|credential|auth|sig)")


def _scrub_userinfo(text: str) -> str:
    out: list[str] = []
    index = 0
    for found in re.finditer(r"://", text):
        if found.start() < index:
            continue
        rest = text[found.end() :]
        at = _userinfo_end(rest)
        if at <= 0:
            continue
        user = rest[:at]
        out.append(text[index : found.end()] + (user if user == "git" else "<redacted>"))
        index = found.end() + at
    out.append(text[index:])
    return "".join(out)


def _scp_userinfo(match: "re.Match[str]") -> str:
    return match.group(1) + ("git@" if match.group(2) == "git" else "<redacted>@")


def scrub_source(text: str) -> str:
    """A source or connection URL with its embedded credentials removed (userinfo and secret-looking query values)."""
    out = _scrub_userinfo(text) if "://" in text else _SCP_USERINFO_RE.sub(_scp_userinfo, text)
    if "?" not in out or "://" not in out and "::" not in out:
        return out
    head, _, query = out.partition("?")
    parts = []
    for piece in query.split("&"):
        key, eq, value = piece.partition("=")
        name = unquote_plus(key)
        secret = eq and value and _SECRET_QUERY_RE.search(name) and name != "ref"
        parts.append(f"{key}=<redacted>" if secret else piece)
    return head + "?" + "&".join(parts)
