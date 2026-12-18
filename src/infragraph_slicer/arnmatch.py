"""The one IAM selector matcher.

A policy operand (a Resource entry, a Principal ARN, an sts:AssumeRole target) is a Selector: a LITERAL, an
IAM_PATTERN (`*` and `?`), a REF to a graph node that was proven, or UNRESOLVED text with interpolation. A target is
a Target: the facts known about one resource, written as an ARN whose unknown parts are explicit holes.

match(selector, target) answers NONE / POSSIBLE / CERTAIN:
  NONE      only when the two are proven disjoint (no assignment of the holes and no expansion of the unresolved
            parts can make them equal);
  CERTAIN   only when the selector is fully resolved and covers every value the holes can take;
  POSSIBLE  everything else.

Wildcards are IAM wildcards: `*` any run of characters (colons and slashes included), `?` one character, nothing
else (no character classes). Matching is case-sensitive except the `arn:<partition>:<service>:` head.
Nothing outside this module may expand a wildcard.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Sequence


class Level(enum.IntEnum):
    NONE = 0
    POSSIBLE = 1
    CERTAIN = 2


class SelKind(enum.Enum):
    LITERAL = "literal"
    IAM_PATTERN = "iam_pattern"
    REF = "ref"
    UNRESOLVED = "unresolved"


_INTERP_RE = re.compile(r"\$\{[^}]*\}")


@dataclass(frozen=True)
class Selector:
    kind: SelKind
    text: str = ""  # the operand as written (LITERAL / IAM_PATTERN / UNRESOLVED)
    ref: str = ""  # graph node id (REF)
    why: str = ""  # provenance of an UNRESOLVED operand


def selector(text: str, why: str = "") -> Selector:
    text = text.strip()
    if _INTERP_RE.search(text):
        return Selector(SelKind.UNRESOLVED, text, why=why or "interpolated value")
    if "*" in text or "?" in text:
        return Selector(SelKind.IAM_PATTERN, text)
    return Selector(SelKind.LITERAL, text)


def ref_selector(node_id: str) -> Selector:
    return Selector(SelKind.REF, ref=node_id)


def unresolved_selector(text: str, why: str) -> Selector:
    return Selector(SelKind.UNRESOLVED, text, why=why)


def universal(sel: Selector) -> bool:
    return sel.kind is SelKind.IAM_PATTERN and sel.text == "*"


# ---- ARN parsing: at most five splits ----

@dataclass(frozen=True)
class ArnParts:
    partition: str
    service: str
    region: str
    account: str
    resource: str


def parse_arn(text: str) -> ArnParts | None:
    parts = text.strip().split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return None
    return ArnParts(parts[1], parts[2], parts[3], parts[4], parts[5])


# ---- tokens ----

class _Hole(enum.Enum):
    ANY = "any"  # any string without a colon, empty included (an ARN field value never holds one)
    ONE = "one"  # exactly one character, not a colon
    REST = "rest"  # any string at all, colons included: the tail of an S3 object key


class _P(enum.Enum):
    STAR = "star"
    QM = "qm"


_STAR_UNRESOLVED = "unresolved-star"  # a STAR that came from an interpolation, never a proof

Tok = str | _Hole  # a one-character string or a hole
_FRESH = ""


@dataclass(frozen=True)
class Target:
    """What is known about one resource, as ARN tokens with holes. `alt` is the same ARN with the partition a hole:
    used when the partition was assumed (no provider region says otherwise), so a selector for another partition is
    POSSIBLE and never NONE."""
    tokens: tuple[Tok, ...]
    display: str
    ref: str = ""
    alt: tuple[Tok, ...] | None = None
    cap: Level = Level.CERTAIN  # the most a match against this shape may claim


class _Builder:
    def __init__(self) -> None:
        self.toks: list[Tok] = []
        self.shown: list[str] = []

    def lit(self, text: str) -> "_Builder":
        self.toks.extend(text)
        self.shown.append(text)
        return self

    def known(self, value: str | None, hole: _Hole = _Hole.ANY, label: str = "?") -> "_Builder":
        if value is None:
            self.toks.append(hole)
            self.shown.append(label)
        else:
            self.lit(value)
        return self

    def any(self) -> "_Builder":
        return self.known(None)

    def six(self) -> "_Builder":
        for _ in range(6):
            self.toks.append(_Hole.ONE)
        self.shown.append("??????")
        return self


def _head(b: _Builder, partition: str | None, service: str, region: str | None, account: str | None) -> None:
    b.lit("arn:").known(partition).lit(f":{service}:").known(region).lit(":").known(account).lit(":")


def _finish(b: _Builder, ref: str, partition: str | None, assumed: bool, cap: Level = Level.CERTAIN) -> Target:
    toks = tuple(b.toks)
    alt = None
    if assumed and partition is not None:
        # tokens 0..3 are "arn:", so the partition starts at 4 and is len(partition) long
        start = 4
        alt = toks[:start] + (_Hole.ANY,) + toks[start + len(partition):]
    return Target(toks, "".join(b.shown), ref, alt, cap)


def identity_target(kind: str, account: str | None, path: str | None, name: str | None, ref: str = "",
                    partition: str | None = "aws", partition_assumed: bool = True) -> Target:
    """role / user. `path` is "" or "a/b/", None when unresolved; `name` None when unresolved."""
    b = _Builder()
    _head(b, partition, "iam", "", account)
    b.lit(f"{kind}/")
    if name is None:
        b.any()  # path and name together
    else:
        b.known(path).lit(name)
    return _finish(b, ref, partition, partition_assumed)


def policy_target(account: str | None, path: str | None, name: str | None, ref: str = "",
                  partition: str | None = "aws", partition_assumed: bool = True) -> Target:
    b = _Builder()
    _head(b, partition, "iam", "", account)
    b.lit("policy/")
    if name is None:
        b.any()
    else:
        b.known(path).lit(name)
    return _finish(b, ref, partition, partition_assumed)


def secret_targets(name: str | None, account: str | None, region: str | None, ref: str = "",
                   partition: str | None = "aws", partition_assumed: bool = True) -> list[Target]:
    """A secret's ARN ends in -<6 random characters>; the name alone is also accepted by some policies, so both
    shapes are offered (the caller caps the name-only match at POSSIBLE)."""
    out: list[Target] = []
    for suffix in (True, False):
        b = _Builder()
        _head(b, partition, "secretsmanager", region, account)
        b.lit("secret:").known(name)
        if suffix:
            b.lit("-").six()
        out.append(_finish(b, ref, partition, partition_assumed, Level.CERTAIN if suffix else Level.POSSIBLE))
    return out


def ssm_target(name: str | None, account: str | None, region: str | None, ref: str = "",
               partition: str | None = "aws", partition_assumed: bool = True) -> Target:
    """parameter ARN: `parameter` + name when the name starts with a slash, else `parameter/` + name."""
    b = _Builder()
    _head(b, partition, "ssm", region, account)
    if name is None:
        b.lit("parameter").any()
    else:
        b.lit("parameter" + (name if name.startswith("/") else "/" + name))
    return _finish(b, ref, partition, partition_assumed)


def kms_key_target(account: str | None, region: str | None, ref: str = "", key_id: str | None = None,
                   partition: str | None = "aws", partition_assumed: bool = True) -> Target:
    b = _Builder()
    _head(b, partition, "kms", region, account)
    b.lit("key/").known(key_id)
    return _finish(b, ref, partition, partition_assumed)


def bucket_targets(name: str | None, ref: str = "", partition: str | None = "aws",
                   partition_assumed: bool = True) -> list[Target]:
    """The bucket ARN and the ARN of any object in it."""
    out: list[Target] = []
    for objects in (False, True):
        b = _Builder()
        b.lit("arn:").known(partition).lit(":s3:::").known(name)
        if objects:
            b.lit("/")
            b.toks.append(_Hole.REST)
            b.shown.append("?")
        out.append(_finish(b, ref, partition, partition_assumed))
    return out


# ---- the glob machinery ----

@lru_cache(maxsize=4096)
def _pattern(text: str) -> tuple[tuple[_P | str, ...], bool]:
    """tokens of an IAM pattern and whether any of it is an interpolation (an unresolved star)."""
    toks: list[_P | str] = []
    unresolved = False
    pos = 0
    for m in _INTERP_RE.finditer(text):
        toks.extend(_chars(text[pos:m.start()]))
        toks.append(_P.STAR)
        unresolved = True
        pos = m.end()
    toks.extend(_chars(text[pos:]))
    return tuple(toks), unresolved


def _chars(text: str) -> list[_P | str]:
    return [_P.STAR if c == "*" else _P.QM if c == "?" else c for c in text]


def _fold_head(text: str) -> str:
    """`arn:partition:service:` compares case-insensitively; the rest of the ARN does not."""
    parts = text.split(":", 3)
    if len(parts) < 4:
        return text
    return ":".join([parts[0].lower(), parts[1].lower(), parts[2].lower(), parts[3]])


def _closure(pat: Sequence[_P | str], states: set[int]) -> set[int]:
    out = set(states)
    stack = list(states)
    while stack:
        i = stack.pop()
        if i < len(pat) and pat[i] is _P.STAR and i + 1 not in out:
            out.add(i + 1)
            stack.append(i + 1)
    return out


def _intersects(pat: Sequence[_P | str], target: Sequence[Tok]) -> bool:
    """Is there any string matched by the pattern and producible from the target tokens?"""
    states = _closure(pat, {0})
    n = len(pat)
    for tok in target:
        nxt: set[int] = set()
        if tok is _Hole.REST:
            for i in states:  # the hole may swallow all the remaining pattern text, colons too
                nxt.update(range(i, n + 1))
        elif tok is _Hole.ANY:
            for i in states:  # the hole may swallow any pattern text up to a literal colon
                nxt.add(i)
                j = i
                while j < n and pat[j] != ":":
                    j += 1
                    nxt.add(j)
        else:
            for i in states:
                if i >= n:
                    continue
                p = pat[i]
                if p is _P.STAR:
                    nxt.add(i)
                elif p is _P.QM or p == tok or (tok is _Hole.ONE and p != ":"):
                    nxt.add(i + 1)
        states = _closure(pat, nxt)
        if not states:
            return False
    return n in states


def _concretize(pat: Sequence[_P | str], target: Sequence[Tok]) -> list[str]:
    """Replace each hole by characters no pattern literal can mean, long enough that only a `*` can absorb them."""
    width = sum(1 for p in pat if p is _P.QM) + 1
    out: list[str] = []
    fresh = 0
    for tok in target:
        if tok is _Hole.ANY or tok is _Hole.REST:
            for _ in range(width):
                out.append(_FRESH[fresh % len(_FRESH)])
                fresh += 1
        elif tok is _Hole.ONE:
            out.append(_FRESH[fresh % len(_FRESH)])
            fresh += 1
        else:
            out.append(tok)
    return out


def _covers(pat: Sequence[_P | str], target: Sequence[Tok]) -> bool:
    return _intersects(pat, _concretize(pat, target))


def wild_match(pattern: str, text: str, fold: bool = False) -> bool:
    """IAM wildcard match of a pattern against a fully known string (actions use fold=True)."""
    if fold:
        pattern, text = pattern.strip().lower(), text.lower()
    toks, _ = _pattern(pattern)
    return _intersects(toks, tuple(text))


@dataclass(frozen=True)
class Decision:
    level: Level
    evidence: str = ""


@lru_cache(maxsize=65536)
def _decide(pat_text: str, toks: tuple[Tok, ...]) -> Level:
    if pat_text == "*":
        return Level.CERTAIN
    pat, unresolved = _pattern(_fold_head(pat_text) if pat_text[:4].lower() == "arn:" else pat_text)
    if not _intersects(pat, toks):
        return Level.NONE
    if unresolved:
        return Level.POSSIBLE
    return Level.CERTAIN if _covers(pat, toks) else Level.POSSIBLE


def match(sel: Selector, target: Target | Sequence[Target]) -> Decision:
    """Does the selector reach the target? A list of targets is the best over its members."""
    if not isinstance(target, Target):
        best = Decision(Level.NONE)
        for t in target:
            d = match(sel, t)
            if d.level > best.level:
                best = d
        return best
    if sel.kind is SelKind.REF:
        if target.ref and sel.ref == target.ref:
            return Decision(Level.CERTAIN, f"reference to {sel.ref}")
        return Decision(Level.NONE)
    text = sel.text
    level = _decide(text, target.tokens)
    if level is Level.NONE and target.alt is not None:
        if _decide(text, target.alt) is not Level.NONE:
            level = Level.POSSIBLE  # partition not proven
    if level is Level.NONE:
        return Decision(Level.NONE)
    return Decision(min(level, target.cap), f"{text} against {target.display}")


# ---- containment of one pattern in another (what a "broader than" claim may rest on) ----

def _plain(text: str) -> bool:
    return "*" not in text and "?" not in text and "${" not in text


def contains(wide: str, narrow: str, fold: bool = False) -> bool:
    """Is every string `narrow` matches also matched by `wide`? True only when that is proven: `wide` is `*`, the same
    text, a pattern ending in `*` whose rest `narrow` starts with spelled the same, or `narrow` has no wildcard and
    `wide` matches it. Comparing two patterns by spelling proves nothing else, so everything else is False."""
    if "${" in wide or "${" in narrow:
        return False
    if fold:
        wide, narrow = wide.strip().lower(), narrow.strip().lower()
    if wide == "*" or wide == narrow:
        return True
    if _plain(narrow):
        return wild_match(wide, narrow)
    return wide.endswith("*") and narrow.startswith(wide[:-1])


def witness(pattern: str, fold: bool = False) -> str:
    """A string the pattern matches that no literal of another pattern can be mistaken for: each `*` becomes private-use
    characters, so only a wildcard of the other side matches it."""
    if fold:
        pattern = pattern.strip().lower()
    toks, _ = _pattern(pattern)
    out: list[str] = []
    for i, t in enumerate(toks):
        out.append("" if t is _P.STAR else "" if t is _P.QM else t)  # type: ignore[arg-type]
    return "".join(out)
