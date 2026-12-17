"""One place that decides whether a file may be read during sync or a staleness check.

Every read of repository content goes through `read_confined`: the real path must sit inside
the sync boundary, the target must be a regular file (no FIFOs, devices, sockets, directories),
and per-file and per-sync size budgets apply. A refused file is never parsed; callers record
the refusal as a diagnostic and the snapshot is marked incomplete.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import os
import stat
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_AUTHORIZED_BYTES = 256 * 1024 * 1024  # plan/state JSON the user named on the command line
MAX_SYNC_FILES = 20_000
MAX_SYNC_BYTES = 256 * 1024 * 1024

FILE_OUTSIDE_BOUNDARY = "FILE_OUTSIDE_BOUNDARY"
FILE_NOT_REGULAR = "FILE_NOT_REGULAR"
FILE_TOO_LARGE = "FILE_TOO_LARGE"
FILE_UNREADABLE = "FILE_UNREADABLE"
SYNC_BUDGET_EXCEEDED = "SYNC_BUDGET_EXCEEDED"
CONFINEMENT_CODES = (
    FILE_OUTSIDE_BOUNDARY,
    FILE_NOT_REGULAR,
    FILE_TOO_LARGE,
    FILE_UNREADABLE,
    SYNC_BUDGET_EXCEEDED,
)
REJECTED_PREFIX = "rejected:"


@dataclass
class SyncBudget:
    files: int = 0
    bytes: int = 0
    max_files: int | None = None
    max_bytes: int | None = None

    def charge(self, size: int) -> bool:
        """Account one more file; False when the sync-wide budget is already spent."""
        max_files = MAX_SYNC_FILES if self.max_files is None else self.max_files
        max_bytes = MAX_SYNC_BYTES if self.max_bytes is None else self.max_bytes
        if self.files + 1 > max_files or self.bytes + size > max_bytes:
            return False
        self.files += 1
        self.bytes += size
        return True


@dataclass
class SyncContext:
    boundary: Path
    budget: SyncBudget = field(default_factory=SyncBudget)
    rejections: dict[str, tuple[str, str]] = field(default_factory=dict)  # rel path -> (code, message)
    notes: dict[str, tuple[str, str]] = field(default_factory=dict)  # non-confinement diagnostics
    declared_dirs: dict[tuple[Path, frozenset[str]], dict[str, bool]] = field(default_factory=dict)  # (module dir, skipped file names) -> variable -> sensitive
    extra_roots: list[Path] = field(default_factory=list)  # directories the user named on the command line
    reads: dict[Path, "ConfinedRead"] = field(default_factory=dict)  # one charge per file per sync


def extra_roots() -> tuple[Path, ...]:
    ctx = _CONTEXT.get()
    return tuple(ctx.extra_roots) if ctx is not None else ()


def add_extra_roots(roots: "list[Path] | tuple[Path, ...]") -> None:
    ctx = _CONTEXT.get()
    if ctx is None:
        return
    for root in roots:
        real = Path(os.path.realpath(root))
        if real not in ctx.extra_roots:
            ctx.extra_roots.append(real)


_CONTEXT: contextvars.ContextVar[SyncContext | None] = contextvars.ContextVar(
    "_CONFINE_CONTEXT", default=None
)


def current() -> SyncContext | None:
    return _CONTEXT.get()


def set_context(ctx: SyncContext | None) -> contextvars.Token[SyncContext | None]:
    return _CONTEXT.set(ctx)


def reset_context(token: contextvars.Token[SyncContext | None]) -> None:
    _CONTEXT.reset(token)


# Path resolution. `os.path.realpath` lstat()s every component on every call; a freshness check
# resolves the same few directories tens of thousands of times. Inside `realpath_cache()` each
# directory is resolved once and the final component is the only thing looked at per file.
_REALPATHS: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar("_REALPATHS", default=None)


@contextlib.contextmanager
def realpath_cache() -> Iterator[None]:
    """Memoize path resolution for the duration of one check (the filesystem is assumed still during it)."""
    if _REALPATHS.get() is not None:
        yield
        return
    token = _REALPATHS.set({})
    try:
        yield
    finally:
        _REALPATHS.reset(token)


def _resolve_cached(path: str, cache: dict[str, str]) -> str:
    hit = cache.get(path)
    if hit is not None:
        return hit
    parent, name = os.path.split(path)
    if not name or not parent or parent == path:
        result = os.path.realpath(path)
    elif name in (".", ".."):
        result = os.path.realpath(path)
    else:
        real_parent = _resolve_cached(parent, cache)
        candidate = os.path.join(real_parent, name)
        try:
            is_link = stat.S_ISLNK(os.lstat(candidate).st_mode)
        except OSError:
            is_link = False
        result = os.path.realpath(candidate) if is_link else candidate
    cache[path] = result
    return result


def real_path(path: "str | os.PathLike[str]") -> str:
    """`os.path.realpath` (string form), memoized inside `realpath_cache()`."""
    cache = _REALPATHS.get()
    raw = os.fspath(path)
    if cache is None:
        return os.path.realpath(raw)
    return _resolve_cached(os.path.abspath(raw), cache)


def sync_boundary(root: Path) -> Path:
    """The enclosing git repository of `root`, or `root` itself when there is none."""
    real = Path(real_path(root))
    repo = next((d for d in (real, *real.parents) if (d / ".git").exists()), None)
    return repo or real


@dataclass(frozen=True)
class ConfinedRead:
    data: bytes | None
    code: str = ""
    message: str = ""
    seen: "FileSeen | None" = field(default=None, compare=False)  # what the file looked like when read

    @property
    def ok(self) -> bool:
        return self.data is not None

    def digest(self) -> str:
        if self.data is None:
            return f"{REJECTED_PREFIX}{self.code}"
        return hashlib.sha256(self.data).hexdigest()


@dataclass(frozen=True)
class FileSeen:
    """The stat fingerprint of a file taken just before it was read, and when that was."""

    size: int
    mtime_ns: int
    ino: int
    at_ns: int

    def matches(self, info: os.stat_result) -> bool:
        """The file is unchanged and its timestamp is old enough to trust (the "racy git" rule: a
        modification inside the same clock tick as the read could leave an identical fingerprint)."""
        return (
            info.st_size == self.size
            and info.st_mtime_ns == self.mtime_ns
            and info.st_ino == self.ino
            and self.mtime_ns + RACY_NS <= self.at_ns
        )


RACY_NS = 2_000_000_000


def _inside(path: Path, boundary: Path) -> bool:
    try:
        return path.is_relative_to(boundary)
    except ValueError:
        return False


def inside_real(real: str, root: str) -> bool:
    return real == root or real.startswith(root if root.endswith(os.sep) else root + os.sep)


def read_confined(
    path: Path,
    boundary: Path,
    budget: SyncBudget | None = None,
    extra_roots: "tuple[Path, ...] | list[Path]" = (),
    max_bytes: int | None = None,
) -> ConfinedRead:
    limit = MAX_FILE_BYTES if max_bytes is None else max_bytes
    real = real_path(path)
    roots = [real_path(boundary), *(real_path(r) for r in extra_roots)]
    if not any(inside_real(real, root) for root in roots):
        return ConfinedRead(None, FILE_OUTSIDE_BOUNDARY, f"{path.name}: resolves outside the sync boundary")
    try:
        info = os.stat(real)
    except OSError as exc:
        return ConfinedRead(None, FILE_UNREADABLE, f"{path.name}: {exc.strerror or exc}")
    if not stat.S_ISREG(info.st_mode):
        return ConfinedRead(None, FILE_NOT_REGULAR, f"{path.name}: not a regular file")
    if info.st_size > limit:
        return ConfinedRead(None, FILE_TOO_LARGE, f"{path.name}: {info.st_size} bytes exceeds {limit}")
    if budget is not None and not budget.charge(info.st_size):
        return ConfinedRead(None, SYNC_BUDGET_EXCEEDED, f"{path.name}: sync file/byte budget exhausted")
    try:
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        return ConfinedRead(None, FILE_UNREADABLE, f"{path.name}: {exc.strerror or exc}")
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            return ConfinedRead(None, FILE_NOT_REGULAR, f"{path.name}: not a regular file")
        seen = FileSeen(opened.st_size, opened.st_mtime_ns, opened.st_ino, time.time_ns())
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        return ConfinedRead(None, FILE_UNREADABLE, f"{path.name}: {exc.strerror or exc}")
    finally:
        os.close(fd)
    if len(data) > limit:
        return ConfinedRead(None, FILE_TOO_LARGE, f"{path.name}: exceeds {limit} bytes")
    return ConfinedRead(data, seen=seen)


def read_authorized(path: Path, max_bytes: int | None = None) -> ConfinedRead:
    """Read a file the user named explicitly on the command line (a plan or state JSON).

    It may live anywhere, since the user authorized exactly this path; it must still be a regular
    file within the size limit (no FIFO, device or directory). A symlink that leads out of the named
    path's own directory is not followed: the user authorized this path, not wherever a link points."""
    return read_confined(path, Path(os.path.realpath(path.parent)), None, (), MAX_AUTHORIZED_BYTES if max_bytes is None else max_bytes)


def read_sync(path: Path, boundary: Path | None = None) -> ConfinedRead:
    """Read under the active sync context (boundary and budget); one charge per file per sync.

    Outside a sync the file is read against `boundary` (default: its enclosing repository)."""
    ctx = current()
    if ctx is None:
        return read_confined(path, boundary or sync_boundary(path.parent), None, ())
    key = Path(real_path(path))
    hit = ctx.reads.get(key)
    if hit is None:
        hit = ctx.reads[key] = read_confined(path, ctx.boundary, ctx.budget, ctx.extra_roots)
    return hit


def read_text_confined(path: Path, boundary: Path | None = None) -> str | None:
    """Text of a confined regular file, or None when refused (no budget; for read-time use)."""
    result = read_confined(path, boundary or sync_boundary(path.parent), None, extra_roots())
    if result.data is None:
        return None
    return result.data.decode("utf-8", errors="replace")


@dataclass
class TrustedStats:
    """Fingerprints recorded at sync time: path (resolved) -> (sha256, fingerprint).

    A file whose current stat matches its recorded fingerprint is not read again; any mismatch, a
    missing entry or a path that now resolves elsewhere falls back to hashing the content."""

    boundary: Path
    extra_roots: tuple[Path, ...]
    rows: dict[str, tuple[str, FileSeen]]
    memo: dict[str, str | None] = field(default_factory=dict)


_TRUSTED: contextvars.ContextVar[TrustedStats | None] = contextvars.ContextVar("_TRUSTED", default=None)


@contextlib.contextmanager
def trust_stats(trusted: TrustedStats) -> Iterator[None]:
    token = _TRUSTED.set(trusted)
    try:
        yield
    finally:
        _TRUSTED.reset(token)


def digest_trusted(path: Path) -> str | None:
    """sha256 of `path` from its recorded fingerprint, or None when it has to be read."""
    trusted = _TRUSTED.get()
    if trusted is None:
        return None
    real = real_path(path)
    if real in trusted.memo:
        return trusted.memo[real]
    answer: str | None = None
    row = trusted.rows.get(real)
    if row is not None:
        roots = [real_path(trusted.boundary), *(real_path(r) for r in trusted.extra_roots)]
        if any(inside_real(real, root) for root in roots):
            try:
                info = os.stat(real)
            except OSError:
                info = None
            if info is not None and stat.S_ISREG(info.st_mode) and row[1].matches(info):
                answer = row[0]
    trusted.memo[real] = answer
    return answer


def digest_sync(path: Path) -> str:
    """Digest of one file as `read_sync(path).digest()` gives it, without reading it when its
    recorded fingerprint still matches (freshness checks only)."""
    fast = digest_trusted(path)
    return fast if fast is not None else read_sync(path).digest()
