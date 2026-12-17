"""One place that decides whether a file may be read during sync or a staleness check.

Every read of repository content goes through `read_confined`: the real path must sit inside
the sync boundary, the target must be a regular file (no FIFOs, devices, sockets, directories),
and per-file and per-sync size budgets apply. A refused file is never parsed; callers record
the refusal as a diagnostic and the snapshot is marked incomplete.
"""

from __future__ import annotations

import contextvars
import hashlib
import os
import stat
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


def sync_boundary(root: Path) -> Path:
    """The enclosing git repository of `root`, or `root` itself when there is none."""
    real = Path(os.path.realpath(root))
    repo = next((d for d in (real, *real.parents) if (d / ".git").exists()), None)
    return repo or real


@dataclass(frozen=True)
class ConfinedRead:
    data: bytes | None
    code: str = ""
    message: str = ""

    @property
    def ok(self) -> bool:
        return self.data is not None

    def digest(self) -> str:
        if self.data is None:
            return f"{REJECTED_PREFIX}{self.code}"
        return hashlib.sha256(self.data).hexdigest()


def _inside(path: Path, boundary: Path) -> bool:
    try:
        return path.is_relative_to(boundary)
    except ValueError:
        return False


def read_confined(
    path: Path,
    boundary: Path,
    budget: SyncBudget | None = None,
    extra_roots: "tuple[Path, ...] | list[Path]" = (),
    max_bytes: int | None = None,
) -> ConfinedRead:
    limit = MAX_FILE_BYTES if max_bytes is None else max_bytes
    real = Path(os.path.realpath(path))
    unique_roots = dict.fromkeys((boundary, *extra_roots))  # module-source mappings often share one directory
    if not any(_inside(real, Path(os.path.realpath(root))) for root in unique_roots):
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
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ConfinedRead(None, FILE_NOT_REGULAR, f"{path.name}: not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        return ConfinedRead(None, FILE_UNREADABLE, f"{path.name}: {exc.strerror or exc}")
    finally:
        os.close(fd)
    if len(data) > limit:
        return ConfinedRead(None, FILE_TOO_LARGE, f"{path.name}: exceeds {limit} bytes")
    return ConfinedRead(data)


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
    key = Path(os.path.realpath(path))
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
