"""Progress reporting on stderr for long-running commands.

Reusable by any command:

    from infragraph_slicer import progress
    with progress.session(quiet=args.quiet):
        progress.phase("parse")
        for i, item in enumerate(items, 1):
            progress.step("parse", i, len(items))

Rules: never writes to stdout; silent when quiet; a single updating line (carriage return) when stderr is a
TTY, plain newline-terminated lines otherwise; at most one update per `min_interval` seconds, except that
phase changes and completion always print. Outside a session every call is a no-op.
"""

from __future__ import annotations

import sys
import time
from contextlib import contextmanager
from typing import Callable, Iterator, TextIO

MIN_INTERVAL = 1.0


def _fmt_elapsed(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 60:
        return f"{seconds:.0f}s"
    minutes, rest = divmod(int(seconds), 60)
    return f"{minutes}m{rest:02d}s"


class Reporter:
    def __init__(
        self,
        stream: TextIO | None = None,
        *,
        quiet: bool = False,
        min_interval: float = MIN_INTERVAL,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.stream = stream if stream is not None else sys.stderr
        self.quiet = quiet
        self.min_interval = min_interval
        self._clock = clock
        self._start = clock()
        self._last_emit: float | None = None
        self._tty = self._is_tty(self.stream)
        self._line_open = False  # a TTY line without a newline is on screen
        self._phase: str | None = None

    @staticmethod
    def _is_tty(stream: TextIO) -> bool:
        try:
            return bool(stream.isatty())
        except (AttributeError, ValueError):
            return False

    def _emit(self, text: str, *, final: bool) -> None:
        line = f"[{_fmt_elapsed(self._clock() - self._start):>6}] {text}"
        try:
            if self._tty:
                self.stream.write("\r\x1b[K" + line + ("\n" if final else ""))
                self._line_open = not final
            else:
                self.stream.write(line + "\n")
            self.stream.flush()
        except (OSError, ValueError):
            self.quiet = True  # a broken stderr must never fail the command
        self._last_emit = self._clock()

    def phase(self, name: str, detail: str = "") -> None:
        """Announce a phase. Always printed (a phase change is not rate limited)."""
        if self.quiet:
            return
        self._phase = name
        self._emit(f"{name}{(' ' + detail) if detail else ''}", final=not self._tty)

    def step(self, name: str, done: int, total: int | None = None, detail: str = "") -> None:
        """Report work completed in a phase. Rate limited; the last step (done == total) always prints."""
        if self.quiet:
            return
        last = total is not None and done >= total
        now = self._clock()
        if not last and self._last_emit is not None and now - self._last_emit < self.min_interval:
            return
        count = f"{done}/{total}" if total is not None else f"{done}"
        self._emit(f"{name} {count}{(' ' + detail) if detail else ''}", final=last)

    def close(self) -> None:
        if self._line_open:
            try:
                self.stream.write("\n")
                self.stream.flush()
            except (OSError, ValueError):
                pass
            self._line_open = False


_current: Reporter | None = None


@contextmanager
def session(
    *,
    quiet: bool = False,
    stream: TextIO | None = None,
    min_interval: float = MIN_INTERVAL,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[Reporter]:
    """Install a reporter for the duration of a command."""
    global _current
    previous = _current
    reporter = Reporter(stream, quiet=quiet, min_interval=min_interval, clock=clock)
    _current = reporter
    try:
        yield reporter
    finally:
        reporter.close()
        _current = previous


def phase(name: str, detail: str = "") -> None:
    if _current is not None:
        _current.phase(name, detail)


def step(name: str, done: int, total: int | None = None, detail: str = "") -> None:
    if _current is not None:
        _current.step(name, done, total, detail)
