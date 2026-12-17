import io
import json
import shutil
from pathlib import Path

from infragraph_slicer import progress
from infragraph_slicer.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_helper_is_a_noop_outside_a_session() -> None:
    progress.phase("parse")
    progress.step("parse", 1, 2)


def test_plain_lines_when_not_a_tty_and_rate_limited() -> None:
    out, clock = io.StringIO(), _Clock()
    with progress.session(stream=out, clock=clock):
        progress.phase("parse")
        for i in range(1, 100):  # 99 steps inside one second: at most one line
            clock.now += 0.005
            progress.step("parse", i, 100)
        clock.now += 1.5
        progress.step("parse", 99, 100)
        progress.step("parse", 100, 100)  # completion always prints, even inside the interval
    lines = out.getvalue().splitlines()
    assert "\r" not in out.getvalue() and "\x1b" not in out.getvalue()
    assert lines[0].endswith("parse")
    assert lines[1].endswith("parse 99/100")
    assert lines[-1].endswith("parse 100/100")
    assert len(lines) == 3  # phase, the first step after the interval, completion
    assert "2s]" in lines[-1]  # elapsed time is shown


def test_single_updating_line_on_a_tty() -> None:
    out, clock = _Tty(), _Clock()
    with progress.session(stream=out, clock=clock):
        progress.phase("evaluate")
        clock.now += 2
        progress.step("evaluate", 1, 3)
        clock.now += 2
        progress.step("evaluate", 2, 3)
    text = out.getvalue()
    assert text.count("\r\x1b[K") == 3
    assert text.count("\n") == 1  # only the closing newline; updates rewrite one line
    assert text.endswith("\n")


def test_quiet_is_silent() -> None:
    out = io.StringIO()
    with progress.session(stream=out, quiet=True):
        progress.phase("parse")
        progress.step("parse", 1, 1)
    assert out.getvalue() == ""


def test_broken_stream_never_fails_the_command() -> None:
    class Broken(io.StringIO):
        def write(self, _s: str) -> int:
            raise OSError("closed")

    with progress.session(stream=Broken()):
        progress.phase("parse")
        progress.step("parse", 1, 1)


def _fixture(tmp_path: Path) -> Path:
    dest = tmp_path / "open_sg_rds"
    shutil.copytree(FIXTURES / "open_sg_rds", dest)
    return dest


def test_sync_progress_goes_to_stderr_only(tmp_path: Path, capsys) -> None:
    root, db = _fixture(tmp_path), tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)  # stdout is exactly the JSON summary
    for phase in ("discover", "parse", "resolve", "sensitivity", "persist"):
        assert phase in captured.err
    assert "\r" not in captured.err  # captured stderr is not a TTY: plain lines


def test_sync_quiet_prints_nothing_on_stderr(tmp_path: Path, capsys) -> None:
    root, db = _fixture(tmp_path), tmp_path / "g.db"
    assert main(["sync", str(root), "--db", str(db), "--quiet"]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert captured.err == ""


def test_exposure_progress_stays_off_stdout(tmp_path: Path, capsys) -> None:
    root, db = _fixture(tmp_path), tmp_path / "g.db"
    main(["sync", str(root), "--db", str(db), "--quiet"])
    capsys.readouterr()
    main(["exposure", "--db", str(db), "--format", "json"])
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert "exposure: rules" in captured.err
    main(["exposure", "--db", str(db), "--format", "json", "--quiet"])
    assert capsys.readouterr().err == ""


def test_terragrunt_evaluate_reports_stack_counts(tmp_path: Path, capsys) -> None:
    root = tmp_path / "live"
    for name in ("a", "b"):
        d = root / name
        d.mkdir(parents=True)
        (d / "terragrunt.hcl").write_text('terraform { source = "./m" }\ninputs = {}\n')
    (root / "a" / "m").mkdir()
    (root / "a" / "m" / "main.tf").write_text('resource "aws_sqs_queue" "q" { name = "q" }\n')
    main(["sync", str(root), "--db", str(tmp_path / "g.db")])
    assert "terragrunt evaluate 2/2 stacks" in capsys.readouterr().err
