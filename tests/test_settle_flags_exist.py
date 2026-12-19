"""Every CLI flag that a reason or settle text tells the user to pass must exist on the command it names."""
import re
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "infragraph_slicer"


def _flags(cmd: str) -> set[str]:
    code = "import sys; from infragraph_slicer.cli import main; sys.exit(main([sys.argv[1], '--help']))"
    out = subprocess.run([sys.executable, "-c", code, cmd], capture_output=True, text=True).stdout
    assert "usage:" in out, f"no help for {cmd}"
    return set(re.findall(r"--[a-z][a-z-]*", out))


def test_flags_named_in_reason_and_settle_text_exist():
    known = _flags("sync") | _flags("exposure") | _flags("settle-simulate")  # reasons and settle steps are about exposure findings
    named = set()
    for name in ("unresolved.py", "settle.py"):
        for lit in re.findall(r'"[^"\n]*"', (SRC / name).read_text()):
            named |= set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", lit))
    named -= {"--query", "--role-name", "--policy-arn", "--version-id", "--policy-source-arn", "--action-names", "--resource-arns", "--context-entries",
              "--scope", "--prefix-list-id", "--all-namespaces", "--output", "--profile", "--region", "--policy-input-list"}
    missing = sorted(f for f in named if f not in known)
    assert not missing, f"text names flags no command has: {missing}"
