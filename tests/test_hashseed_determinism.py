"""Output must not depend on PYTHONHASHSEED: a finding id hashes its path text, so any tie broken by set iteration
order changes ids, gap numbers and line order between runs of the same code on the same input."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "hashseed_witness"
SEEDS = (1, 2, 3, 4, 5, 6, 7, 8)  # on the unfixed code seeds 1 and 2 pick different witnesses
FORMATS = ("jsonl", "json", "markdown", "sarif")

_DRIVER = """
import contextlib, io, json, sys
from infragraph_slicer.cli import main
root, db = sys.argv[1], sys.argv[2]
out = {}
for argv in (["sync", "--quiet", "--db", db, root],) + tuple(
        ["exposure", "--db", db, "--fail-on", "none", "--format", f] for f in sys.argv[3:]):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main(argv)
    out[argv[-1] if argv[0] == "exposure" else "sync"] = buf.getvalue()
sys.stdout.write(json.dumps(out))
"""


def _run(seed: int, tmp: Path) -> dict[str, str]:
    env = {**os.environ, "PYTHONHASHSEED": str(seed)}
    done = subprocess.run(
        [sys.executable, "-c", _DRIVER, str(FIXTURE), str(tmp / f"seed{seed}.sqlite"), *FORMATS],
        env=env, capture_output=True, text=True, timeout=300, check=True,
    )
    return json.loads(done.stdout)


def test_exposure_is_byte_identical_across_hash_seeds(tmp_path: Path) -> None:
    runs = {seed: _run(seed, tmp_path) for seed in SEEDS}
    first = runs[SEEDS[0]]
    # the fixture must actually exercise the tie: an escalation reached through the hub, with findings and gaps
    lines = [json.loads(line) for line in first["jsonl"].splitlines() if line]
    assert any(r.get("record") == "finding" and r.get("rule_id") == "ACC001" for r in lines)
    assert any(r.get("record") == "gap" for r in lines)
    for fmt in FORMATS:
        variants = {runs[s][fmt] for s in SEEDS}
        assert len(variants) == 1, f"{fmt} output differs across PYTHONHASHSEED {SEEDS}"
