"""B2: the real emulator smoke. Deselected by default (`-m 'not emulator'`); `pytest -m emulator` runs it and skips
when docker or the ig-v8b-emu-img image is not there (build it with `scripts/emulator_smoke.sh` once)."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "emulator_smoke.sh"
IMAGE = "ig-v8b-emu-img"


def _have_image() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=30, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.emulator
def test_emulator_smoke_agrees_with_infragraph() -> None:
    if not _have_image():
        pytest.skip(f"docker or image {IMAGE} not available")
    done = subprocess.run([str(SCRIPT), "--no-build"], capture_output=True, text=True, timeout=2400, check=False)  # ~15 min over a remote daemon
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-1000:]
    assert "DISAGREE 0" in done.stdout
