import json
import time
from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.router import route

FIXTURES = Path(__file__).parent / "fixtures"


def _sync(fixture: str, tmp_path: Path) -> Path:
    db = tmp_path / f"{fixture}.db"
    assert main(["sync", str(FIXTURES / fixture), "--db", str(db)]) == 0
    return db


def test_route_exposure_prompt_finds_db_or_sg(tmp_path):
    db = _sync("open_sg_rds", tmp_path)
    conn = store.connect(db)
    try:
        payload = route(conn, "who can reach the database from the internet")
    finally:
        conn.close()
    ids = [anchor["id"] for anchor in payload["anchors"]]
    assert ids
    top3 = ids[:3]
    assert "aws_db_instance.main" in top3 or "aws_security_group.db" in top3
    assert payload["recommended_command"] == "exposure"
    assert payload["reason"]


def test_route_change_prompt_finds_logs_bucket_first(tmp_path):
    db = _sync("cli_script", tmp_path)
    conn = store.connect(db)
    try:
        payload = route(conn, "rename the logs bucket")
    finally:
        conn.close()
    assert payload["anchors"]
    assert payload["anchors"][0]["id"] == "aws_s3_bucket.logs"
    assert payload["recommended_command"] == "impact aws_s3_bucket.logs"


def test_route_generic_prompt_recommends_slice(tmp_path):
    db = _sync("open_sg_rds", tmp_path)
    conn = store.connect(db)
    try:
        payload = route(conn, "show the vpc subnet")
    finally:
        conn.close()
    assert payload["recommended_command"].startswith("slice ")


def test_route_is_fast_on_fixtures(tmp_path):
    db = _sync("open_sg_rds", tmp_path)
    conn = store.connect(db)
    try:
        timings = []
        for _ in range(5):
            start = time.perf_counter()
            route(conn, "who can reach the database from the internet")
            timings.append(time.perf_counter() - start)
    finally:
        conn.close()
    assert min(timings) < 0.05


def test_route_cli_formats(tmp_path, capsys):
    db = _sync("public_s3", tmp_path)
    capsys.readouterr()
    assert (
        main(
            [
                "route",
                "--db",
                str(db),
                "--prompt",
                "is the bucket public",
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["recommended_command"] == "exposure"
    assert payload["anchors"]
    assert (
        main(
            [
                "route",
                "--db",
                str(db),
                "--prompt",
                "is the bucket public",
                "--format",
                "markdown",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "recommended_command: exposure" in out
    assert "aws_s3_bucket.data" in out
