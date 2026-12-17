import json
import xml.etree.ElementTree as ET
from pathlib import Path

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.router import route


def _sync(tmp_path: Path, hcl: str, name: str = "graph") -> Path:
    root = tmp_path / name
    root.mkdir()
    (root / "main.tf").write_text(hcl)
    db = tmp_path / f"{name}.db"
    assert main(["sync", str(root), "--db", str(db)]) == 0
    return db


def _slice(db: Path, anchor: str, fmt: str = "xml") -> str:
    from io import StringIO
    from contextlib import redirect_stdout

    buf = StringIO()
    with redirect_stdout(buf):
        assert (
            main(["slice", "--db", str(db), anchor, "--format", fmt]) == 0
        )
    return buf.getvalue()


def test_count_two_subnet_lists_both_instances(tmp_path, capsys):
    db = _sync(
        tmp_path,
        'resource "aws_subnet" "public" {\n'
        "  count = 2\n"
        '  vpc_id = "vpc-1"\n'
        "}\n"
        'resource "aws_instance" "web" {\n'
        "  subnet_id = aws_subnet.public[0].id\n"
        "}\n",
    )
    capsys.readouterr()
    out = _slice(db, "aws_subnet.public")
    target = ET.fromstring(out).find("target")
    assert target is not None
    assert target.get("instances") == "[0],[1]"
    refs = {n.get("id"): n for n in target.findall("./used_by/node")}
    assert refs["aws_instance.web"].get("instances") is None
    md = _slice(db, "aws_subnet.public", "markdown")
    assert "instances: [0],[1]" in md
    payload = json.loads(_slice(db, "aws_subnet.public", "json"))
    assert payload["targets"][0]["instances"] == ["[0]", "[1]"]


def test_for_each_local_map_keys_sorted(tmp_path, capsys):
    db = _sync(
        tmp_path,
        'locals {\n  profiles = { red = "admin", green = "read" }\n}\n'
        'resource "aws_iam_policy" "profile" {\n'
        "  for_each = local.profiles\n"
        '  name     = "profile-${each.key}"\n'
        "}\n",
    )
    capsys.readouterr()
    out = _slice(db, "aws_iam_policy.profile")
    target = ET.fromstring(out).find("target")
    assert target is not None
    assert target.get("instances") == '["green"],["red"]'
    payload = json.loads(_slice(db, "aws_iam_policy.profile", "json"))
    assert payload["targets"][0]["instances"] == ['["green"]', '["red"]']


def test_unresolved_count_prints_unknown(tmp_path, capsys):
    db = _sync(
        tmp_path,
        'variable "n" {}\n'
        'resource "aws_subnet" "public" {\n'
        "  count = var.n\n"
        '  vpc_id = "vpc-1"\n'
        "}\n",
    )
    capsys.readouterr()
    target = ET.fromstring(_slice(db, "aws_subnet.public")).find("target")
    assert target is not None
    assert target.get("instances") == "unknown"
    md = _slice(db, "aws_subnet.public", "markdown")
    assert "instances: unknown" in md
    payload = json.loads(_slice(db, "aws_subnet.public", "json"))
    assert payload["targets"][0]["instances"] == "unknown"


def test_plain_resource_has_no_instances_attribute(tmp_path, capsys):
    db = _sync(
        tmp_path,
        'resource "aws_subnet" "public" {\n'
        '  vpc_id = "vpc-1"\n'
        "}\n",
    )
    capsys.readouterr()
    target = ET.fromstring(_slice(db, "aws_subnet.public")).find("target")
    assert target is not None
    assert target.get("instances") is None
    md = _slice(db, "aws_subnet.public", "markdown")
    assert "instances:" not in md
    payload = json.loads(_slice(db, "aws_subnet.public", "json"))
    assert "instances" not in payload["targets"][0]


def test_count_forty_caps_at_32_with_more(tmp_path, capsys):
    db = _sync(
        tmp_path,
        'resource "aws_subnet" "many" {\n'
        "  count = 40\n"
        '  vpc_id = "vpc-1"\n'
        "}\n",
    )
    capsys.readouterr()
    target = ET.fromstring(_slice(db, "aws_subnet.many")).find("target")
    assert target is not None
    labels = target.get("instances", "").split(",")
    assert labels[:3] == ["[0]", "[1]", "[2]"]
    assert labels[31] == "[31]"
    assert labels[32] == "+8 more"
    assert len(labels) == 33


def test_route_anchor_carries_instances(tmp_path, capsys):
    db = _sync(
        tmp_path,
        'resource "aws_subnet" "public" {\n'
        "  count = 2\n"
        '  vpc_id = "vpc-1"\n'
        "}\n",
    )
    capsys.readouterr()
    conn = store.connect(db)
    try:
        payload = route(conn, "show the subnet")
    finally:
        conn.close()
    anchor = payload["anchors"][0]
    assert anchor["id"] == "aws_subnet.public"
    assert anchor["instances"] == ["[0]", "[1]"]
