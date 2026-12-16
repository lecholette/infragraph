from __future__ import annotations

from pathlib import Path

from infragraph_slicer.iam import (
    Statement,
    make_context,
    parse_policy,
    statements_for_node,
)
from infragraph_slicer.store import DiagnosticRecord, NodeRecord
from infragraph_slicer.tf_extractor import parse_tf_file

FIXTURES = Path(__file__).parent / "fixtures"


def _nodes(fixture: str) -> dict[str, NodeRecord]:
    root = FIXTURES / fixture
    nodes: dict[str, NodeRecord] = {}
    for path in sorted(root.rglob("*.tf")):
        parsed, _diags = parse_tf_file(
            path, path.relative_to(root).as_posix(), ""
        )
        for node in parsed:
            nodes[node.id] = node
    return nodes


def test_wildcard_iam_policy_parses_to_wildcards() -> None:
    nodes = _nodes("wildcard_iam")
    node = nodes["aws_iam_role_policy.worker"]
    ctx = make_context(
        set(nodes), file=node.file, line=node.start_line, source_node=node.id
    )
    statements: list[Statement] = parse_policy(node.attrs["policy"], ctx)
    assert statements
    statement = statements[0]
    assert statement.effect == "Allow"
    assert statement.actions == ["*"]
    assert statement.resources == ["*"]
    assert statement.file == "main.tf"
    assert statement.line == node.start_line


def test_cross_account_trust_data_document_principal() -> None:
    nodes = _nodes("cross_account_trust")
    node = nodes["data.aws_iam_policy_document.deployer_assume"]
    ctx = make_context(set(nodes))
    statements = statements_for_node(node, ctx, nodes)
    assert statements
    assert ("AWS", "arn:aws:iam::999999999999:root") in statements[0].principals
    assert statements[0].actions == ["sts:AssumeRole"]


def test_public_s3_bucket_policy_resource_resolves_to_bucket() -> None:
    nodes = _nodes("public_s3")
    node = nodes["aws_s3_bucket_policy.data"]
    ctx = make_context(set(nodes), file=node.file, line=node.start_line)
    statements = parse_policy(node.attrs["policy"], ctx)
    assert statements
    assert statements[0].resources == ["${aws_s3_bucket.data.arn}/*"]
    assert statements[0].resolved_nodes == ["aws_s3_bucket.data"]
    assert statements[0].principals == [("*", "*")]
    assert statements[0].conditions == {}


def test_garbage_policy_emits_diagnostic_without_raising() -> None:
    diagnostics: list[DiagnosticRecord] = []
    ctx = make_context(
        {"aws_s3_bucket.data"},
        diagnostics,
        file="main.tf",
        line=10,
        source_node="aws_s3_bucket_policy.data",
    )
    statements = parse_policy("not a policy {{{", ctx)
    assert statements == []
    assert len(diagnostics) == 1
    assert diagnostics[0].code == "POLICY_UNPARSED"
    assert diagnostics[0].file == "main.tf"
    assert diagnostics[0].line == 10
    assert ctx.diagnostics is diagnostics


def test_slice_includes_attached_iam_statements(tmp_path: Path, capsys) -> None:
    from infragraph_slicer.cli import main

    db = tmp_path / "graph.db"
    assert main(["sync", str(FIXTURES / "wildcard_iam"), "--db", str(db)]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "slice",
                "--db",
                str(db),
                "aws_iam_role.worker",
                "--format",
                "json",
            ]
        )
        == 0
    )
    import json

    payload = json.loads(capsys.readouterr().out)
    assert payload["iam"]
    assert any(entry["actions"] == ["*"] for entry in payload["iam"])
    assert all(entry["file"] == "main.tf" for entry in payload["iam"])
