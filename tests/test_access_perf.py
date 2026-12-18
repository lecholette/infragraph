"""Scale: thousands of roles that trust the account root and may assume `*` must stay linear in edges and bounded in output."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from infragraph_slicer import access, store
from infragraph_slicer.exposure import _Graph, evaluate
from infragraph_slicer.tf_extractor import sync_root

ROOT_TRUST = '{AWS="arn:aws:iam::123456789012:root"}'


def _fixture(root: Path, n: int, workloads: int) -> None:
    parts = ['provider "aws" {\n  allowed_account_ids = ["123456789012"]\n}\n']
    for i in range(n):
        actions = '["sts:AssumeRole","iam:PutRolePolicy"]' if i % 4 == 0 else '["sts:AssumeRole"]'
        parts.append(
            f'resource "aws_iam_role" "r{i}" {{\n  name = "r{i}"\n'
            f'  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Principal={ROOT_TRUST}, Action="sts:AssumeRole"}}]}})\n}}\n'
            f'resource "aws_iam_role_policy" "p{i}" {{\n  role = aws_iam_role.r{i}.id\n'
            f'  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action={actions}, Resource="*"}}]}})\n}}\n')
    for j in range(workloads):
        parts.append(f'resource "aws_lambda_function" "f{j}" {{\n  function_name = "f{j}"\n  role = aws_iam_role.r{j}.arn\n}}\n')
    root.mkdir(parents=True)
    (root / "main.tf").write_text("".join(parts))


def _measure(tmp_path: Path, n: int, workloads: int) -> tuple[float, float, list]:
    _fixture(tmp_path / "t", n, workloads)
    sync_root(tmp_path / "t", tmp_path / "g.db")
    conn = store.connect(tmp_path / "g.db")
    try:
        t = time.perf_counter()
        g = _Graph(conn)
        ag = access.build_access_graph(g)
        build = time.perf_counter() - t
        assert len(ag.hubs) == 1 and sum(len(v) for v in ag.edges.values()) == 2 * n  # callers -> hub -> roles
        t = time.perf_counter()
        result = evaluate(conn)
        return build, time.perf_counter() - t, [f for f in result.findings if f.rule_id == "ACC002"]
    finally:
        conn.close()


@pytest.mark.perf
def test_2400_roles_trusting_root_and_assuming_star_stay_fast_and_bounded(tmp_path):
    n, workloads = 2400, 200
    build, evaluated, acc2 = _measure(tmp_path, n, workloads)
    assert build + evaluated < 30
    cap = access.MAX_TARGETS_PER_WORKLOAD
    shown = [f for f in acc2 if "omitted" not in f.access]
    rollups = [f for f in acc2 if "omitted" in f.access]
    assert len(shown) == workloads * cap and len(rollups) == workloads  # bounded, one counted roll-up per workload
    # 600 roles hold the escalation, so every workload reaches far more than the cap and says how many it left out
    assert all(f.access["omitted"] > 0 for f in rollups)
