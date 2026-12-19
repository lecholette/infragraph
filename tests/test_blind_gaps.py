from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import ExposureResult, evaluate
from infragraph_slicer.tf_extractor import sync_root

FIXTURES = Path(__file__).parent / "fixtures"
BLIND_GAPS = FIXTURES / "blind_gaps"
CLI_SECRETS = ("SwallowLit1", "SwallowLit2")


def _evaluate(name: str, tmp_path: Path) -> ExposureResult:
    db = tmp_path / f"{name}.db"
    sync_root(BLIND_GAPS / name, db)
    conn = store.connect(db)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _by_rule(result: ExposureResult, rule_id: str) -> list[Any]:
    return [f for f in result.findings if f.rule_id == rule_id]


def _rule_ids(result: ExposureResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def _all_table_text(db: Path) -> str:
    conn = sqlite3.connect(db)
    try:
        chunks: list[str] = []
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        for (table,) in tables:
            rows = conn.execute(f'SELECT * FROM "{table}"').fetchall()
            for row in rows:
                for cell in row:
                    if cell is not None:
                        chunks.append(str(cell))
        return "\n".join(chunks)
    finally:
        conn.close()


def test_a_heredoc_json_policies(tmp_path: Path) -> None:
    result = _evaluate("a_heredoc", tmp_path)
    exp002_anchors = {f.anchor for f in _by_rule(result, "EXP002")}
    assert "aws_s3_bucket.b" in exp002_anchors
    assert "aws_kms_key.k" in exp002_anchors
    hrd008_anchors = {f.anchor for f in _by_rule(result, "HRD008")}
    assert "aws_kms_key.k" in hrd008_anchors
    exp004 = _by_rule(result, "EXP004")
    assert any(f.anchor == "aws_iam_role.worker" for f in exp004)
    assert any(
        "aws_iam_role_policy.admin" in {hop.node for hop in f.path}
        for f in exp004
    )


def test_b_module_output_to_module_input_sg(tmp_path: Path) -> None:
    result = _evaluate("b_module_sg_flow", tmp_path)
    exp001 = _by_rule(result, "EXP001")
    assert any(f.anchor == "module.alb.aws_lb.public" for f in exp001)
    finding = next(
        f for f in exp001 if f.anchor == "module.alb.aws_lb.public"
    )
    assert "module.network.aws_security_group.web" in {
        hop.node for hop in finding.path
    }


def test_c_missing_sink_types_and_attachments(tmp_path: Path) -> None:
    result = _evaluate("c_sinks", tmp_path)
    anchors = {f.anchor for f in _by_rule(result, "EXP001")}
    expected = {
        "aws_rds_cluster.db",
        "aws_rds_cluster_instance.db",
        "aws_elasticache_replication_group.redis",
        "aws_elasticache_cluster.cache",
        "aws_eks_cluster.eks",
    }
    assert expected <= anchors


def test_d_cidr_resolution_and_dynamic_blocks(tmp_path: Path) -> None:
    result = _evaluate("d_cidrs", tmp_path)
    exp001 = _by_rule(result, "EXP001")
    by_anchor = {f.anchor: f for f in exp001}
    expected = {
        "aws_db_instance.local_db",
        "aws_db_instance.var_db",
        "aws_db_instance.fn_db",
        "aws_db_instance.v6_db",
        "aws_db_instance.counted_db",
    }
    assert expected <= set(by_anchor)
    for anchor in expected:
        why = " ".join(hop.why for hop in by_anchor[anchor].path)
        assert "${" not in why
    fn_why = " ".join(hop.why for hop in by_anchor["aws_db_instance.fn_db"].path)
    assert "8.0.0.0/16" in fn_why
    assert "9.0.0.0/16" in fn_why
    assert any("::/1" in hop.why and "8000::/1" in hop.why
               for hop in by_anchor["aws_db_instance.v6_db"].path) or (
        any("::" in hop.why for hop in by_anchor["aws_db_instance.v6_db"].path)
    )


def test_e_weak_tls_policies_instances_and_modules(tmp_path: Path) -> None:
    result = _evaluate("e_weak_tls", tmp_path)
    anchors = {f.anchor for f in _by_rule(result, "HRD005")}
    assert {
        "aws_lb_listener.weak_one",
        "aws_lb_listener.tls13_1_0",
        "aws_lb_listener.foreach_listener",
        "module.listener.aws_lb_listener.in_module",
    } <= anchors
    assert "aws_lb_listener.strong" not in anchors


def test_f_kms_public_principal_any_kms_action(tmp_path: Path) -> None:
    result = _evaluate("f_kms", tmp_path)
    hrd008_anchors = {f.anchor for f in _by_rule(result, "HRD008")}
    assert hrd008_anchors == {
        "aws_kms_key.public",
        "aws_kms_key.restricted",
    }
    exp002_anchors = {f.anchor for f in _by_rule(result, "EXP002")}
    assert exp002_anchors == {
        "aws_kms_key.public",
        "aws_kms_key.restricted",
    }
    for finding in _by_rule(result, "HRD008") + _by_rule(result, "EXP002"):
        expected = (
            "active"
            if finding.anchor == "aws_kms_key.public"
            else "mitigated"
        )
        assert finding.status == expected


def test_g_iam_interpolation_and_policy_attachment(tmp_path: Path) -> None:
    result = _evaluate("g_iam_interp", tmp_path)
    exp003 = _by_rule(result, "EXP003")
    trust = [f for f in exp003 if f.anchor == "aws_iam_role.interpolated_trust"]
    assert trust
    assert "222233334444" in " ".join(hop.why for hop in trust[0].path)
    exp004 = _by_rule(result, "EXP004")
    attached = [f for f in exp004 if f.anchor == "aws_iam_policy.admin"]
    assert attached
    assert any(
        "aws_iam_role.worker" in {hop.node for hop in f.path}
        for f in attached
    )


def test_h_external_sg_through_module_input(tmp_path: Path) -> None:
    result = _evaluate("h_external_sg", tmp_path)
    anchors = {f.anchor for f in _by_rule(result, "EXP007")}
    assert {
        "module.literal_rule.aws_vpc_security_group_ingress_rule.open",
        "module.data_rule.aws_vpc_security_group_ingress_rule.open",
    } <= anchors


def test_i_cli_allowlisted_flag_does_not_swallow_flag_value(
    tmp_path: Path, capsys: Any
) -> None:
    db = tmp_path / "cli_swallow.db"
    sync_root(FIXTURES / "sec_regressions" / "cli_swallow", db)
    table_text = _all_table_text(db)
    for secret in CLI_SECRETS:
        assert secret not in table_text
    for line in range(1, 3):
        for fmt in ("xml", "json", "markdown"):
            assert (
                main(
                    [
                        "slice",
                        "--db",
                        str(db),
                        f"cli.deploy.sh:{line}",
                        "--format",
                        fmt,
                    ]
                )
                == 0
            )
            out = capsys.readouterr().out
            for secret in CLI_SECRETS:
                assert secret not in out
    for fmt in ("markdown", "json", "sarif"):
        assert main(["exposure", "--db", str(db), "--format", fmt]) == 0
        out = capsys.readouterr().out
        for secret in CLI_SECRETS:
            assert secret not in out


def test_j_cidr_conditional_lookup_and_comprehension(tmp_path: Path) -> None:
    result = _evaluate("j_phase9b_cidrs", tmp_path)
    exp001 = _by_rule(result, "EXP001")
    anchors = {finding.anchor for finding in exp001}
    assert {
        "aws_db_instance.cond_db",
        "aws_db_instance.lookup_db",
        "aws_db_instance.comprehension_db",
    } <= anchors
    for finding in exp001:
        why = " ".join(hop.why for hop in finding.path)
        assert "${" not in why
        assert "0.0.0.0/0" in why


def test_k_module_tls_conditional_lookup_foreach_and_unknown(
    tmp_path: Path,
) -> None:
    result = _evaluate("k_module_tls_variants", tmp_path)
    hrd005 = _by_rule(result, "HRD005")
    by_anchor = {finding.anchor: finding for finding in hrd005}
    assert {
        "module.listener.aws_lb_listener.https",
        "module.foreach_listener.aws_lb_listener.https",
        "module.unknown_listener.aws_lb_listener.https",
    } <= set(by_anchor)
    unknown = " ".join(
        hop.why
        for hop in by_anchor["module.unknown_listener.aws_lb_listener.https"].path
    )
    assert "(possible: " in unknown and "value unresolved)" not in unknown


def test_l_eks_foreach_ingress_reports_instance_address(
    tmp_path: Path,
) -> None:
    result = _evaluate("l_eks_foreach_ingress", tmp_path)
    findings = [
        finding
        for finding in _by_rule(result, "EXP001")
        if finding.anchor == "aws_eks_cluster.eks"
    ]
    assert len(findings) == 1
    address = 'aws_vpc_security_group_ingress_rule.api["probes"]'
    path_nodes = {hop.node for hop in findings[0].path}
    assert address in path_nodes
    assert address in findings[0].to_dict()["contributing_rules"]
    assert all("metrics" not in node for node in path_nodes)


def test_m_redis_cidrsubnet_format_and_positional_format(
    tmp_path: Path,
) -> None:
    result = _evaluate("m_redis_cidrsubnet", tmp_path)
    anchors = {finding.anchor for finding in _by_rule(result, "EXP001")}
    assert {
        "aws_elasticache_cluster.redis",
        "aws_elasticache_replication_group.redis",
    } <= anchors
    for finding in _by_rule(result, "EXP001"):
        why = " ".join(hop.why for hop in finding.path)
        assert "${" not in why
        assert "0.0.0.0/0" in why


def test_n_exp001_lists_every_contributing_rule_and_port_group(
    tmp_path: Path,
) -> None:
    result = _evaluate("n_exp001_multi_rules", tmp_path)
    exp001 = _by_rule(result, "EXP001")
    db_findings = [f for f in exp001 if f.anchor == "aws_db_instance.db"]
    assert len(db_findings) == 1
    db_finding = db_findings[0]
    rule_nodes = [
        hop.node for hop in db_finding.path if "ingress_rule" in hop.node
    ]
    assert rule_nodes == [
        "aws_vpc_security_group_ingress_rule.alpha",
        "aws_vpc_security_group_ingress_rule.beta",
        "aws_vpc_security_group_ingress_rule.gamma",
    ]
    payload = db_finding.to_dict()
    assert payload["contributing_rules"] == rule_nodes
    assert all(1 <= hop.line for hop in db_finding.path)

    v6_findings = [f for f in exp001 if f.anchor == "aws_db_instance.v6_db"]
    assert len(v6_findings) == 1
    v6_finding = v6_findings[0]
    v6_nodes = {
        hop.node for hop in v6_finding.path if "ingress_rule" in hop.node
    }
    assert v6_nodes == {
        "aws_vpc_security_group_ingress_rule.v6_lo",
        "aws_vpc_security_group_ingress_rule.v6_hi",
    }
    assert set(v6_finding.to_dict()["contributing_rules"]) == v6_nodes
    assert v6_finding.severity == "high"

    port_findings = [f for f in exp001 if f.anchor == "aws_eks_cluster.ports"]
    assert len(port_findings) == 3
    port_rules = {
        rule
        for finding in port_findings
        for rule in finding.to_dict()["contributing_rules"]
    }
    assert port_rules == {
        "aws_vpc_security_group_ingress_rule.p22",
        "aws_vpc_security_group_ingress_rule.p80",
        "aws_vpc_security_group_ingress_rule.p443",
    }


def test_p_customer_policy_attachment_anchors_policy_node(
    tmp_path: Path,
) -> None:
    result = _evaluate("p_customer_policy_attachment", tmp_path)
    exp004 = _by_rule(result, "EXP004")
    policy_findings = [
        f for f in exp004 if f.anchor == "aws_iam_policy.archive"
    ]
    assert policy_findings
    path_nodes = {hop.node for hop in policy_findings[0].path}
    assert "aws_iam_role.archive" in path_nodes
    assert all(f.anchor == "aws_iam_policy.archive" for f in exp004)


def test_q_rds_cluster_local_selection_and_unknown_worst_case(
    tmp_path: Path,
) -> None:
    result = _evaluate("q_rds_cluster_locals", tmp_path)
    hrd002 = {f.anchor: f for f in _by_rule(result, "HRD002")}
    hrd003 = {f.anchor: f for f in _by_rule(result, "HRD003")}
    assert "aws_rds_cluster.database" in hrd002
    assert "aws_rds_cluster.database" in hrd003
    assert "aws_rds_cluster.unknown_values" in hrd002
    assert "aws_rds_cluster.unknown_values" in hrd003
    for rule_map, anchor in (
        (hrd002, "aws_rds_cluster.unknown_values"),
        (hrd003, "aws_rds_cluster.unknown_values"),
    ):
        why = " ".join(hop.why for hop in rule_map[anchor].path)
        assert "(possible: " in why and "(possible: value unresolved)" not in why
