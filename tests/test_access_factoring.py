"""STS two-half join, interned hubs for root trust, condensed reach, and ACC002 without permission subtraction."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from infragraph_slicer import access, store
from infragraph_slicer.exposure import ExposureResult, _Graph, evaluate
from infragraph_slicer.tf_extractor import sync_root
from test_access_graph import _acc, _policy, _role

HOME = "111122223333"
FAR = "999988887777"
PROV_HOME = f'provider "aws" {{\n  allowed_account_ids = ["{HOME}"]\n}}\n'
PROV_FAR = f'provider "aws" {{\n  allowed_account_ids = ["{FAR}"]\n}}\n'
ESC = '["iam:PutRolePolicy"]'
ROOT = f'{{AWS="arn:aws:iam::{HOME}:root"}}'


def _sync(tmp_path: Path, files: dict[str, str]) -> store.sqlite3.Connection:
    root = tmp_path / "tree"
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return store.connect(db)


def _run(tmp_path: Path, files: dict[str, str]) -> ExposureResult:
    conn = _sync(tmp_path, files)
    try:
        return evaluate(conn)
    finally:
        conn.close()


def _ag(tmp_path: Path, files: dict[str, str]) -> access.AccessGraph:
    conn = _sync(tmp_path, files)
    try:
        return access.build_access_graph(_Graph(conn))
    finally:
        conn.close()


def _by_anchor(r: ExposureResult) -> dict[str, Any]:
    return {f.anchor: f for f in _acc(r)}


def _cross(a_extra: str, b_trust: str, b_actions: str = ESC) -> dict[str, str]:
    root = (PROV_HOME + _role("a") + a_extra + 'module "far" {\n  source = "./far"\n}\n')
    child = PROV_FAR + _role("b", b_trust) + _policy("b", b_actions)
    return {"main.tf": root, "far/main.tf": child}


NAMED_A = f'{{AWS="arn:aws:iam::{HOME}:role/a"}}'
B_ARN_FAR = f"arn:aws:iam::{FAR}:role/b"


def test_cross_account_named_trust_needs_the_caller_half(tmp_path):
    by = _by_anchor(_run(tmp_path, _cross("", NAMED_A)))
    assert "aws_iam_role.a" not in by  # trust names a, but a's own policy never allows sts:AssumeRole


def test_cross_account_named_trust_with_caller_half_is_confirmed(tmp_path):
    a = _policy("a", '["sts:AssumeRole"]', f'"{B_ARN_FAR}"', "a_assume")
    by = _by_anchor(_run(tmp_path, _cross(a, NAMED_A)))
    assert by["aws_iam_role.a"].confidence == "confirmed"
    why = " | ".join(h.why for h in by["aws_iam_role.a"].path)
    assert "identity policy allows sts:AssumeRole" in why and "trust policy of" in why


def test_same_account_named_trust_suffices_without_caller_half(tmp_path):
    tf = PROV_HOME + _role("a") + _role("b", NAMED_A) + _policy("b", ESC)
    assert _by_anchor(_run(tmp_path, {"main.tf": tf}))["aws_iam_role.a"].confidence == "confirmed"


UNKNOWN_ATTACH = '''
resource "aws_iam_role_policy_attachment" "x" {
  role = aws_iam_role.a.name
  policy_arn = "arn:aws:iam::123456789012:policy/some-customer-policy"
}
'''


def _edge(ag: access.AccessGraph, src: str, dst: str) -> access.Edge | None:
    rc = access.reach(ag, src)
    path = rc.paths.get(dst)
    return path[-1] if path else None


def test_unscoped_unresolved_grant_is_possible_not_rejected_cross_account(tmp_path):
    ag = _ag(tmp_path, _cross(UNKNOWN_ATTACH, NAMED_A))
    bid = next(i for i in ag.identities if i.endswith("aws_iam_role.b"))
    e = access.reach(ag, "aws_iam_role.a").paths.get(bid)
    assert e is not None and all(x.possible for x in e)


def test_unscoped_unresolved_grant_is_possible_under_root_trust(tmp_path):
    tf = PROV_HOME + _role("a") + UNKNOWN_ATTACH + _role("b", ROOT) + _policy("b", ESC)
    ag = _ag(tmp_path, {"main.tf": tf})
    path = access.reach(ag, "aws_iam_role.a").paths.get("aws_iam_role.b")
    assert path is not None and any(x.possible for x in path)


def test_approx_grant_cannot_confirm_the_caller_half():
    from infragraph_slicer import iam

    stmt = iam.Statement("Allow", ["sts:*"], [], ["*"], [], {}, "f", 1)
    ident = access.Identity("aws_iam_role.b", "role", None, "b", "", HOME)  # type: ignore[arg-type]
    exact = access.Grant(stmt, "n", "f", 1, "v")
    assert access._assume_half([exact], ident)[0].name == "CERTAIN"
    approx = access.Grant(stmt, "n", "f", 1, "v", approx=True)
    assert access._assume_half([approx], ident)[0].name == "POSSIBLE"


def _many(n: int, with_esc: bool = False) -> str:
    out = PROV_HOME
    for i in range(n):
        out += _role(f"r{i}", ROOT) + _policy(f"r{i}", '["sts:AssumeRole"]')
    if with_esc:
        out += _policy("r0", ESC, label="esc")
    return out


def test_root_trust_with_star_resource_interns_one_hub(tmp_path):
    ag = _ag(tmp_path, {"main.tf": _many(12)})
    assert len(ag.hubs) == 1
    n_edges = sum(len(v) for v in ag.edges.values())
    assert n_edges == 24  # 12 callers -> hub, hub -> 12 roles; never 12 * 11 pairs


def test_hub_path_keeps_both_legs_of_evidence(tmp_path):
    tf = _many(3) + _policy("r2", ESC, label="esc")
    f = _by_anchor(_run(tmp_path, {"main.tf": tf}))["aws_iam_role.r0"]
    why = [h.why for h in f.path]
    assert any("identity policy allows sts:AssumeRole" in w for w in why)
    assert any("trust policy of aws_iam_role.r2" in w for w in why)
    assert f.confidence == "confirmed"


def test_pattern_selector_hub_reaches_only_matching_roles(tmp_path):
    tf = (PROV_HOME + _role("a") + _policy("a", '["sts:AssumeRole"]', f'"arn:aws:iam::{HOME}:role/app-*"', "a_as")
          + _role("app-1", ROOT) + _policy("app-1", ESC) + _role("other-1", ROOT) + _policy("other-1", ESC, label="o"))
    ag = _ag(tmp_path, {"main.tf": tf})
    rc = access.reach(ag, "aws_iam_role.a")
    assert "aws_iam_role.app-1" in rc.paths and "aws_iam_role.other-1" not in rc.paths


def test_root_trust_other_account_caller_is_not_a_source(tmp_path):
    root = PROV_HOME + _role("a") + _role("b", ROOT) + _policy("b", ESC) + 'module "far" {\n  source = "./far"\n}\n'
    far = PROV_FAR + _role("c") + _policy("c", '["sts:AssumeRole"]')
    ag = _ag(tmp_path, {"main.tf": root, "far/main.tf": far})
    c = next(i for i in ag.identities if i.endswith("aws_iam_role.c"))
    assert c in access.reach(ag, c).paths and "aws_iam_role.b" not in access.reach(ag, c).paths


def test_unknown_account_caller_reaches_possibly(tmp_path):
    tf = ('variable "acct" {}\nprovider "aws" {\n  allowed_account_ids = [var.acct]\n}\n'
          + _role("a") + _policy("a", '["sts:AssumeRole"]') + _role("b", ROOT) + _policy("b", ESC))
    ag = _ag(tmp_path, {"main.tf": tf})
    path = access.reach(ag, "aws_iam_role.a").paths.get("aws_iam_role.b")
    assert path is not None and any(x.possible for x in path)


def test_chain_of_nine_roles_is_not_penalised_by_depth(tmp_path):
    names = [f"r{i}" for i in range(9)]
    tf = PROV_HOME + _role(names[0])
    for prev, cur in zip(names, names[1:]):
        tf += _role(cur, f'{{AWS="arn:aws:iam::{HOME}:role/{prev}"}}')
    tf += _policy(names[-1], ESC)
    by = _by_anchor(_run(tmp_path, {"main.tf": tf}))
    assert {by[f"aws_iam_role.r{i}"].confidence for i in range(9)} == {"confirmed"}


def test_long_cycle_terminates_and_condenses(tmp_path):
    n = 40
    tf = PROV_HOME
    for i in range(n):
        tf += _role(f"c{i}", f'{{AWS="arn:aws:iam::{HOME}:role/c{(i + 1) % n}"}}')
    tf += _policy("c7", ESC)
    by = _by_anchor(_run(tmp_path, {"main.tf": tf}))
    assert len(by) == n and {f.confidence for f in by.values()} == {"confirmed"}


# ---- ACC002 without subtraction ----

EC2_A = '''
resource "aws_iam_instance_profile" "ip" {
  role = aws_iam_role.a.name
}
resource "aws_instance" "web" {
  iam_instance_profile = aws_iam_instance_profile.ip.name
}
'''
B_ARN = f"arn:aws:iam::{HOME}:role/b"
B_TRUST = f'{{AWS="arn:aws:iam::{HOME}:role/a"}}'


def _chain(a_actions: str, b_actions: str, extra: str = "") -> str:
    return (PROV_HOME + EC2_A + _role("a") + _role("b", B_TRUST) + _policy("a", a_actions)
            + _policy("a", '["sts:AssumeRole"]', f'"{B_ARN}"', "a_assume") + _policy("b", b_actions) + extra)


def _acc2(tmp_path: Path, tf: str) -> list[Any]:
    return [f for f in _run(tmp_path, {"main.tf": tf}).findings if f.rule_id == "ACC002"]


def test_same_escalation_on_both_sides_is_still_reported_as_reachable(tmp_path):
    [f] = _acc2(tmp_path, _chain(ESC, ESC))
    assert f.access["label"] == "reachable (possibly broader)"  # a is not proven to lack it
    assert f.access["target"] == "aws_iam_role.b"


def test_broader_only_when_source_is_proven_to_lack_it(tmp_path):
    [f] = _acc2(tmp_path, _chain('["s3:GetObject"]', ESC))
    assert f.access["label"] == "broader" and f.confidence == "confirmed"


def test_unresolved_source_never_reads_broader(tmp_path):
    unk = 'variable "pol" {}\nresource "aws_iam_role_policy" "a_unk" {\n  role = aws_iam_role.a.id\n  policy = var.pol\n}\n'
    [f] = _acc2(tmp_path, _chain('["s3:GetObject"]', ESC, unk))
    assert f.access["label"] == "reachable (possibly broader)"


def test_target_with_nothing_that_matters_is_not_reported(tmp_path):
    assert _acc2(tmp_path, _chain('["s3:GetObject"]', '["s3:GetObject"]')) == []


def test_acc002_rendering_is_capped_per_workload_with_omitted_count(tmp_path):
    n = 40
    tf = PROV_HOME + EC2_A + _role("a") + _policy("a", '["sts:AssumeRole"]')
    for i in range(n):
        tf += _role(f"t{i}", ROOT) + _policy(f"t{i}", ESC)
    r = _run(tmp_path, {"main.tf": tf})
    f2 = [f for f in r.findings if f.rule_id == "ACC002"]
    assert all(f.access is not None for f in f2)
    shown = [f for f in f2 if "omitted" not in (f.access or {})]
    roll = [f for f in f2 if (f.access or {}).get("omitted")]
    assert len(shown) == access.MAX_TARGETS_PER_WORKLOAD and len(roll) == 1
    assert (roll[0].access or {})["omitted"] == n - access.MAX_TARGETS_PER_WORKLOAD
    assert any("omitted" in str(u) for u in r.unknown_values)


def test_source_with_an_unresolved_resource_never_reads_broader(tmp_path):
    unk = ('variable "bucket" {}\nresource "aws_iam_role_policy" "a_unk" {\n  role = aws_iam_role.a.id\n'
           '  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action=["s3:GetObject"], Resource=var.bucket}]})\n}\n')
    [f] = _acc2(tmp_path, _chain('["s3:GetObject"]', ESC, unk))
    assert f.access["label"] == "reachable (possibly broader)"


def test_target_with_an_unresolved_resource_is_reported_possible_not_dropped(tmp_path):
    unk = ('variable "bucket" {}\nresource "aws_iam_role_policy" "b_unk" {\n  role = aws_iam_role.b.id\n'
           '  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action=["s3:GetObject"], Resource=var.bucket}]})\n}\n')
    [f] = _acc2(tmp_path, _chain('["s3:GetObject"]', '["s3:GetObject"]', unk))
    assert f.confidence == "possible" and f.access["target"] == "aws_iam_role.b"


def test_long_chain_renders_a_bounded_path_and_says_what_it_left_out(tmp_path):
    n = 30
    tf = PROV_HOME + _role("c0")
    for i in range(1, n):
        tf += _role(f"c{i}", f'{{AWS="arn:aws:iam::{HOME}:role/c{i - 1}"}}')
    tf += _policy(f"c{n - 1}", ESC)
    f = _by_anchor(_run(tmp_path, {"main.tf": tf}))["aws_iam_role.c0"]
    assert f.confidence == "confirmed"
    assert len(f.path) <= access.MAX_PATH_HOPS + 4 and any("omitted" in h.why for h in f.path)


def test_gap_is_on_path_only_for_roles_that_reach_something_interesting(tmp_path):
    def unresolved_trust(name: str) -> str:
        return f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n  assume_role_policy = var.x\n}}\n'

    tf = (PROV_HOME + 'variable "x" {}\n' + _role("far", ROOT) + _policy("far", ESC)
          + unresolved_trust("caller") + _policy("caller", '["sts:AssumeRole"]') + unresolved_trust("lone"))
    conn = _sync(tmp_path, {"main.tf": tf})
    try:
        recs = {r.resource: r.on_path for r in access.gap_records(_Graph(conn))}
    finally:
        conn.close()
    assert recs["aws_iam_role.caller"] is True and recs["aws_iam_role.lone"] is False


def test_source_holding_an_approximated_managed_policy_never_reads_broader(tmp_path):
    ro = ('resource "aws_iam_role_policy_attachment" "ro" {\n  role = aws_iam_role.a.name\n'
          '  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"\n}\n')
    [f] = _acc2(tmp_path, _chain('["s3:GetObject"]', ESC, ro))
    assert f.access["label"] == "reachable (possibly broader)"
