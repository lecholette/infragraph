"""reach_growth from condensed summaries must say what the per-identity search said.

The oracle below is the per-identity Dijkstra version of reach_growth that the condensed one replaced, kept verbatim
as a reference. Random two-account graphs (named, root and cross-account trust, conditions that make an edge possible,
unresolved resources, escalations, a secret, workloads with one or two roles, identities new in head) are diffed both
ways and must agree item for item on everything but the witness.

The witness is the holder an item is reached through: it is named in "ESC-x via B", and a resource's account tier
follows it. The per-identity search named the first holder it happened to insert into its path table, which can be
one behind a possible hop when another holder is reached over certain edges only. The condensed version names the
nearest holder by (possible hops, hops), over certain edges for a certain item. That is checked here directly: the
witness must be one of the nearest holders measured with the per-identity search's own best paths.
"""
from __future__ import annotations

import random
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from infragraph_slicer import access, store
from infragraph_slicer.access import (
    Entry, GrowthItem, IdentityReach, Level, TIERS, _cross_account, _sensitive_ids, cached_access_graph, entry_status,
    identity_reach, reach, workloads_for_role,
)
from infragraph_slicer.exposure import _Graph
from infragraph_slicer.safe_text import safe_inline
from infragraph_slicer.tf_extractor import sync_root


def _oracle_items(graph: _Graph) -> tuple[dict[tuple[str, ...], GrowthItem], dict[str, list[Entry]]]:
    ag = cached_access_graph(graph)
    sensitive = _sensitive_ids(graph)
    reaches: dict[str, IdentityReach] = {}

    def own(i: str) -> IdentityReach:
        if i not in reaches:
            reaches[i] = identity_reach(graph, ag, i)
        return reaches[i]

    items: dict[tuple[str, ...], GrowthItem] = {}
    entries: dict[str, list[Entry]] = {}

    def put(key: tuple[str, ...], item: GrowthItem) -> None:
        old = items.get(key)
        if old is None or (old.possible and not item.possible):
            items[key] = item

    for aid, A in ag.identities.items():
        rc = reach(ag, aid)
        ents = entries.setdefault(aid, [])
        for bid, edges in rc.paths.items():
            B = ag.identities.get(bid)
            if B is None:
                continue
            cross = _cross_account(A, B)
            via_possible = any(e.possible for e in edges)
            if bid != aid:
                put((aid, "can_assume", bid), GrowthItem(
                    aid, "can_assume", "account" if cross else "other",
                    f"can assume {safe_inline(bid, 120)}", bid, via_possible))
            rB = own(bid)
            for eid, lvl in rB.escalations.items():
                put((aid, "escalation", eid), GrowthItem(
                    aid, "escalation", "escalation", f"{eid} via {safe_inline(bid, 120)}", bid,
                    via_possible or lvl is Level.POSSIBLE))
            for nid, hop in rB.credential_hops.items():
                put((aid, "credential", nid), GrowthItem(
                    aid, "credential", "sensitive", f"can obtain stored credentials in {safe_inline(nid, 120)}", nid,
                    via_possible or hop.possible))
            for e in rB.resources:
                ents.append(e)
                tier = "sensitive" if e.resource in sensitive else "account" if cross else "other"
                put((aid, "resource", e.resource, e.action), GrowthItem(
                    aid, "resource", tier, f"{safe_inline(e.action, 80)} on {safe_inline(e.resource, 160)}", e.resource,
                    via_possible or e.possible, e.is_ref))
        if A.kind == "role":
            for W in workloads_for_role(graph, A.node):
                for bid in rc.paths:
                    B = ag.identities.get(bid)
                    if B is None:
                        continue
                    poss = any(e.possible for e in rc.paths[bid])
                    put((W.id, "identity", bid), GrowthItem(
                        W.id, "identity", "account" if _cross_account(A, B) else "other",
                        f"can reach identity {safe_inline(bid, 120)}", bid, poss))
    return items, entries


def _oracle(base: _Graph, head: _Graph) -> list[GrowthItem]:
    base_items, base_entries = _oracle_items(base)
    head_items, _ = _oracle_items(head)
    out: list[GrowthItem] = []
    for key, item in head_items.items():
        before = base_items.get(key)
        if before is not None and not (before.possible and not item.possible):
            continue
        if item.kind == "resource":
            status = entry_status(Entry(item.resource, key[3], item.possible, None, item.is_ref),
                                  base_entries.get(item.identity, []))
            if status == "covered":
                continue
            if status == "unknown" and not item.possible:
                item = replace(item, possible=True)
        out.append(item)
    return sorted(out, key=lambda i: (TIERS[i.tier], i.identity, i.kind, i.what))


# ---- random two-account graphs ----

ACCT_A, ACCT_B = "111122223333", "999988887777"
ACTIONS = ['"sts:AssumeRole"', '"s3:GetObject"', '"s3:PutObject"', '"iam:PassRole"', '"lambda:CreateFunction"',
           '"iam:PutRolePolicy"', '"secretsmanager:GetSecretValue"', '"iam:CreateAccessKey"']


def _arn(acct: str, name: str) -> str:
    return f'"arn:aws:iam::{acct}:role/{name}"'


def _spec(rng: random.Random) -> dict[str, Any]:
    roles: list[dict[str, Any]] = []
    for side, acct, prefix in (("a", ACCT_A, "r"), ("b", ACCT_B, "s")):
        for i in range(rng.randint(2, 5)):
            roles.append({"side": side, "acct": acct, "name": f"{prefix}{i}", "trust": None, "cond": False,
                          "stmts": []})
    for r in roles:
        r["trust"] = _trust(rng, roles)
        r["cond"] = rng.random() < 0.2
        r["stmts"] = [_stmt(rng, roles) for _ in range(rng.randint(1, 3))]
    side_a = [r["name"] for r in roles if r["side"] == "a"]
    # f1 also runs as a second role through an instance profile: a workload's reach is the union over its roles
    return {"roles": roles, "fn": rng.sample(side_a, 2), "profile": rng.choice(side_a)}


def _trust(rng: random.Random, roles: list[dict[str, Any]]) -> str:
    pick = rng.random()
    if pick < 0.2:
        return '{Service="lambda.amazonaws.com"}'
    if pick < 0.5:
        return '{AWS="arn:aws:iam::%s:root"}' % rng.choice([ACCT_A, ACCT_B])
    other = rng.choice(roles)
    return "{AWS=%s}" % _arn(other["acct"], other["name"])


def _stmt(rng: random.Random, roles: list[dict[str, Any]]) -> tuple[str, str]:
    actions = "[" + ",".join(rng.sample(ACTIONS, rng.randint(1, 3))) + "]"
    pick = rng.random()
    if pick < 0.35:
        res = '"*"'
    elif pick < 0.6:
        other = rng.choice(roles)
        res = _arn(other["acct"], other["name"])
    elif pick < 0.75:
        res = rng.choice(['"arn:aws:s3:::data/*"', '"arn:aws:s3:::data/x"', '"arn:aws:s3:::*"'])
    elif pick < 0.85:
        res = "var.anything"
    else:
        res = "aws_secretsmanager_secret.db.arn"
    return actions, res


def _mutate(rng: random.Random, spec: dict[str, Any]) -> dict[str, Any]:
    roles = [dict(r, stmts=list(r["stmts"])) for r in spec["roles"]]
    for _ in range(rng.randint(1, 3)):
        r = rng.choice(roles)
        op = rng.random()
        if op < 0.4:
            r["stmts"].append(_stmt(rng, roles))
        elif op < 0.6 and len(r["stmts"]) > 1:
            r["stmts"].pop(rng.randrange(len(r["stmts"])))
        elif op < 0.75:
            r["trust"] = _trust(rng, roles)
        elif op < 0.9:
            r["cond"] = not r["cond"]
        else:  # an identity that is new in head
            side, acct, prefix = rng.choice((("a", ACCT_A, "r"), ("b", ACCT_B, "s")))
            new = {"side": side, "acct": acct, "name": f"{prefix}new{len(roles)}", "cond": rng.random() < 0.2}
            roles.append(new)
            new["trust"], new["stmts"] = _trust(rng, roles), [_stmt(rng, roles) for _ in range(rng.randint(1, 3))]
    return {"roles": roles, "fn": spec["fn"], "profile": spec["profile"]}


def _role_tf(r: dict[str, Any]) -> str:
    cond = ', Condition={StringEquals={"sts:ExternalId"=var.who}}' if r["cond"] else ""
    out = (f'resource "aws_iam_role" "{r["name"]}" {{\n  name = "{r["name"]}"\n'
           f'  assume_role_policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", '
           f'Principal={r["trust"]}, Action="sts:AssumeRole"{cond}}}]}})\n}}\n')
    for k, (actions, res) in enumerate(r["stmts"]):
        out += (f'resource "aws_iam_role_policy" "{r["name"]}_{k}" {{\n  role = aws_iam_role.{r["name"]}.id\n'
                f'  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", Action={actions}, '
                f'Resource={res}}}]}})\n}}\n')
    return out


def _write(tmp: Path, name: str, spec: dict[str, Any]) -> Path:
    root = tmp / name
    (root / "bm").mkdir(parents=True)
    head = (f'provider "aws" {{\n  allowed_account_ids = ["{ACCT_A}"]\n}}\nvariable "who" {{}}\nvariable "anything" {{}}\n'
            'resource "aws_secretsmanager_secret" "db" {\n  name = "prod/db"\n}\n'
            'module "bm" {\n  source = "./bm"\n}\n')
    head += "".join(_role_tf(r) for r in spec["roles"] if r["side"] == "a")
    for j, fn in enumerate(spec["fn"]):
        profile = "  iam_instance_profile = aws_iam_instance_profile.p.name\n" if j == 1 else ""
        head += f'resource "aws_lambda_function" "f{j}" {{\n  function_name = "f{j}"\n  role = aws_iam_role.{fn}.arn\n{profile}}}\n'
    head += f'resource "aws_iam_instance_profile" "p" {{\n  name = "p"\n  role = aws_iam_role.{spec["profile"]}.name\n}}\n'
    child = (f'provider "aws" {{\n  allowed_account_ids = ["{ACCT_B}"]\n}}\nvariable "who" {{\n  default = null\n}}\n'
             'variable "anything" {\n  default = null\n}\n')
    child += "".join(_role_tf(r).replace("aws_secretsmanager_secret.db.arn", '"*"') for r in spec["roles"] if r["side"] == "b")
    (root / "main.tf").write_text(head)
    (root / "bm" / "main.tf").write_text(child)
    db = tmp / f"{name}.db"
    sync_root(root, db)
    return db


def _comparable(item: GrowthItem) -> tuple[Any, ...]:
    if item.kind == "escalation":
        return (item.identity, item.kind, item.tier, item.what.split(" via ")[0], item.possible)
    if item.kind == "resource":
        return (item.identity, item.kind, item.tier == "sensitive", item.what, item.resource, item.possible, item.is_ref)
    return (item.identity, item.kind, item.tier, item.what, item.resource, item.possible, item.is_ref)


def _nearest_holders(graph: _Graph, start: str, holds: Any, certain: bool) -> list[str]:
    """The holders `start` reaches first by (possible hops, hops) on the per-identity search's best paths; for a
    certain item only holders it holds certainly, reached over certain edges, count."""
    ag = cached_access_graph(graph)
    best: dict[str, tuple[int, int]] = {}
    for bid, edges in reach(ag, start).paths.items():
        poss = sum(e.possible for e in edges)
        if bid in ag.identities and holds(identity_reach(graph, ag, bid)) and not (certain and poss):
            best[bid] = (poss, len(edges))
    top = min(best.values(), default=None)
    return [b for b, k in best.items() if k == top]


def _check_witnesses(graph: _Graph, got: list[GrowthItem]) -> None:
    ag = cached_access_graph(graph)
    sensitive = _sensitive_ids(graph)
    for item in got:
        certain = not item.possible
        if item.kind == "escalation":
            eid = item.what.split(" via ")[0]
            near = _nearest_holders(graph, item.identity, lambda r: eid in r.escalations and (
                not certain or r.escalations[eid] is not Level.POSSIBLE), certain)
            assert item.resource in near, (item, near)
        elif item.kind == "resource" and item.resource not in sensitive:
            action = item.what.split(" on ")[0]
            # a certain item whose base check was undecided reads possible; its witness was chosen as certain
            near = _nearest_holders(graph, item.identity, lambda r: any(
                e.resource == item.resource and e.action == action for e in r.resources), False)
            near_c = _nearest_holders(graph, item.identity, lambda r: any(
                e.resource == item.resource and e.action == action and not e.possible for e in r.resources), True)
            A = ag.identities[item.identity]
            tiers = {"account" if _cross_account(A, ag.identities[b]) else "other" for b in near + near_c}
            assert item.tier in tiers, (item, near, near_c)


def _diff_both_ways(tmp_path: Path, base_spec: dict[str, Any], head_spec: dict[str, Any]) -> tuple[list, list, _Graph]:
    b, h = store.connect(_write(tmp_path, "base", base_spec)), store.connect(_write(tmp_path, "head", head_spec))
    try:
        want = _oracle(_Graph(b), _Graph(h))
        hg = _Graph(h)
        got = access.reach_growth(_Graph(b), hg)
        return want, got, hg
    finally:
        b.close()
        h.close()


@pytest.mark.parametrize("seed", range(40))
def test_condensed_reach_growth_matches_per_identity_search(tmp_path, seed):
    rng = random.Random(seed)
    base_spec = _spec(rng)
    want, got, hg = _diff_both_ways(tmp_path, base_spec, _mutate(rng, base_spec))
    assert sorted(map(_comparable, got)) == sorted(map(_comparable, want))
    _check_witnesses(hg, got)


def test_equivalence_corpus_exercises_every_kind(tmp_path):
    """The random corpus is only a pin if it produces each kind of growth, possible and certain, at least once."""
    seen: set[tuple[str, bool, str]] = set()
    for seed in range(40):
        rng = random.Random(seed)
        base_spec = _spec(rng)
        want, _got, _hg = _diff_both_ways(tmp_path / str(seed), base_spec, _mutate(rng, base_spec))
        seen |= {(i.kind, i.possible, i.tier) for i in want}
    kinds = {"can_assume", "escalation", "credential", "resource", "identity"}
    assert {k for k, _p, _t in seen} == kinds
    assert {k for k, p, _t in seen if not p} >= {"can_assume", "resource", "identity"}
    assert {k for k, p, _t in seen if p} >= {"can_assume", "escalation", "resource", "identity"}
    assert {k for k, _p, t in seen if t == "account"} >= {"can_assume", "resource", "identity"}  # witness decides tier


def test_workload_on_two_roles_takes_the_tier_of_the_role_that_reaches_at_the_items_level(tmp_path):
    """f runs as r (account A, listed first) and s (account B). In head r may assume t only possibly (an unresolved
    condition) and s certainly, so f reaches t certainly, through s: that crosses accounts."""
    t_trust = {
        "base": '{Service="ec2.amazonaws.com"}',
        "head": '[{Effect="Allow", Principal={AWS="arn:aws:iam::%s:role/r"}, Action="sts:AssumeRole", '
                'Condition={StringEquals={"sts:ExternalId"=var.who}}}, {Effect="Allow", '
                'Principal={AWS="arn:aws:iam::%s:role/s"}, Action="sts:AssumeRole"}]' % (ACCT_A, ACCT_B),
    }
    dbs: dict[str, Path] = {}
    for name, trust in t_trust.items():
        stmts = trust if trust.startswith("[") else (
            '[{Effect="Allow", Principal=%s, Action="sts:AssumeRole"}]' % trust)
        root = tmp_path / name
        (root / "bm").mkdir(parents=True)
        (root / "main.tf").write_text(
            f'provider "aws" {{\n  allowed_account_ids = ["{ACCT_A}"]\n}}\nvariable "who" {{}}\n'
            'module "bm" {\n  source = "./bm"\n}\n'
            + _role_tf({"name": "r", "trust": '{Service="lambda.amazonaws.com"}', "cond": False, "stmts": [
                ('["sts:AssumeRole"]', _arn(ACCT_A, "t"))]})
            + 'resource "aws_iam_role" "t" {\n  name = "t"\n'
              f'  assume_role_policy = jsonencode({{Version="2012-10-17", Statement={stmts}}})\n}}\n'
            'resource "aws_iam_instance_profile" "p" {\n  name = "p"\n  role = aws_iam_role.r.name\n}\n'
            'resource "aws_lambda_function" "f" {\n  function_name = "f"\n  role = module.bm.arn\n'
            '  iam_instance_profile = aws_iam_instance_profile.p.name\n}\n')
        (root / "bm" / "main.tf").write_text(
            f'provider "aws" {{\n  allowed_account_ids = ["{ACCT_B}"]\n}}\n'
            + _role_tf({"name": "s", "trust": '{Service="lambda.amazonaws.com"}', "cond": False, "stmts": [
                ('["sts:AssumeRole"]', _arn(ACCT_A, "t"))]})
            + 'output "arn" {\n  value = aws_iam_role.s.arn\n}\n')
        dbs[name] = tmp_path / f"{name}.db"
        sync_root(root, dbs[name])
    b, h = store.connect(dbs["base"]), store.connect(dbs["head"])
    try:
        want = _oracle(_Graph(b), _Graph(h))
        got = access.reach_growth(_Graph(b), _Graph(h))
    finally:
        b.close()
        h.close()
    [item] = [i for i in got if i.identity == "aws_lambda_function.f" and i.resource == "aws_iam_role.t"]
    assert (item.tier, item.possible) == ("account", False)
    assert got == want
