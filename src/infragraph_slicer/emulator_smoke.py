"""Agreement check between infragraph's verdicts and a local AWS Emulator (driven by scripts/emulator_smoke.sh).

Never calls real AWS. Every call is the `aws` found on PATH with the environment drift_live builds for an explicit
emulator (dummy keys, loopback https endpoint, the emulator's CA); the script points PATH at a shim that runs the aws
CLI inside a container sharing the emulator's network, so this works where published ports are not reachable.
Before anything is seeded the caller identity must be account 000000000000.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from infragraph_slicer import access, drift, drift_live, iam, store
from infragraph_slicer.exposure import Finding, _Graph, evaluate
from infragraph_slicer.replay import _tree_root, case_dirs
from infragraph_slicer.safe_text import safe_inline
from infragraph_slicer.tf_extractor import sync_root

EMULATOR_ACCOUNT = drift_live.EMULATOR_ACCOUNT
BUILTIN_USER = "emulator"  # the emulator ships an admin user and two service-linked roles; none is seeded or deleted
BUILTIN_PATH = "/aws-service-role/"

Runner = Callable[[Sequence[str]], tuple[int, str, str]]

_NAME_RE = re.compile(r"[\w+=,.@-]{1,64}", re.ASCII)
_PATH_RE = re.compile(r"/(?:[\w+=,.@-]{1,64}/)*", re.ASCII)
_ARN_RE = re.compile(r"arn:aws:iam::(?:\d{12}|aws):policy/[\w+=,./@-]{1,512}", re.ASCII)
_ATTACHED_RE = re.compile(r"(\d{12}|aws):policy/([\w+=,./@-]{1,512})", re.ASCII)
_IDENT_ARN_RE = re.compile(r"arn:aws:iam::(\d{12}):(role|user)/([\w+=,./@-]{1,512})", re.ASCII)
AGREE, DISAGREE, INFO, SKIP = "agree", "DISAGREE", "info", "skip"
WOULD_CONFIRM, EMU_DENIED = "emulator allowed (would confirm)", "emulator denied"
FINDING_CHECKS = ("simulate", "analyzer", "role-caps")  # rows that compare a reported finding; the exit code needs one


class EmulatorError(Exception):
    """The emulator could not be used (exit nonzero)."""


# ---- policy documents ----

def statement_json(s: iam.Statement) -> dict[str, Any]:
    out: dict[str, Any] = {"Effect": s.effect.capitalize()}
    for key, value in (("Action", s.actions), ("NotAction", s.not_actions), ("Resource", s.resources), ("NotResource", s.not_resources)):
        if value:
            out[key] = list(value)
    for key, pairs in (("Principal", s.principals), ("NotPrincipal", s.not_principals)):
        if pairs:
            grouped: dict[str, list[str]] = {}
            for kind, value in pairs:
                grouped.setdefault(kind, []).append(value)
            out[key] = grouped
    if s.conditions:
        out["Condition"] = s.conditions
    return out


def policy_json(statements: Sequence[iam.Statement]) -> str | None:
    """The document as IAM would store it, or None when any statement carries a value infragraph could not resolve:
    seeding a guess would make the emulator answer a different question."""
    if not statements or any(drift._stmt_unresolved(s) for s in statements):  # pyright: ignore[reportPrivateUsage]
        return None
    return json.dumps({"Version": "2012-10-17", "Statement": [statement_json(s) for s in statements]}, sort_keys=True)


def _seed_doc(graph: _Graph, node: Any, value: Any, *, block: bool = False) -> tuple[str | None, str]:
    """(document, why not) for one policy value of `node` (with `block`, a role's inline_policy block). The reading is
    drift's (drift.policy_statements), so a value that is not one whole document is never seeded as a guess."""
    statements, why = drift.policy_statements(graph, node, value, block=block)
    if why:
        return None, f"not one document: {why}"
    doc = policy_json(statements)
    return doc, "" if doc else "no statement" if not statements else "a statement has a value infragraph could not resolve"


# ---- seed plan ----

@dataclass
class SeedIdentity:
    kind: str
    name: str
    path: str
    trust: str | None = None
    inline: dict[str, str] = field(default_factory=dict)
    attached: list[str] = field(default_factory=list)  # ARNs, customer ones already in the emulator account
    boundary: str | None = None
    notes: list[str] = field(default_factory=list)  # why the emulator copy may differ from the code
    node: str = ""  # the graph node it came from (a finding's anchor)

    @property
    def full_name(self) -> str:
        return self.path.lstrip("/") + self.name

    @property
    def complete(self) -> bool:
        return not self.notes


@dataclass
class SeedPlan:
    identities: list[SeedIdentity] = field(default_factory=list)
    policies: dict[str, tuple[str, str, str]] = field(default_factory=dict)  # arn -> (name, path, document)
    unseeded: dict[str, tuple[str, str]] = field(default_factory=dict)  # arn (or node id) -> (subject, why not seeded)

    def find(self, kind: str, full_name: str) -> SeedIdentity | None:
        return next((i for i in self.identities if i.kind == kind and i.full_name == full_name), None)


def _emu_arn(account_or_aws: str, tail: str) -> str:
    return f"arn:aws:iam::{EMULATOR_ACCOUNT if account_or_aws != 'aws' else 'aws'}:policy/{tail}"


def build_plan(graph: _Graph) -> SeedPlan:
    """What the code says the account holds, as documents the emulator can store. Anything not resolvable to a literal is
    left out and noted on the identity, so a later comparison reads `skip`, never `agree`."""
    plan = SeedPlan()
    for pol in graph.resources("aws_iam_policy"):
        name, path = access._literal(graph, pol, "name"), "/"  # pyright: ignore[reportPrivateUsage]
        if "path" in pol.attrs:
            path = access._literal(graph, pol, "path") or ""  # pyright: ignore[reportPrivateUsage]
        doc, why = _seed_doc(graph, pol, pol.attrs["policy"]) if "policy" in pol.attrs else (None, "no policy argument")
        named = bool(name and _NAME_RE.fullmatch(name) and _PATH_RE.fullmatch(path))
        key = _emu_arn(EMULATOR_ACCOUNT, path.lstrip("/") + (name or "")) if named else pol.id
        if named and doc:
            plan.policies[key] = (name or "", path, doc)
        else:
            plan.unseeded[key] = (f"policy {safe_inline(name if named else pol.id, 70)}", why or "name or path not literal")
    ag = access.cached_access_graph(graph)
    seen: dict[tuple[str, str], int] = {}
    for ident in ag.identities.values():
        if ident.kind not in ("role", "user") or ident.name is None or ident.path is None:
            continue
        path = "/" + ident.path
        if not _NAME_RE.fullmatch(ident.name) or not _PATH_RE.fullmatch(path):
            continue
        node = ident.node
        seed = SeedIdentity(ident.kind, ident.name, path, node=node.id)
        if ident.kind == "role" and "assume_role_policy" in node.attrs:
            seed.trust = _seed_doc(graph, node, node.attrs["assume_role_policy"])[0]
            # an unresolved trust policy gets a generic one at seed time: it does not change identity-policy decisions
        _seed_inline(graph, node, seed)
        _seed_attached(graph, ag, node, seed, plan)
        if ident.kind == "user":
            src = drift.SrcIdentity("user", ident.name, node.id, ident.path)
            drift._groups_for(graph, node, src)  # pyright: ignore[reportPrivateUsage]
            if src.groups or src.groups_unresolved:
                seed.notes.append("group policies are not seeded")
        seen[(ident.kind, seed.full_name)] = seen.get((ident.kind, seed.full_name), 0) + 1
        plan.identities.append(seed)
    for seed in plan.identities:
        if seen[(seed.kind, seed.full_name)] > 1:
            seed.notes.append("several resources share this name; the emulator has one account")
    return plan


def _seed_inline(graph: _Graph, node: Any, seed: SeedIdentity) -> None:
    for pol in graph.nodes:
        if pol.kind != "resource" or pol.type not in access._INLINE_TYPES:  # pyright: ignore[reportPrivateUsage]
            continue
        if node.id not in {p.id for p in graph.direct_principals(pol)}:
            continue
        # no `name` argument: Terraform generates one, and the name does not matter to what the policy grants
        name = access._literal(graph, pol, "name") if "name" in pol.attrs else f"tf-{pol.name}"  # pyright: ignore[reportPrivateUsage]
        doc, why = _seed_doc(graph, pol, pol.attrs["policy"]) if "policy" in pol.attrs else (None, "no policy argument")
        if name is None or not _NAME_RE.fullmatch(name) or doc is None:
            seed.notes.append(f"an inline policy is not resolved ({why})" if doc is None and why else "an inline policy is not resolved")
        else:
            seed.inline[name] = doc
    if node.type == "aws_iam_role" and "inline_policy" in node.attrs:
        raw = node.attrs["inline_policy"]
        for block in raw if isinstance(raw, list) else [raw]:
            name = block.get("name") if isinstance(block, dict) else None
            doc, why = _seed_doc(graph, node, block["policy"], block=True) if isinstance(block, dict) and "policy" in block else (None, "")
            if not isinstance(name, str) or not _NAME_RE.fullmatch(name) or doc is None:
                seed.notes.append(f"an inline_policy block is not resolved ({why})" if doc is None and why else "an inline_policy block is not resolved")
            else:
                seed.inline[name] = doc


def _seed_attached(graph: _Graph, ag: access.AccessGraph, node: Any, seed: SeedIdentity, plan: SeedPlan) -> None:
    src = drift.SrcIdentity(seed.kind, seed.name, node.id, seed.path)
    drift._attached_for(graph, ag, node, "", src)  # pyright: ignore[reportPrivateUsage]
    drift._boundary_for(graph, node, "", src)  # pyright: ignore[reportPrivateUsage]
    if src.attached_unresolved:
        seed.notes.append("an attached policy is not resolved")
    for item in sorted(src.attached):
        m = _ATTACHED_RE.fullmatch(item)
        arn = _emu_arn(m.group(1), m.group(2)) if m else ""
        if arn in plan.unseeded:
            seed.notes.append(f"attached {plan.unseeded[arn][0]} is not seeded: {plan.unseeded[arn][1]}")
        elif not m or not _ARN_RE.fullmatch(arn) or (m.group(1) != "aws" and arn not in plan.policies):
            seed.notes.append("an attached policy is not in the code")
        else:
            seed.attached.append(arn)
    if src.boundary_unresolved:
        seed.notes.append("permissions boundary not resolved")
    elif src.boundary:
        m = _ATTACHED_RE.fullmatch(src.boundary)
        arn = _emu_arn(m.group(1), m.group(2)) if m else ""
        if arn in plan.unseeded:
            seed.notes.append(f"permissions boundary {plan.unseeded[arn][0]} is not seeded: {plan.unseeded[arn][1]}")
        elif not m or not _ARN_RE.fullmatch(arn) or (m.group(1) != "aws" and arn not in plan.policies):
            seed.notes.append("permissions boundary not in the code")
        else:
            seed.boundary = arn


# ---- running aws ----

class Emu:
    def __init__(self, run: Runner) -> None:
        self.run = run
        # read-only answers that do not change while a case is seeded (AWS-managed documents, analyzer verdicts on
        # a fixed document); each costs a docker exec round trip, and the corpus asks the same ones many times
        self._managed: dict[str, str | None] = {}
        self._grants: dict[tuple[str, tuple[str, ...]], bool] = {}

    def call(self, *argv: str, check: bool = True) -> Any:
        rc, out, err = self.run(["aws", *argv, "--output", "json"])
        if rc != 0:
            if check:
                raise EmulatorError(f"aws {' '.join(argv[:2])} failed: {safe_inline(err.strip() or out.strip(), 300)}")
            return None
        try:
            return json.loads(out) if out.strip() else {}
        except ValueError as exc:
            raise EmulatorError(f"aws {' '.join(argv[:2])} printed non-JSON: {safe_inline(out, 120)}") from exc

    def require_emulator(self) -> None:
        who = self.call("sts", "get-caller-identity")
        if not isinstance(who, dict) or who.get("Account") != EMULATOR_ACCOUNT:  # pyright: ignore[reportUnknownMemberType]
            raise EmulatorError(f"caller account is not {EMULATOR_ACCOUNT}; refusing to seed")

    def seed(self, plan: SeedPlan) -> None:
        for name, path, doc in plan.policies.values():
            self.call("iam", "create-policy", "--policy-name", name, "--path", path, "--policy-document", doc)
        for s in plan.identities:
            if not s.complete and s.notes and any("share this name" in n for n in s.notes):
                continue
            extra = ["--permissions-boundary", s.boundary] if s.boundary else []
            if s.kind == "role":
                trust = s.trust or json.dumps({"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
                self.call("iam", "create-role", "--role-name", s.name, "--path", s.path, "--assume-role-policy-document", trust, *extra)
            else:
                self.call("iam", "create-user", "--user-name", s.name, "--path", s.path, *extra)
            for pname, doc in s.inline.items():
                self.call("iam", f"put-{s.kind}-policy", f"--{s.kind}-name", s.name, "--policy-name", pname, "--policy-document", doc)
            for arn in s.attached:
                self.call("iam", f"attach-{s.kind}-policy", f"--{s.kind}-name", s.name, "--policy-arn", arn)

    def unseed(self, plan: SeedPlan) -> None:
        """Remove exactly what `seed` wrote (no listing: the plan says what is there)."""
        for s in plan.identities:
            if any("share this name" in n for n in s.notes):
                continue
            for pname in s.inline:
                self.call("iam", f"delete-{s.kind}-policy", f"--{s.kind}-name", s.name, "--policy-name", pname)
            for arn in s.attached:
                self.call("iam", f"detach-{s.kind}-policy", f"--{s.kind}-name", s.name, "--policy-arn", arn)
            if s.boundary:
                self.call("iam", f"delete-{s.kind}-permissions-boundary", f"--{s.kind}-name", s.name)
            self.call("iam", f"delete-{s.kind}", f"--{s.kind}-name", s.name)
        for arn in plan.policies:
            self.call("iam", "delete-policy", "--policy-arn", arn)

    def cleanup(self) -> None:
        """Everything but the built-in user. Used between cases and after the run."""
        for kind, key, listing in (("role", "RoleName", "Roles"), ("user", "UserName", "Users")):
            for item in (self.call("iam", f"list-{kind}s") or {}).get(listing, []):
                name = item[key]
                if (kind == "user" and name == BUILTIN_USER) or str(item.get("Path", "")).startswith(BUILTIN_PATH):
                    continue
                for pname in (self.call("iam", f"list-{kind}-policies", f"--{kind}-name", name) or {}).get("PolicyNames", []):
                    self.call("iam", f"delete-{kind}-policy", f"--{kind}-name", name, "--policy-name", pname)
                for att in (self.call("iam", f"list-attached-{kind}-policies", f"--{kind}-name", name) or {}).get("AttachedPolicies", []):
                    self.call("iam", f"detach-{kind}-policy", f"--{kind}-name", name, "--policy-arn", att["PolicyArn"])
                self.call("iam", f"delete-{kind}-permissions-boundary", f"--{kind}-name", name, check=False)
                self.call("iam", f"delete-{kind}", f"--{kind}-name", name)
        for pol in (self.call("iam", "list-policies", "--scope", "Local") or {}).get("Policies", []):
            self.call("iam", "delete-policy", "--policy-arn", pol["Arn"])

    def simulate(self, arn: str, names: Sequence[str]) -> dict[str, str] | None:
        cmd = access.simulate_cmd(arn, list(names))
        if cmd is None:
            return None
        out = self.call(*cmd[1:])
        return {r["EvalActionName"]: r["EvalDecision"] for r in (out or {}).get("EvaluationResults", [])}

    def managed_doc(self, arn: str) -> str | None:
        """The default-version document of a managed policy as the emulator holds it. AWS-managed ones are cached;
        customer ones are re-seeded per case and always read again."""
        if not _ARN_RE.fullmatch(arn):
            return None
        if arn in self._managed:
            return self._managed[arn]
        text = self._read_managed(arn)
        if arn.startswith("arn:aws:iam::aws:"):
            self._managed[arn] = text
        return text

    def _read_managed(self, arn: str) -> str | None:
        meta = self.call("iam", "get-policy", "--policy-arn", arn, check=False)
        version = ((meta or {}).get("Policy") or {}).get("DefaultVersionId")
        if not isinstance(version, str) or not re.fullmatch(r"v[0-9]{1,4}", version):
            return None
        out = self.call("iam", "get-policy-version", "--policy-arn", arn, "--version-id", version, check=False)
        doc = ((out or {}).get("PolicyVersion") or {}).get("Document")
        return json.dumps(doc, sort_keys=True) if isinstance(doc, dict) else None

    def grants(self, doc: str, names: Sequence[str]) -> bool:
        """check-access-not-granted: True when the document grants any of the actions (the check FAILs)."""
        if not names or any(access._SIM_ACTION_RE.fullmatch(a) is None for a in names):  # pyright: ignore[reportPrivateUsage]
            raise EmulatorError("action names failed validation")
        key = (doc, tuple(names))
        if key in self._grants:
            return self._grants[key]
        out = self.call("accessanalyzer", "check-access-not-granted", "--policy-document", doc,
                        "--access", json.dumps([{"actions": list(names)}]), "--policy-type", "IDENTITY_POLICY")
        self._grants[key] = (out or {}).get("result") == "FAIL"
        return self._grants[key]


# ---- judging ----

def entry_split(names: Sequence[str]) -> tuple[list[str], list[str]]:
    """(all-of, any-of) for an ACC001 action list: the catalog entry that produced it (requires + actions, capped
    the same way the line was), else any-of."""
    for e in access.load_escalation():
        full = list(dict.fromkeys([*e.requires, *e.actions]))
        if full[:access._SIM_MAX_ACTIONS] == list(names):  # pyright: ignore[reportPrivateUsage]
            return list(e.requires), [a for a in names if a not in e.requires]
    return [], list(names)


def judge(confirmed: bool, required: Sequence[str], any_of: Sequence[str], decisions: dict[str, str]) -> tuple[str, str]:
    """(result, emulator summary). A possible finding never disagrees: it says infragraph could not decide, and the
    emulator's answer is reported beside it. A confirmed one needs every required action and at least one other."""
    ok = (all(decisions.get(a) == "allowed" for a in required)
          and (not any_of or any(decisions.get(a) == "allowed" for a in any_of)))
    held = sorted(a for a, d in decisions.items() if d == "allowed")
    summary = f"allowed {len(held)}/{len(decisions)}" + (f" ({held[0]}{'...' if len(held) > 1 else ''})" if held else "")
    if not confirmed:
        return INFO, f"{summary}; {WOULD_CONFIRM if ok else EMU_DENIED}"
    return (AGREE if ok else DISAGREE), summary


@dataclass(frozen=True)
class Row:
    case: str
    check: str
    rule: str
    subject: str
    infragraph: str
    emulator: str
    result: str


def _ident_of(argv: Sequence[str]) -> tuple[str, str] | None:
    m = _IDENT_ARN_RE.fullmatch(argv[argv.index("--policy-source-arn") + 1]) if "--policy-source-arn" in argv else None
    return (m.group(2), m.group(3)) if m else None


def _check_name(rule_id: str) -> str:
    """ACC002 rows test what the reachable role itself can do, not the workload-to-role hop (the emulator has no view of
    infragraph's trust and link reasoning), so the row says so."""
    return "role-caps" if rule_id == "ACC002" else "simulate"


def _label(f: Finding, who: tuple[str, str] | None) -> str:
    label = f"{f.rule_id} {safe_inline(f.anchor, 70)}"
    if f.rule_id != "ACC002":
        return label
    role = f"{who[0]}/{safe_inline(who[1], 60)}" if who else "an unnamed role"
    return f"{label}: capability of {role}, hop not tested"


def check_findings(case: str, findings: Sequence[Finding], plan: SeedPlan, emu: Emu) -> list[Row]:
    rows: list[Row] = []
    cache: dict[tuple[str, tuple[str, ...]], dict[str, str] | None] = {}
    for f in findings:
        if f.rule_id not in ("ACC001", "ACC002"):
            continue
        cmd = (f.access or {}).get("simulate_cmd")
        conf = f.confidence
        check = _check_name(f.rule_id)
        if not cmd:
            rows.append(Row(case, check, f.rule_id, _label(f, None), conf, "no simulate line (account or name not literal)", SKIP))
            continue
        who = _ident_of(cmd)
        label = _label(f, who)
        seed = plan.find(*who) if who else None
        names = cmd[cmd.index("--action-names") + 1:cmd.index("--resource-arns")]
        if seed is None or not seed.complete:
            why = "not seeded" if seed is None else "; ".join(seed.notes)
            rows.append(Row(case, check, f.rule_id, label, conf, why, SKIP))
            continue
        arn = f"arn:aws:iam::{EMULATOR_ACCOUNT}:{seed.kind}/{seed.full_name}"
        key = (arn, tuple(names))
        if key not in cache:
            cache[key] = emu.simulate(arn, names)
        decisions = cache[key]
        if decisions is None:
            rows.append(Row(case, check, f.rule_id, label, conf, "simulate line refused", SKIP))
            continue
        required, any_of = entry_split(names) if f.rule_id == "ACC001" else ([], list(names))
        result, summary = judge(conf == "confirmed", required, any_of, decisions)
        rows.append(Row(case, check, f.rule_id, label, conf, summary, result))
        if f.rule_id == "ACC001":
            rows.append(_analyzer_row(case, f, seed, names, emu, plan))
    return rows


def _analyzer_row(case: str, f: Finding, seed: SeedIdentity, names: Sequence[str], emu: Emu, plan: SeedPlan) -> Row:
    docs = [*seed.inline.values()]
    for arn in seed.attached:
        doc = plan.policies[arn][2] if arn in plan.policies else emu.managed_doc(arn)
        if doc:
            docs.append(doc)
    label = f"ACC001 {safe_inline(f.anchor, 70)}"
    if not docs:
        return Row(case, "analyzer", "ACC001", label, f.confidence, "no seeded identity policy to analyze", SKIP)
    grants = any(emu.grants(d, names) for d in docs)
    said = "grants" if grants else "no grant"
    if f.confidence != "confirmed":
        return Row(case, "analyzer", "ACC001", label, f.confidence, f"{said}; {WOULD_CONFIRM if grants else EMU_DENIED}", INFO)
    return Row(case, "analyzer", "ACC001", label, f.confidence, said, AGREE if grants else DISAGREE)


def check_no_finding(case: str, findings: Sequence[Finding], plan: SeedPlan, emu: Emu) -> list[Row]:
    """The deny side. Every seeded identity infragraph reports no ACC001 on (as anchor or as the role holding the
    grant) is simulated against the whole escalation catalog. The emulator must leave every entry incomplete; an
    entry it allows in full is an escalation infragraph missed, so the row is DISAGREE."""
    acc001 = [f for f in findings if f.rule_id == "ACC001"]
    flagged = {f.anchor for f in acc001}
    holders = {who for f in acc001 if (cmd := (f.access or {}).get("simulate_cmd")) and (who := _ident_of(cmd))}
    catalog = access.load_escalation()
    actions = list(dict.fromkeys(a for e in catalog for a in (*e.requires, *e.actions)))
    step = access._SIM_MAX_ACTIONS  # pyright: ignore[reportPrivateUsage]
    rows: list[Row] = []
    for seed in plan.identities:
        if seed.node in flagged or (seed.kind, seed.full_name) in holders:
            continue
        subject = f"{seed.kind} {safe_inline(seed.full_name, 70)}"
        if not seed.complete:
            rows.append(Row(case, "no-finding", "ACC001", subject, "no ACC001", "; ".join(seed.notes), SKIP))
            continue
        arn = f"arn:aws:iam::{EMULATOR_ACCOUNT}:{seed.kind}/{seed.full_name}"
        decisions: dict[str, str] = {}
        for i in range(0, len(actions), step):
            got = emu.simulate(arn, actions[i:i + step])
            if got is None:
                break
            decisions.update(got)
        if len(decisions) < len(actions):
            rows.append(Row(case, "no-finding", "ACC001", subject, "no ACC001", "simulate line refused or incomplete", SKIP))
            continue
        allowed = {a for a, d in decisions.items() if d == "allowed"}
        held = [e.id for e in catalog if set(e.requires) <= allowed and (not e.actions or allowed & set(e.actions))]
        if held:
            summary = f"allows {', '.join(held[:3])}{'...' if len(held) > 3 else ''}: infragraph missed it"
        else:
            summary = f"denied: no catalog entry complete ({len(allowed)}/{len(decisions)} actions allowed)"
        rows.append(Row(case, "no-finding", "ACC001", subject, "no ACC001", summary, DISAGREE if held else AGREE))
    return rows


# ---- drift ----

def check_drift(fixture: Path, plan: SeedPlan, emu: Emu, endpoint: str, ca: str) -> list[Row]:
    """Seed the fixture, then `drift --emulator`: every fixture identity must match, the emulator's own built-ins are the
    only live-only items; then add a live-only inline policy to a role and the run must stop saying match."""
    from infragraph_slicer.cli import main

    def run_drift() -> tuple[int, list[dict[str, Any]]]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = main(["drift", str(fixture), "--account", EMULATOR_ACCOUNT, "--emulator", "--emulator-endpoint", endpoint,
                       "--emulator-ca", ca, "--out", tempfile.mkdtemp(prefix="ig-emu-drift-"), "--json"])
        try:
            payload = json.loads(buf.getvalue())
        except ValueError:
            return rc, []
        drift_part = payload.get("drift", payload) if isinstance(payload, dict) else {}  # pyright: ignore[reportUnknownMemberType,reportUnknownVariableType]
        items = drift_part.get("items", []) if isinstance(drift_part, dict) else []  # pyright: ignore[reportUnknownMemberType,reportUnknownVariableType]
        return rc, [i for i in items if isinstance(i, dict)]  # pyright: ignore[reportUnknownVariableType]

    policy_names = {arn.removeprefix("arn:aws:iam::") for arn in plan.policies}
    mine = {(s.kind, s.name) for s in plan.identities} | {("policy", n) for n in policy_names}
    builtin_ok = lambda i: i.get("status") == "live-only" and (i.get("kind"), i.get("name")) not in mine  # noqa: E731
    rows: list[Row] = []
    emu.cleanup()
    emu.seed(plan)
    rc, items = run_drift()
    ours = [i for i in items if (i.get("kind"), i.get("name")) in mine]
    bad = [f"{i['kind']}:{i['name']}:{i['facet']}={i['status']}" for i in ours if i.get("status") != "match"]
    stray = [f"{i.get('kind')}:{i.get('name')}={i.get('status')}" for i in items if (i.get("kind"), i.get("name")) not in mine and not builtin_ok(i)]
    rows.append(Row("drift_fixture", "drift", "-", f"{len(ours)} fixture items", "all match",
                    f"exit {rc}; {len(ours) - len(bad)} match" + (f"; not match: {', '.join(bad[:4])}" if bad else "") + (f"; unexpected: {', '.join(stray[:4])}" if stray else ""),
                    AGREE if ours and not bad and not stray and rc in (0, 1) else DISAGREE))
    role = next((i for i in plan.identities if i.kind == "role"), None)
    if role is not None:
        emu.call("iam", "put-role-policy", "--role-name", role.name, "--policy-name", "ig-extra-live", "--policy-document",
                 json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}))
        rc, items = run_drift()
        hit = [i for i in items if (i.get("kind"), i.get("name")) == ("role", role.name) and i.get("status") != "match"]
        rows.append(Row("drift_fixture", "drift", "-", f"live-only inline policy on role {role.name}", "reported",
                        f"exit {rc}; " + (", ".join(f"{i['facet']}={i['status']}" for i in hit[:3]) or "nothing reported"), AGREE if hit and rc == 1 else DISAGREE))
    emu.cleanup()
    return rows


# ---- main ----

def render(rows: Sequence[Row]) -> str:
    head = ("case", "check", "subject", "infragraph", "emulator", "result")
    body = [(r.case, r.check, r.subject, r.infragraph, r.emulator, r.result) for r in rows]
    widths = [max(len(h), *(len(b[i]) for b in body)) if body else len(h) for i, h in enumerate(head)]
    line = lambda cells: "  ".join(c.ljust(widths[i]) for i, c in enumerate(cells)).rstrip()  # noqa: E731
    return "\n".join([line(head), line(["-" * w for w in widths]), *(line(b) for b in body)])


def summarize(rows: Sequence[Row]) -> str:
    """Each check is tallied on its own: a confirmed ACC001 gets a simulate row and an analyzer row on the same facts,
    so adding them up would count one finding twice. Possible findings are split by what the emulator answered."""
    parts: list[str] = []
    for check in ("simulate", "analyzer", "role-caps", "no-finding", "drift"):
        mine = [r for r in rows if r.check == check]
        if mine:
            parts.append(f"{check}: agree {sum(r.result == AGREE for r in mine)} DISAGREE {sum(r.result == DISAGREE for r in mine)}")
    possible = []
    for check in FINDING_CHECKS:
        mine = [r for r in rows if r.check == check and r.result == INFO]
        if mine:
            possible.append(f"{check} {sum(r.emulator.endswith(WOULD_CONFIRM) for r in mine)} would confirm / "
                            f"{sum(r.emulator.endswith(EMU_DENIED) for r in mine)} denied")
    if possible:
        parts.append("possible: " + ", ".join(possible))
    skips = [r for r in rows if r.result == SKIP]
    parts.append(f"skip {len(skips)} (confirmed {sum(r.infragraph == 'confirmed' for r in skips)})")
    return " | ".join(parts)


def make_runner(emulator: drift_live.Emulator) -> Runner:
    env = drift_live.scrubbed_env(emulator=emulator)

    def run(argv: Sequence[str]) -> tuple[int, str, str]:
        done = subprocess.run(list(argv), env=env, capture_output=True, text=True, timeout=120, check=False)
        return done.returncode, done.stdout, done.stderr

    return run


def run_all(corpora: Sequence[Path], fixture: Path | None, emu: Emu, endpoint: str, ca: str) -> list[Row]:
    emu.require_emulator()
    emu.cleanup()
    rows: list[Row] = []
    try:
        for case in [c for corpus in corpora for c in case_dirs(corpus)]:
            if (case / "base").exists():
                rows.append(Row(case.name, "case", "-", "-", "-", "not compared: delta case (two trees, no single account state)", SKIP))
                continue
            with tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "g.db"
                sync_root(_tree_root(case), db)
                conn = store.connect(db)
                try:
                    findings = [f for f in evaluate(conn).findings if f.rule_id in ("ACC001", "ACC002")]
                    plan = build_plan(_Graph(conn, set()))
                finally:
                    conn.close()
            if not findings and not plan.identities:
                rows.append(Row(case.name, "case", "-", "-", "-", "not compared: nothing to compare (no ACC001/ACC002, no identity)", SKIP))
                continue
            rows.extend(Row(case.name, "seed", "-", subject, "-", f"not seeded: {why}", SKIP) for subject, why in plan.unseeded.values())
            emu.seed(plan)
            try:
                rows.extend(check_findings(case.name, findings, plan, emu))
                rows.extend(check_no_finding(case.name, findings, plan, emu))
            finally:
                emu.unseed(plan)
        if fixture is not None:
            db_dir = tempfile.mkdtemp(prefix="ig-emu-fixture-")
            db = Path(db_dir) / "g.db"
            sync_root(fixture, db)
            conn = store.connect(db)
            try:
                plan = build_plan(_Graph(conn, set()))
            finally:
                conn.close()
            rows.extend(check_drift(fixture, plan, emu, endpoint, ca))
    finally:
        emu.cleanup()
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="emulator_smoke", description="infragraph versus the AWS Emulator (see docs/emulator.md)")
    ap.add_argument("--corpus", type=Path, action="append", default=None,
                    help="case directory (repeatable; default tests/incidents and tests/emulator/cases)")
    ap.add_argument("--fixture", type=Path, default=Path("tests/emulator/drift_fixture"))
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--ca", required=True)
    args = ap.parse_args(argv)
    try:
        emulator = drift_live.emulator_config(args.endpoint, args.ca)
        emu = Emu(make_runner(emulator))
        corpora = args.corpus or [Path("tests/incidents"), Path("tests/emulator/cases")]
        rows = run_all(corpora, args.fixture, emu, args.endpoint, args.ca)
    except (EmulatorError, drift_live.DriftRunError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"emulator smoke: {safe_inline(exc, 400)}", file=sys.stderr)
        return 2
    print(render(rows))
    print(summarize(rows))
    if any(r.result == DISAGREE for r in rows):
        return 1
    # a run that compared no finding, or could not compare a confirmed one, is incomplete: never report it as a pass
    lost = [r for r in rows if r.result == SKIP and r.infragraph == "confirmed"]
    compared = any(r.result == AGREE and r.check in FINDING_CHECKS for r in rows)
    if not compared or lost:
        why = "no finding was compared" if not compared else f"{len(lost)} confirmed finding(s) could not be compared"
        print(f"emulator smoke: incomplete run, {why}; this is not a pass", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    raise SystemExit(main())
