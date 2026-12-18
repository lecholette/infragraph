"""Privilege-escalation data foundations: entry table, statement matcher and
the built-in AWS managed policy table.

Pure data and pure functions; nothing here touches findings yet. Unresolved
never becomes safe: any unknown flag on a statement yields POSSIBLE.
"""
from __future__ import annotations

import enum
import json
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from . import iam
from .safe_text import safe_inline
from .verdict import _unresolved

AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"
_RULES_PKG = "infragraph_slicer.rules"
AWS_MANAGED_PATH = Path(str(resources.files(_RULES_PKG).joinpath("aws_managed.json")))
ESCALATION_PATH = Path(str(resources.files(_RULES_PKG).joinpath("escalation.json")))


class SchemaError(ValueError):
    pass


class Level(enum.IntEnum):
    NONE = 0
    POSSIBLE = 1
    CERTAIN = 2


@dataclass(frozen=True)
class EscalationEntry:
    id: str
    title: str
    actions: tuple[str, ...]
    requires: tuple[str, ...] = ()


@dataclass(frozen=True)
class Match:
    level: Level
    matched_actions: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    condition: str = ""


@dataclass(frozen=True)
class PolicyResolution:
    statements: tuple[iam.Statement, ...]
    read_only_class: bool = False
    gap: str = ""


# ---- loader ----

def _str_list(value: Any, where: str, *, required: bool) -> tuple[str, ...]:
    if value is None:
        if required:
            raise SchemaError(f"{where}: missing")
        return ()
    if (not isinstance(value, list) or (required and not value)
            or not all(isinstance(v, str) and v.strip() for v in value)):
        raise SchemaError(f"{where}: must be a non-empty list of non-empty strings")
    return tuple(v.strip() for v in value)


def _check_keys(obj: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise SchemaError(f"{where}: must be an object")
    extra = set(obj) - allowed
    if extra:
        raise SchemaError(f"{where}: unknown keys {sorted(extra)}")
    return obj


def load_escalation(path: Path | None = None) -> tuple[EscalationEntry, ...]:
    text = (path or ESCALATION_PATH).read_text(encoding="utf-8")
    doc = _check_keys(json.loads(text), {"entries"}, "escalation")
    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise SchemaError("escalation: entries must be a list")
    out: list[EscalationEntry] = []
    seen: set[str] = set()
    for i, raw in enumerate(raw_entries):
        where = f"entries[{i}]"
        e = _check_keys(raw, {"id", "title", "actions", "requires"}, where)
        eid, title = e.get("id"), e.get("title")
        if not isinstance(eid, str) or not eid.strip():
            raise SchemaError(f"{where}: id missing")
        if not isinstance(title, str) or not title.strip():
            raise SchemaError(f"{where}: title missing")
        if eid in seen:
            raise SchemaError(f"{where}: duplicate id {eid}")
        seen.add(eid)
        out.append(EscalationEntry(
            eid, title, _str_list(e.get("actions"), f"{where}.actions", required=True),
            _str_list(e.get("requires"), f"{where}.requires", required=False),
        ))
    return tuple(out)


# ---- matcher ----

def _action_cover(statement: iam.Statement, action: str) -> Level:
    """Does this statement's action scope cover `action`? Uses the same IAM
    wildcard matcher as exposure._trust_allows_assume (lazy import: exposure
    will hook this module)."""
    from .exposure import _action_pattern_matches

    if statement.actions_unknown:
        return Level.POSSIBLE
    if any(_action_pattern_matches(p, action) for p in statement.actions):
        return Level.CERTAIN
    if statement.not_actions or statement.not_actions_unknown:
        if any(_action_pattern_matches(p, action) for p in statement.not_actions):
            return Level.NONE
        return Level.POSSIBLE if statement.not_actions_unknown else Level.CERTAIN
    return Level.NONE


def statement_covers_action(statement: iam.Statement, action: str) -> Level:
    """Action coverage of an Allow statement (for cross-statement composition)."""
    if _effect_level(statement) is Level.NONE:
        return Level.NONE
    return _action_cover(statement, action)


def _effect_level(statement: iam.Statement) -> Level:
    if statement.effect_unknown:
        return Level.POSSIBLE
    return Level.CERTAIN if statement.effect.strip().lower() == "allow" else Level.NONE


def _resource_level(statement: iam.Statement) -> tuple[Level, str]:
    if statement.resources_unknown or statement.not_resources_unknown:
        return Level.POSSIBLE, "resource unresolved"
    if statement.not_resources:
        return Level.POSSIBLE, "NotResource present"
    if any(r.strip() == "*" for r in statement.resources):
        return Level.CERTAIN, ""
    return Level.POSSIBLE, "resource scoped or empty"


def explain(entry: EscalationEntry, statement: iam.Statement) -> Match:
    eff = _effect_level(statement)
    if eff is Level.NONE:
        return Match(Level.NONE)
    reasons: list[str] = []
    level = Level.CERTAIN
    for req in entry.requires:
        c = _action_cover(statement, req)
        if c is Level.NONE:
            level = Level.NONE
            break
        level = min(level, c)
    matched: list[str] = []
    best = Level.NONE
    if level is not Level.NONE:
        for action in entry.actions:
            c = _action_cover(statement, action)
            if c is not Level.NONE:
                matched.append(action)
                best = max(best, c)
        level = min(level, best) if best is not Level.NONE else Level.NONE
    if level is not Level.NONE:
        res, why = _resource_level(statement)
        level = min(level, res)
        if why:
            reasons.append(why)
    if _unresolved(statement):
        level = Level.POSSIBLE
        reasons.append("statement has unresolved parts")
    elif eff is Level.POSSIBLE and level is not Level.NONE:
        level = Level.POSSIBLE
    condition = ""
    if statement.conditions and level is not Level.NONE:
        level = min(level, Level.POSSIBLE)
        condition = safe_inline(json.dumps(statement.conditions, sort_keys=True, default=str), 300)
        reasons.append("conditioned")
    if level is Level.NONE:
        return Match(Level.NONE)
    return Match(level, tuple(matched), tuple(reasons), condition)


def matches(entry: EscalationEntry, statement: iam.Statement) -> Level:
    return explain(entry, statement).level


# ---- AWS managed policies ----

def _managed_statement(arn: str, raw: dict[str, Any]) -> iam.Statement:
    return iam.Statement(
        effect=raw.get("effect", "Allow"), actions=list(raw.get("actions", [])),
        not_actions=list(raw.get("not_actions", [])), resources=list(raw.get("resources", [])),
        principals=[], conditions={}, file=f"aws-managed:{arn}", line=0,
    )


def _managed_table() -> dict[str, Any]:
    doc = _check_keys(json.loads(AWS_MANAGED_PATH.read_text(encoding="utf-8")),
                      {"_comment", "policies"}, "aws_managed")
    policies = doc.get("policies")
    if not isinstance(policies, dict):
        raise SchemaError("aws_managed: policies must be an object")
    return policies


def _unresolved_policy(arn: str, gap: str) -> PolicyResolution:
    stmt = iam.Statement(
        effect="Allow", actions=[], not_actions=[], resources=[], principals=[],
        conditions={}, file=f"managed-policy:{arn}", line=0,
        actions_unknown=True, possible=True, unresolved_reason=gap,
    )
    return PolicyResolution((stmt,), False, gap)


def policy_statements_for_arn(arn: str) -> PolicyResolution:
    if not arn.startswith(AWS_MANAGED_PREFIX):
        return _unresolved_policy(arn, "policy ARN is not an AWS managed policy; contents not resolved")
    entry = _managed_table().get(arn)
    if entry is None:
        return _unresolved_policy(arn, "AWS managed policy not in the built-in table")
    entry = _check_keys(entry, {"statements", "read_only_class", "comment"}, arn)
    if entry.get("read_only_class") is True:
        return PolicyResolution((), True, "")
    stmts = tuple(
        _managed_statement(arn, _check_keys(s, {"effect", "actions", "not_actions", "resources"}, arn))
        for s in entry.get("statements", [])
    )
    return PolicyResolution(stmts, False, "")
