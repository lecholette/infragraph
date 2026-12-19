"""Typed models for a live IAM snapshot (`aws iam get-account-authorization-details`), parsed once at the boundary."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from .iam import Statement, parse_policy

ACCOUNT_RE = re.compile(r"^\d{12}$")
_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}|aws):(.+)$")
_LIST_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")


class SnapshotError(Exception):
    """The snapshot is not a usable IAM authorization-details document."""


@dataclass(frozen=True)
class LivePolicyDoc:
    name: str
    statements: tuple[Statement, ...]
    parsed: bool  # False when the text could not be read: the document is unresolved, not empty
    raw: Any = field(default=None, compare=False, hash=False, repr=False)  # the decoded document, for the overlay


_AWS_MANAGED_RE = re.compile(r"arn:aws[a-z-]*:iam::aws:policy/[\w+=,.@/-]+", re.ASCII)


def is_aws_managed_arn(arn: str) -> bool:
    """Strict: the ARN's account field is exactly `aws` and its resource is a policy. Nothing else is AWS-managed."""
    return _AWS_MANAGED_RE.fullmatch(arn) is not None


@dataclass(frozen=True)
class Attached:
    arn: str
    name: str

    @property
    def aws_managed(self) -> bool:
        return is_aws_managed_arn(self.arn)


@dataclass(frozen=True)
class LiveIdentity:
    kind: str  # role | user | group
    name: str
    path: str
    arn: str
    trust: LivePolicyDoc | None  # roles only
    inline: tuple[LivePolicyDoc, ...]
    attached: tuple[Attached, ...]
    boundary: str | None
    groups: tuple[str, ...] = ()  # users only


@dataclass(frozen=True)
class LiveManagedPolicy:
    arn: str
    name: str
    path: str
    document: LivePolicyDoc | None  # default version; None when there is not exactly one


@dataclass(frozen=True)
class LiveSnapshot:
    account: str
    roles: tuple[LiveIdentity, ...]
    users: tuple[LiveIdentity, ...]
    groups: tuple[LiveIdentity, ...]
    policies: tuple[LiveManagedPolicy, ...]  # customer-managed and AWS-managed documents


def _require_str(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise SnapshotError(f"{where}: missing or invalid {key}")
    return value


def _entries(raw: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = raw.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise SnapshotError(f"{key} must be a list")
    for item in value:
        if not isinstance(item, dict):
            raise SnapshotError(f"{key} must contain objects")
    return value


def _sub_list(entry: dict[str, Any], key: str, where: str) -> list[dict[str, Any]]:
    value = entry.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(i, dict) for i in value):
        raise SnapshotError(f"{where}: {key} must be a list of objects")
    return value


def _decode_document(value: Any) -> Any:
    """URL-decode a string document (the API returns them encoded) and parse it; raise ValueError when unreadable."""
    if isinstance(value, str):
        try:
            return json.loads(urllib.parse.unquote(value))
        except RecursionError:  # a document nested past the parser's limit is unreadable, not a crash
            raise ValueError("document nested too deeply") from None
    if isinstance(value, (dict, list)):
        return value
    raise ValueError("unsupported document type")


def _statement_count(raw: Any) -> int:
    return len(raw) if isinstance(raw, list) else 1 if raw else 0


def _doc(name: str, value: Any, account: str) -> LivePolicyDoc:
    try:
        decoded = _decode_document(value)
    except (ValueError, TypeError):
        return LivePolicyDoc(name, (), False)
    try:
        statements = tuple(parse_policy(decoded, {"file": f"live:{account}", "line": 1}))
    except RecursionError:
        return LivePolicyDoc(name, (), False)
    if isinstance(decoded, dict) and "Statement" in decoded and len(statements) != _statement_count(decoded["Statement"]):
        return LivePolicyDoc(name, (), False)  # a statement was dropped by the parser: the document is not fully read
    return LivePolicyDoc(name, statements, True, decoded)


def _arn_account(arn: str, where: str) -> str:
    match = _ARN_RE.match(arn)
    if not match:
        raise SnapshotError(f"{where}: Arn is not an IAM ARN with a 12-digit account")
    return match.group(1)


def _attached(entry: dict[str, Any], where: str) -> tuple[Attached, ...]:
    out = []
    for item in _sub_list(entry, "AttachedManagedPolicies", where):
        arn = _require_str(item, "PolicyArn", where)
        out.append(Attached(arn, str(item.get("PolicyName", ""))))
    return tuple(out)


def _identity(kind: str, entry: dict[str, Any], accounts: set[str]) -> LiveIdentity:
    name_key, inline_key = {
        "role": ("RoleName", "RolePolicyList"),
        "user": ("UserName", "UserPolicyList"),
        "group": ("GroupName", "GroupPolicyList"),
    }[kind]
    name = _require_str(entry, name_key, kind)
    where = f"{kind} {name!r}"
    arn = _require_str(entry, "Arn", where)
    accounts.add(_arn_account(arn, where))
    account = arn.split(":")[4]
    inline = tuple(
        _doc(_require_str(item, "PolicyName", where), item.get("PolicyDocument"), account)
        for item in _sub_list(entry, inline_key, where)
    )
    trust = None
    if kind == "role":
        trust = _doc("trust", entry.get("AssumeRolePolicyDocument"), account)
    boundary = None
    pb = entry.get("PermissionsBoundary")
    if pb is not None:
        if not isinstance(pb, dict):
            raise SnapshotError(f"{where}: PermissionsBoundary must be an object")
        boundary = _require_str(pb, "PermissionsBoundaryArn", where)
    groups: tuple[str, ...] = ()
    if kind == "user":
        raw_groups = entry.get("GroupList") or []
        if not isinstance(raw_groups, list) or not all(isinstance(g, str) for g in raw_groups):
            raise SnapshotError(f"{where}: GroupList must be a list of names")
        groups = tuple(raw_groups)
    path = entry.get("Path")
    return LiveIdentity(
        kind, name, path if isinstance(path, str) and path else "/", arn, trust, inline, _attached(entry, where),
        boundary, groups,
    )


def _policy(entry: dict[str, Any], accounts: set[str]) -> LiveManagedPolicy | None:
    arn = _require_str(entry, "Arn", "policy")
    owner = _arn_account(arn, "policy")
    if owner != "aws":
        accounts.add(owner)
    name = _require_str(entry, "PolicyName", "policy")
    versions = _sub_list(entry, "PolicyVersionList", f"policy {name!r}")
    defaults = [v for v in versions if v.get("IsDefaultVersion") is True]
    document = _doc(name, defaults[0].get("Document"), owner) if len(defaults) == 1 else None
    path = entry.get("Path")
    return LiveManagedPolicy(arn, name, path if isinstance(path, str) and path else "/", document)


def parse_snapshot(raw: Any, account: str | None = None) -> LiveSnapshot:
    """Validate and parse raw IAM JSON. `account` (if given) must equal the account the ARNs name."""
    if not isinstance(raw, dict):
        raise SnapshotError("snapshot must be a JSON object")
    missing = [key for key in _LIST_KEYS if key not in raw]
    if missing:  # real aws output always carries all four; a missing one would read as an empty account
        raise SnapshotError(f"not a complete IAM authorization-details document (missing {', '.join(missing)})")
    accounts: set[str] = set()
    roles = tuple(_identity("role", e, accounts) for e in _entries(raw, "RoleDetailList"))
    users = tuple(_identity("user", e, accounts) for e in _entries(raw, "UserDetailList"))
    groups = tuple(_identity("group", e, accounts) for e in _entries(raw, "GroupDetailList"))
    policies = tuple(p for p in (_policy(e, accounts) for e in _entries(raw, "Policies")) if p is not None)
    accounts.discard("aws")
    if len(accounts) > 1:
        raise SnapshotError(f"snapshot names more than one account: {', '.join(sorted(accounts))}")
    found = next(iter(accounts), None)
    if account is not None:
        if not ACCOUNT_RE.match(account):
            raise SnapshotError("account must be 12 digits")
        if found is not None and found != account:
            raise SnapshotError(f"snapshot is for account {found}, not {account}")
        found = account
    if found is None:
        raise SnapshotError("cannot tell which account the snapshot is for (no ARNs); pass the account")
    return LiveSnapshot(found, roles, users, groups, policies)
