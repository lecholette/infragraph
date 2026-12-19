"""Render a live IAM snapshot as the nodes the Terraform extractor would have produced, so ACC001/ACC002 run on it unchanged.

The overlay is a copy of the source database with every IAM node the source places in the account removed and the
live ones inserted. A live identity that matches a source identity reuses its node id (workloads that reference the
role keep resolving); the rest get ids under LIVE_SCOPE. Only live attributes are written, never source ones.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable, Mapping

from .live_model import LiveIdentity, LivePolicyDoc, LiveSnapshot, is_aws_managed_arn

LIVE_SCOPE = "module.live_drift"
_KINDS = ("role", "user", "group")
_UNREADABLE = "${var.live_policy_document_unreadable}"  # no such variable: the grant stays unresolved, never empty


def _safe(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", text)


def _region(arn: str) -> str:
    if arn.startswith("arn:aws-cn:"):
        return "cn-north-1"
    if arn.startswith("arn:aws-us-gov:"):
        return "us-gov-west-1"
    return "us-east-1"


def _policy_text(doc: LivePolicyDoc | None) -> str:
    if doc is None or not doc.parsed or doc.raw is None:
        return _UNREADABLE
    # live `${aws:username}` is IAM policy-variable text, not Terraform interpolation: escape it so it stays literal
    return json.dumps(doc.raw, sort_keys=True).replace("${", "$${").replace("%{", "%%{")


class _Writer:
    def __init__(self, conn: sqlite3.Connection, account: str) -> None:
        self.conn = conn
        self.file = f"live:{account}"
        self.used: set[str] = set(r[0] for r in conn.execute("SELECT id FROM nodes"))
        self.line = 0

    def unique(self, base: str) -> str:
        candidate, n = base, 1
        while candidate in self.used:
            n += 1
            candidate = f"{base}_{n}"
        self.used.add(candidate)
        return candidate

    def add(self, node_id: str, kind: str, type_: str, name: str, attrs: dict[str, object], module_path: str = LIVE_SCOPE) -> None:
        self.line += 1
        self.conn.execute(
            "INSERT INTO nodes(id, kind, type, name, module_path, file, start_line, end_line, attrs_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (node_id, kind, type_, name, module_path, self.file, self.line, self.line, json.dumps(attrs, sort_keys=True)),
        )


def build_overlay(
    source: sqlite3.Connection,
    snapshot: LiveSnapshot,
    removed: Iterable[str],
    reuse: Mapping[tuple[str, str], str],
) -> sqlite3.Connection:
    """`removed`: source node ids to drop (the account's IAM nodes). `reuse`: (kind, name) -> source node id to keep."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    source.backup(conn)
    gone = list(removed)
    for start in range(0, len(gone), 500):
        chunk = gone[start:start + 500]
        marks = ",".join("?" for _ in chunk)
        conn.execute(f"DELETE FROM nodes WHERE id IN ({marks})", chunk)
        conn.execute(f"DELETE FROM edges WHERE src IN ({marks}) OR dst IN ({marks})", chunk + chunk)
    w = _Writer(conn, snapshot.account)
    sample = (snapshot.roles + snapshot.users + snapshot.groups)
    arn0 = sample[0].arn if sample else f"arn:aws:iam::{snapshot.account}:"
    w.add(w.unique(f"{LIVE_SCOPE}.provider.aws"), "provider", "aws", "aws",
          {"allowed_account_ids": [snapshot.account], "region": _region(arn0)})
    policy_ids: dict[str, str] = {}
    for pol in snapshot.policies:
        pid = w.unique(f"{LIVE_SCOPE}.aws_iam_policy.{_safe(pol.name)}")
        attrs: dict[str, object] = {"name": pol.name, "path": pol.path, "policy": _policy_text(pol.document)}
        if is_aws_managed_arn(pol.arn):
            attrs["arn"] = pol.arn  # attachments keep the literal ARN; access matches this node by it
        else:
            policy_ids[pol.arn] = pid
        w.add(pid, "resource", "aws_iam_policy", pol.name, attrs)
    for kind, idents in (("role", snapshot.roles), ("user", snapshot.users), ("group", snapshot.groups)):
        for ident in idents:
            _identity(w, kind, ident, reuse, policy_ids)
    for user in snapshot.users:
        if user.groups:
            w.add(w.unique(f"{LIVE_SCOPE}.aws_iam_user_group_membership.{_safe(user.name)}"), "resource",
                  "aws_iam_user_group_membership", user.name, {"user": user.name, "groups": list(user.groups)})
    conn.commit()
    return conn


def _identity(w: _Writer, kind: str, ident: LiveIdentity, reuse: Mapping[tuple[str, str], str], policy_ids: dict[str, str]) -> None:
    nid = reuse.get((kind, ident.name)) or w.unique(f"{LIVE_SCOPE}.aws_iam_{kind}.{_safe(ident.name)}")
    attrs: dict[str, object] = {"name": ident.name, "path": ident.path}
    if kind == "role":
        attrs["assume_role_policy"] = _policy_text(ident.trust)
    if ident.boundary:
        attrs["permissions_boundary"] = ident.boundary
    w.add(nid, "resource", f"aws_iam_{kind}", ident.name, attrs)
    for doc in ident.inline:
        w.add(w.unique(f"{LIVE_SCOPE}.aws_iam_{kind}_policy.{_safe(ident.name)}__{_safe(doc.name)}"), "resource",
              f"aws_iam_{kind}_policy", doc.name, {"name": doc.name, "policy": _policy_text(doc), kind: ident.name})
    for att in ident.attached:
        target = f"${{aws_iam_policy.{policy_ids[att.arn].rsplit('.', 1)[1]}.arn}}" if att.arn in policy_ids else att.arn
        w.add(w.unique(f"{LIVE_SCOPE}.aws_iam_{kind}_policy_attachment.{_safe(ident.name)}__{_safe(att.name or att.arn)}"),
              "resource", f"aws_iam_{kind}_policy_attachment", att.name or att.arn, {kind: ident.name, "policy_arn": target})
