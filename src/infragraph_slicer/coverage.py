"""`coverage`: what the graph could not resolve, by stack and by root cause, and the one action that fixes most.

Reads the snapshot only (no file, no network, no AWS). Every diagnostic lands in exactly one cause, so the cause
counts always add up to the diagnostic total; a code this module has never seen is `other`, never dropped."""

from __future__ import annotations

import fnmatch
import re
import shlex
import sqlite3
from collections import Counter
from typing import Any

from infragraph_slicer import access, deploy, iam, progress, store, terragrunt, tg_source, values
from infragraph_slicer.query import Entity, _computed_by, _flatten, _raw_text, _strip_expr, entities_of  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.exposure import _Graph  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.refs import extract_refs
from infragraph_slicer.safe_text import safe_inline, safe_json_dumps
from infragraph_slicer.store import NodeRecord

NO_STACK = ""  # bucket for nodes that live outside every Terragrunt stack
EXAMPLES = 3
POLICY_TEXT_LIMIT = 1200

CAUSES: dict[str, str] = {
    "unmapped_remote_module": "remote module source not mapped to a local checkout",
    "missing_ref": "reference, include, dependency or value that does not exist or has no value",
    "dependency_output": "dependency output not computable from the files",
    "helper_function": "get_env / run_cmd / sops_decrypt_file / aws_* helper (never executed)",
    "unsupported_function": "unsupported function, expression, block or override",
    "data_source": "value known only after a data source is read",
    "computed_after_apply": "value computed by another resource at apply time",
    "generate_file": "generate block (contents not evaluated)",
    "parse_error": "file or policy that did not parse",
    "budget_cut": "evaluation, file-size or sync budget exceeded",
    "redacted": "value withheld by the sensitivity closure",
    "outside_boundary": "read outside the sync boundary or of an unreadable file",
    "other": "not classified",
    "access_trust_unresolved": "who can assume a role is not resolved (trust policy)",
    "access_permission_unresolved": "what an identity may do is not resolved (attached policies)",
    "access_managed_policy_unknown": "an attached managed or customer policy whose document is unknown",
    "access_arn_unresolved": "an ARN or reference that does not name one identity",
    "access_resource_policy_unresolved": "a bucket or key policy that is not resolved",
    "access_account_unresolved": "which account an identity's stack deploys to is not established",
    "access_workload_role_unresolved": "which role a workload runs as is not resolved",
    "access_service_account_unresolved": "which Kubernetes service account assumes an IRSA role (not in the Terraform)",
}

_HELPERS = frozenset({
    "get_env", "run_cmd", "sops_decrypt_file", "get_aws_account_id", "get_aws_caller_identity_arn",
    "get_aws_caller_identity_user_id", "get_platform", "get_terragrunt_dir", "get_working_dir",
})
_FUNC_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\(")
_GETENV_RE = re.compile(r"get_env\(([^)]*)\)")


def _is_helper(name: str) -> bool:
    return name in _HELPERS or name.startswith("aws_") or name.startswith("get_aws_") or name.startswith("sops_")


_STRING_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_HANDLED = frozenset({"coalesce", "coalescelist", "lookup", "try", "tg_unresolved", "can", "file", "templatefile"})


def unsupported_call(raw: Any) -> str:
    """First function in an expression the value resolver has no implementation of ("" when none)."""
    text = raw if isinstance(raw, str) else str(raw)
    for name in _FUNC_RE.findall(_STRING_RE.sub('""', text)):
        if name.lower() not in values.FUNCTIONS and name.lower() not in _HANDLED and not _is_helper(name):
            return name
    return ""


def classify_reason(reason: str, by: str = "") -> tuple[str, str]:
    """(cause, detail) for an UNRESOLVED reason text; `by` names the data source or resource that computes it."""
    low = reason.lower()
    if low.startswith("known after apply") or by:
        src = by or reason
        return ("data_source" if re.search(r"(^|[ .])data\.", src) else "computed_after_apply"), by
    match = _GETENV_RE.search(reason)
    if match:
        return "helper_function", f"get_env({match.group(1).strip()})"
    for name in _FUNC_RE.findall(reason):
        if _is_helper(name):
            return "helper_function", f"{name}()"
    if "dependency" in low or "unknown output" in low:
        return "dependency_output", ""
    if "redacted" in low or "sensitive" in low:
        return "redacted", ""
    if "budget" in low or "depth limit" in low or "too large" in low:
        return "budget_cut", ""
    if "outside the sync boundary" in low or "outside the" in low:
        return "outside_boundary", ""
    if "unsupported" in low or "not evaluated" in low or "environment-dependent" in low:
        return "unsupported_function", ""
    if any(w in low for w in ("not found", "not available", "found nothing", "unknown value", "unknown local", "unknown key", "no value", "unknown module")):
        return "missing_ref", ""
    return "other", ""


def _source_of(message: str) -> tuple[str, str]:
    """(repository as host/path, ref) of a REMOTE_MODULE message; ("", "") when the source cannot be read."""
    text = message.split("remote module source not fetched:", 1)[-1].strip()
    parts = tg_source.safe_source(text)
    if parts is None or parts.kind not in ("git", "remote", "tfr"):
        return "", ""
    return parts.identity(), parts.ref or ""


class Cause:
    """One classified diagnostic: its cause, a finer detail, and the action (a flag or edit) that would remove it."""

    __slots__ = ("cause", "detail", "action_key", "action")

    def __init__(self, cause: str, detail: str = "", action_key: str = "", action: str = "") -> None:
        self.cause, self.detail, self.action_key, self.action = cause, detail, action_key, action


def classify_diagnostic(code: str, message: str) -> Cause:
    if code == "REMOTE_MODULE":
        repo, ref = _source_of(message)
        if not repo:
            return Cause("unmapped_remote_module", "unreadable source")
        at = f"{repo}@{ref}" if ref else repo
        return Cause(
            "unmapped_remote_module", f"{repo} ref {ref or '(none)'}", f"map:{at}",
            f"map repo {repo} ref {ref or '(none)'}: --module-source {at}=<local checkout>",
        )
    if code == "TG_UNEVALUATED_FUNCTION":
        match = _GETENV_RE.search(message)
        if match:
            name = match.group(1).strip()
            return Cause("helper_function", f"get_env({name})", f"env:{name}", f"pass --tg-env {name}=VALUE (get_env({name}))")
        names = [n for n in _FUNC_RE.findall(message) if n not in ("terraform",)]
        first = names[0] if names else "function"
        if _is_helper(first):
            return Cause("helper_function", f"{first}()")
        return Cause("unsupported_function", f"{first}()")
    if code in ("TG_SOURCE_UNRESOLVED", "TG_INPUTS_UNRESOLVED", "TG_DEPENDENCY_UNRESOLVED"):
        cause, detail = classify_reason(message)
        if cause == "helper_function" and detail.startswith("get_env("):
            name = detail[len("get_env("):-1]
            return Cause(cause, detail, f"env:{name}", f"pass --tg-env {name}=VALUE ({detail})")
        if cause == "other":
            cause = "dependency_output" if code == "TG_DEPENDENCY_UNRESOLVED" else "missing_ref"
        return Cause(cause, detail or code)
    if code in ("TG_INCLUDE_NOT_FOUND", "TG_READ_NOT_FOUND"):
        match = re.search(r"(find_in_parent_folders|read_terragrunt_config)\(([^)]*)\)", message)
        what = f"{match.group(1)}({match.group(2)})" if match else code
        return Cause("missing_ref", what, f"file:{what}", f"create the file {what} looks for, or fix the path")
    simple = {
        "UNRESOLVED_REF": "missing_ref", "MODULE_NOT_FOUND": "missing_ref", "TG_DEPENDENCY_MISSING": "missing_ref",
        "DYNAMIC_REF": "unsupported_function", "TG_UNSUPPORTED": "unsupported_function", "TG_UNSUPPORTED_OVERRIDE": "unsupported_function",
        "TG_NO_SOURCE": "missing_ref",
        "TG_GENERATE": "generate_file",
        "TG_PARSE_ERROR": "parse_error", "PARSE_ERROR": "parse_error", "TFVARS_PARSE_ERROR": "parse_error",
        "CLI_PARSE_ERROR": "parse_error", "POLICY_UNPARSED": "parse_error",
        "TG_BUDGET": "budget_cut", "SYNC_BUDGET_EXCEEDED": "budget_cut", "FILE_TOO_LARGE": "budget_cut",
        "TG_OUTSIDE_BOUNDARY": "outside_boundary", "FILE_OUTSIDE_BOUNDARY": "outside_boundary", "FILE_NOT_REGULAR": "outside_boundary",
        "FILE_UNREADABLE": "outside_boundary", "MODULE_OUTSIDE_REPO": "outside_boundary",
        "MODULE_OUTPUT": "dependency_output",
    }
    return Cause(simple.get(code, "other"), code)


def classify_gap(rec: "access.GapRecord") -> Cause:
    """One access gap as a cause; its action is the read-only command that settles it (none when no command applies)."""
    cause = f"access_{rec.question.value}"
    if rec.settle_cmd is None:
        return Cause(cause, rec.question.value)
    cmd = " then ".join(shlex.join(c) for c in (rec.settle_cmds or (rec.settle_cmd,)))
    return Cause(cause, rec.question.value, f"settle:{cmd}", f"run {cmd} and compare the answer with the code")


def _access_gaps(graph: _Graph, stacks: "_Stacks") -> dict[str, Any]:
    """Access-graph gaps grouped per question, plus one fix per distinct settle command (on-path ones first)."""
    by_cause: dict[str, dict[str, Any]] = {}
    fixes: dict[str, dict[str, Any]] = {}
    listed: list[dict[str, Any]] = []
    for rec in access.gap_records(graph):
        cause = classify_gap(rec)
        node = graph.by_id.get(rec.resource)
        sid = stacks.of_module_path(node.module_path) if node else ""
        entry = by_cause.setdefault(cause.cause, {"cause": cause.cause, "meaning": CAUSES[cause.cause], "gaps": 0, "on_path": 0, "commands": set(), "examples": []})
        entry["gaps"] += 1
        entry["on_path"] += 1 if rec.on_path else 0
        if rec.settle_cmd:
            entry["commands"].update(shlex.join(c) for c in (rec.settle_cmds or (rec.settle_cmd,)))
        if len(entry["examples"]) < EXAMPLES:
            entry["examples"].append(rec.to_dict())
        listed.append(rec.to_dict())
        if cause.action_key:
            fix = fixes.setdefault(cause.action_key, {"action": cause.action, "cause": cause.cause, "stacks": set(), "diagnostics": 0, "on_path": 0})
            fix["stacks"] |= {sid} if sid else set()
            fix["diagnostics"] += 1
            fix["on_path"] += 1 if rec.on_path else 0
    groups = [
        {**e, "commands": sorted(e["commands"])[:EXAMPLES]}
        for e in sorted(by_cause.values(), key=lambda e: (-e["on_path"], -e["gaps"], e["cause"]))
    ]
    return {"by_cause": groups, "gaps": listed, "fixes": fixes}


# ------------------------------------------------------------------------------------------------ stacks


class _Stacks:
    """Stack lookups by module id, by relative path and by the stack's terragrunt.hcl."""

    def __init__(self, conn: sqlite3.Connection | None, nodes: dict[str, NodeRecord]) -> None:
        if conn is not None:
            self.path_of: dict[str, str] = {sid: path for path, sid in terragrunt.stack_paths(conn).items()}
        else:  # from the loaded nodes: the stack module nodes carry their path in the stack metadata
            self.path_of = {}
            for sid, node in nodes.items():
                meta = node.attrs.get(terragrunt.STACK_KEY) if node.kind == "module" and node.module_path == "" else None
                if isinstance(meta, dict) and "path" in meta:
                    self.path_of[sid] = str(meta["path"])
        self.by_hcl: dict[str, str] = {}
        for sid in self.path_of:
            node = nodes.get(sid)
            meta = node.attrs.get(terragrunt.STACK_KEY) if node else None
            if isinstance(meta, dict) and meta.get("hcl"):
                self.by_hcl[str(meta["hcl"])] = sid

    def of_module_path(self, module_path: str) -> str:
        head = ".".join(module_path.split(".")[:2]) if module_path else ""
        return head if head in self.path_of else ""

    def of_text(self, text: str) -> str:
        """The stack a `module.stack_x...` identifier (or message) names, "" when none."""
        match = re.search(r"module\.[A-Za-z0-9_]+", text)
        return match.group(0) if match and match.group(0) in self.path_of else ""


def _new_stack_row() -> dict[str, Any]:
    return {
        "resources": 0, "data": 0, "instances": 0, "possible_instances": 0,
        "attrs": 0, "unresolved": 0, "by_cause": Counter(),
        "scopes": Counter(), "diagnostics": 0, "diag_by_cause": Counter(),
    }


def _attr_location(edge_line: dict[tuple[str, str], int], node: NodeRecord, path: str) -> int:
    top = re.split(r"[.\[]", path, maxsplit=1)[0]
    return edge_line.get((node.id, top), node.start_line)


def _policy_attr(node: NodeRecord, path: str) -> bool:
    if node.kind == "data" and node.type == "aws_iam_policy_document":
        return True
    top = re.split(r"[.\[]", path, maxsplit=1)[0]
    return top in iam.POLICY_ATTRS.get(node.type, ())


def _scan_attributes(
    graph: _Graph, stacks: _Stacks, rows: dict[str, dict[str, Any]], edge_line: dict[tuple[str, str], int], notes: set[str],
    details: dict[str, Counter[str]],
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Resolve every attribute of every resource and data node once; fill per-stack counts and examples."""
    policies: list[dict[str, Any]] = []
    examples: dict[str, list[dict[str, Any]]] = {}
    for base in graph.nodes:
        if base.kind not in ("resource", "data"):
            continue
        sid = stacks.of_module_path(base.module_path)
        row = rows.setdefault(sid, _new_stack_row())
        row["resources" if base.kind == "resource" else "data"] += 1
        scope = deploy.resource_scope(base.type, {k: v for k, v in base.attrs.items() if k == "scope"}) if base.kind == "resource" else ""
        ents: list[Entity] = entities_of(graph, base)
        for e in ents:
            if e.truncated:
                notes.add(e.truncated)
        row["instances"] += len(ents)
        if scope:
            row["scopes"][scope] += 1
        for e in ents:
            if e.possible:
                row["possible_instances"] += 1
            flat: list[tuple[str, Any, values.Resolution]] = []
            with graph.resolver.module_envs(e.stack):
                _flatten(graph, e, e.node.attrs, "", flat)
            for path, raw, res in flat:
                row["attrs"] += 1
                if not res.unresolved:
                    continue
                row["unresolved"] += 1
                by = ""
                if res.reason == "unknown value":
                    by = _computed_by(graph, e, raw)
                reason = f"known after apply, from {by}" if by else res.reason
                cause, detail = classify_reason(reason, by)
                if cause == "missing_ref" and res.reason == "unknown value":
                    fn = unsupported_call(_strip_expr(raw))
                    if fn:
                        cause, detail = "unsupported_function", f"{fn}()"
                        reason = f"{fn}() is not evaluated by the value resolver"
                row["by_cause"][cause] += 1
                if cause in ("data_source", "computed_after_apply") and detail.startswith(base.module_path + "."):
                    detail = detail[len(base.module_path) + 1 :]  # the source inside its module, not one entry per stack
                details[cause][detail or reason[:60]] += 1
                bucket = examples.setdefault(cause, [])
                if len(bucket) < EXAMPLES:
                    bucket.append({"address": e.address, "attr": path, "file": e.node.file, "line": _attr_location(edge_line, base, path), "reason": reason[:200]})
                if base.kind in ("resource", "data") and _policy_attr(base, path):
                    text, cut = _raw_text(raw, True)
                    if len(text) > POLICY_TEXT_LIMIT:
                        text, cut = text[:POLICY_TEXT_LIMIT], True
                    policies.append({
                        "address": e.address, "attr": path, "file": base.file, "line": _attr_location(edge_line, base, path),
                        "stack": stacks.path_of.get(sid, ""), "cause": cause, "reason": reason[:200], "refs": sorted(_refs(raw)),
                        "text": text, **({"text_truncated": True} if cut else {}),
                    })
    return policies, examples


def _refs(raw: Any) -> list[str]:
    return list(extract_refs(raw))


# ------------------------------------------------------------------------------------------------ diagnostics


def _scan_diagnostics(conn: sqlite3.Connection, stacks: _Stacks, rows: dict[str, dict[str, Any]]) -> dict[str, Any]:
    raw = [
        (str(r[0]), int(r[1]), str(r[2]), str(r[3]), str(r[4]))
        for r in conn.execute("SELECT DISTINCT file, line, code, message, module_path FROM diagnostics ORDER BY file, line, code, message, module_path")
    ]
    classified: list[tuple[str, int, str, str, str, str, Cause]] = []
    blockers: dict[str, set[str]] = {}
    for file, line, code, message, mp in raw:
        sid = stacks.of_module_path(mp) or stacks.by_hcl.get(file, "")
        if not sid and code == "UNRESOLVED_REF":
            sid = stacks.of_text(message)
        cause = classify_diagnostic(code, message)
        classified.append((file, line, code, message, mp, sid, cause))
        if code != "UNRESOLVED_REF" and cause.cause in ("unmapped_remote_module", "parse_error", "outside_boundary", "budget_cut") and sid:
            blockers.setdefault(sid, set()).add(cause.action_key or cause.cause)
    by_cause: dict[str, dict[str, Any]] = {}
    fixes: dict[str, dict[str, Any]] = {}
    for file, line, code, message, _mp, sid, cause in classified:
        stack_set = {sid} if sid else set()
        via = ""
        if code == "UNRESOLVED_REF":
            target = message.split("->", 1)[-1].strip()
            tsid = stacks.of_text(target)
            if tsid and tsid != stacks.of_text(message.split("->", 1)[0]) and tsid in blockers:
                # the reference points into a stack that could not be analysed: that stack's problem is the root cause
                up = sorted(blockers[tsid])[0]
                via = tsid
                for fix_cause in (c for c in classified if c[5] == tsid and c[6].action_key == up):
                    cause = fix_cause[6]
                    break
        entry = by_cause.setdefault(cause.cause, {"diagnostics": 0, "stacks": set(), "details": {}, "examples": []})
        entry["diagnostics"] += 1
        entry["stacks"] |= stack_set
        det = entry["details"].setdefault(cause.detail or code, {"diagnostics": 0, "stacks": set(), "codes": Counter()})
        det["diagnostics"] += 1
        det["stacks"] |= stack_set
        det["codes"][code] += 1
        if len(entry["examples"]) < EXAMPLES:
            ex: dict[str, Any] = {"file": file, "line": line, "code": code, "message": message[:200]}
            if sid:
                ex["stack"] = stacks.path_of[sid]
            if via:
                ex["via_stack"] = stacks.path_of.get(via, via)
            entry["examples"].append(ex)
        if sid:
            r = rows.setdefault(sid, _new_stack_row())
            r["diagnostics"] += 1
            r["diag_by_cause"][cause.cause] += 1
        if cause.action_key:
            fix = fixes.setdefault(cause.action_key, {"action": cause.action, "cause": cause.cause, "stacks": set(), "diagnostics": 0})
            fix["stacks"] |= stack_set
            fix["diagnostics"] += 1
    return {"by_cause": by_cause, "fixes": fixes, "total": len(classified)}


# ------------------------------------------------------------------------------------------------ deployment


def _provider_entries(graph: _Graph, stacks: _Stacks) -> dict[str, list[dict[str, Any]]]:
    """aws provider blocks that sit in a stack's root module (.tf files beside it or in its module), as metadata dicts."""
    out: dict[str, list[dict[str, Any]]] = {}
    for node in graph.nodes:
        if node.kind != "provider" or node.type != "aws" or node.module_path not in stacks.path_of:
            continue

        def scalars(raw: Any) -> list[Any]:
            with graph.resolver.module_envs(_stack_env(graph, node)):
                res = graph.resolver.resolve(node, raw, {})
            if res.unresolved:
                return [f"UNRESOLVED ({res.reason})"]
            if len(res.values) != 1:
                return ["UNRESOLVED (several possible values)"]
            val = res.values[0]
            items = val if isinstance(val, list) else [val]
            return [f"UNRESOLVED ({v.reason})" if isinstance(v, values.Unknown) else v for v in items]

        entry: dict[str, Any] = {"name": "aws", "tf_provider": True, "file": node.file, "line": node.start_line}
        alias = node.attrs.get("alias")
        if isinstance(alias, str):
            entry["alias"] = alias
        if "region" in node.attrs:
            entry["region"] = scalars(node.attrs["region"])[0]
        if "allowed_account_ids" in node.attrs:
            entry["allowed_account_ids"] = scalars(node.attrs["allowed_account_ids"])
        role = node.attrs.get("assume_role")
        roles: list[dict[str, Any]] = []
        for item in role if isinstance(role, list) else [role]:
            if isinstance(item, dict) and "role_arn" in item:
                roles.append({"role_arn": scalars(item["role_arn"])[0]})
        if roles:
            entry["assume_role"] = roles[0] if len(roles) == 1 else roles
        out.setdefault(node.module_path, []).append(entry)
    return out


def _stack_env(graph: _Graph, node: NodeRecord) -> tuple[tuple[str, dict[str, Any]], ...]:
    combos = graph.resolver.module_instances(node.module_path)
    return combos[0][1] if combos else ()


def stack_deployments(conn: sqlite3.Connection, graph: _Graph | None = None, only: str | None = None) -> dict[str, dict[str, Any]]:
    """stack module id -> deployment view (effective provider account/region with provenance, state backend)."""
    graph = graph or _Graph(conn)
    return _deployments(graph, _Stacks(conn, graph.by_id), only)


def _stack_account_cache(graph: _Graph) -> dict[str, Any]:
    cache: dict[str, Any] | None = graph.__dict__.get("_stack_account_cache")
    if cache is None:
        stacks = _Stacks(None, graph.by_id)
        cache = {"stacks": stacks, "account": {sid: dep["account"] for sid, dep in _deployments(graph, stacks, None).items()}}
        graph.__dict__["_stack_account_cache"] = cache
    return cache


def stack_account_of(graph: _Graph, module_path: str) -> tuple[str, dict[str, Any]] | None:
    """(stack module id, account fact) of the stack `module_path` lives in; None outside any stack.

    The fact is the one coverage reports: `value` when decided, else `unresolved` (possibly with `candidates`).
    Memoised on the graph."""
    cache = _stack_account_cache(graph)
    sid = cache["stacks"].of_module_path(module_path)
    fact = cache["account"].get(sid) if sid else None
    return (sid, fact) if fact is not None else None


ACCOUNT_EVIDENCE_ALLOWED = "provider allowed_account_ids"
ACCOUNT_EVIDENCE_ASSUME = "provider assume_role"
ACCOUNT_EVIDENCE_INPUT = "terragrunt input"
ACCOUNT_EVIDENCE_PATH = deploy.PATH_VIA
_VAR_REF_RE = re.compile(r"\bvar\.([A-Za-z_][A-Za-z0-9_]*)")


def _fact_sources(fact: dict[str, Any]) -> list[dict[str, Any]]:
    out = [s for s in fact.get("sources") or [] if isinstance(s, dict)]
    for rec in fact.get("from") or []:
        if isinstance(rec, dict):
            out.extend(s for s in rec.get("sources") or [] if isinstance(s, dict))
    return out


def _from_inputs(fact: dict[str, Any]) -> bool:
    for src in _fact_sources(fact):
        steps = src.get("via")
        if isinstance(steps, list) and any(isinstance(step, str) and step.startswith("inputs.") for step in steps):
            return True
    return False


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _supplied_inputs(graph: _Graph, sid: str) -> set[str]:
    node = graph.by_id.get(sid)
    meta = node.attrs.get(terragrunt.STACK_KEY) if node is not None else None
    if not isinstance(meta, dict):
        return set()
    out: set[str] = set()
    for entry in meta.get("inputs_provenance") or []:
        if isinstance(entry, dict) and entry.get("input") and not entry.get("ignored"):
            out.add(str(entry["input"]))
    return out


def _provider_locations(fact: dict[str, Any]) -> set[tuple[Any, Any]]:
    locs = {(rec.get("file"), rec.get("line")) for rec in fact.get("from") or [] if isinstance(rec, dict) and rec.get("file")}
    return locs or {(fact.get("file"), fact.get("line"))}


def _provider_var_names(graph: _Graph, sid: str, fact: dict[str, Any]) -> set[str]:
    locs = _provider_locations(fact)
    names: set[str] = set()
    for node in graph.nodes:
        if node.kind != "provider" or node.type != "aws" or node.module_path != sid:
            continue
        if (node.file, node.start_line) not in locs:
            continue
        raw = [node.attrs.get(k) for k in ("allowed_account_ids", "assume_role") if k in node.attrs]
        for text in _strings(raw):
            names.update(_VAR_REF_RE.findall(text))
    return names


def _from_stack_input(graph: _Graph, sid: str, fact: dict[str, Any]) -> bool:
    supplied = _supplied_inputs(graph, sid)
    return bool(supplied and _provider_var_names(graph, sid, fact) & supplied)


def _account_vias(fact: dict[str, Any]) -> set[str]:
    via = fact.get("via")
    if isinstance(via, list) and via:
        return {str(item) for item in via}
    out: set[str] = set()
    for rec in fact.get("from") or []:
        if isinstance(rec, dict) and rec.get("via"):
            out.add(str(rec["via"]))
    return out


def account_evidence(graph: _Graph, sid: str, fact: dict[str, Any]) -> str:
    """The evidence label for a decided stack account fact: path convention, terragrunt input or provider field."""
    if fact.get("inferred"):
        return ACCOUNT_EVIDENCE_PATH
    if _from_inputs(fact) or _from_stack_input(graph, sid, fact):
        return ACCOUNT_EVIDENCE_INPUT
    vias = _account_vias(fact)
    if "allowed_account_ids" in vias:
        return ACCOUNT_EVIDENCE_ALLOWED
    if "assume_role.role_arn" in vias:
        return ACCOUNT_EVIDENCE_ASSUME
    return ""


def _account_value(fact: Any) -> str:
    value = fact.get("value") if isinstance(fact, dict) else None
    return value if isinstance(value, str) else ""


def _add_stack_account(known: dict[str, dict[str, Any]], graph: _Graph, sid: str, path: str, value: str, fact: dict[str, Any]) -> None:
    row = known.setdefault(value, {"stacks": 0, "evidence": set(), "aliases": set()})
    row["stacks"] += 1
    row["evidence"].add(account_evidence(graph, sid, fact))
    row["aliases"].add(deploy.path_alias(path))


def _known_account_rows(known: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "account": account,
            "aliases": sorted(known[account]["aliases"] - {""}),
            "stacks": known[account]["stacks"],
            "evidence": ", ".join(sorted(known[account]["evidence"] - {""})),
        }
        for account in sorted(known)
    ]


def _undecided_rows(count: int, reasons: set[str]) -> list[dict[str, Any]]:
    if not count:
        return []
    return [{
        "account": "undecided",
        "aliases": [],
        "stacks": count,
        "evidence": "; ".join(sorted(reasons - {""})) or "no account decided",
    }]


def stack_account_rows(graph: _Graph) -> list[dict[str, Any]]:
    """One row per decided stack account (with its directory alias and evidence), plus one undecided row.

    Sorted by account, undecided last; stable across PYTHONHASHSEED."""
    cache = _stack_account_cache(graph)
    stacks: _Stacks = cache["stacks"]
    known: dict[str, dict[str, Any]] = {}
    undecided = 0
    reasons: set[str] = set()
    for sid, path in sorted(stacks.path_of.items(), key=lambda kv: (kv[1], kv[0])):
        fact = cache["account"].get(sid)
        value = _account_value(fact)
        if value:
            _add_stack_account(known, graph, sid, path, value, fact)
            continue
        undecided += 1
        reasons.add(str(fact.get("unresolved", "")) if isinstance(fact, dict) else "")
    return _known_account_rows(known) + _undecided_rows(undecided, reasons)


def _deployments(graph: _Graph, stacks: _Stacks, only: str | None) -> dict[str, dict[str, Any]]:
    tf = _provider_entries(graph, stacks)
    out: dict[str, dict[str, Any]] = {}
    total = len(stacks.path_of)
    for n, sid in enumerate(stacks.path_of, 1):
        progress.step("deployments", n, total)
        if only is not None and sid != only:
            continue
        node = graph.by_id.get(sid)
        meta = node.attrs.get(terragrunt.STACK_KEY) if node else None
        if isinstance(meta, dict):
            out[sid] = deploy.deployment(meta, tf.get(sid))
    return out


def _compact(fact: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in fact.items() if k in ("value", "unresolved", "file", "line", "candidates", "via", "inferred", "path")}
    if fact.get("sources"):
        out["sources"] = [{k: v for k, v in src.items() if k in ("file", "line")} for src in fact["sources"][:3]]
    return out


# ------------------------------------------------------------------------------------------------ report


def _pct(part: int, whole: int) -> float:
    return round(100.0 * part / whole, 1) if whole else 0.0


def build_coverage(conn: sqlite3.Connection, stack_glob: str | None = None) -> dict[str, Any]:
    progress.phase("coverage: load graph")
    graph = _Graph(conn)
    stacks = _Stacks(conn, graph.by_id)
    edge_line: dict[tuple[str, str], int] = {}
    for edge in store.load_edges(conn):
        key = (str(edge["src"]), str(edge["attr"]))
        line = int(edge["line"])
        if line and (key not in edge_line or line < edge_line[key]):
            edge_line[key] = line
    rows: dict[str, dict[str, Any]] = {sid: _new_stack_row() for sid in stacks.path_of}
    notes: set[str] = set()
    attr_details: dict[str, Counter[str]] = {c: Counter() for c in CAUSES}
    progress.phase("coverage: scan attributes", f"{len(graph.nodes)} nodes")
    policies, attr_examples = _scan_attributes(graph, stacks, rows, edge_line, notes, attr_details)
    progress.phase("coverage: diagnostics")
    diags = _scan_diagnostics(conn, stacks, rows)
    progress.phase("coverage: deployments", f"{len(stacks.path_of)} stacks")
    deployments = stack_deployments(conn, graph)
    progress.phase("coverage: access gaps")
    access_gaps = _access_gaps(graph, stacks)
    unlinked = access.unlinked_workloads(graph)
    incomplete = store.incomplete_codes(conn)

    stack_rows: list[dict[str, Any]] = []
    total = _new_stack_row()
    for sid, r in rows.items():
        for k in ("resources", "data", "instances", "possible_instances", "attrs", "unresolved", "diagnostics"):
            total[k] += r[k]
        total["by_cause"].update(r["by_cause"])
        total["scopes"].update(r["scopes"])
        path = stacks.path_of.get(sid, NO_STACK)
        if stack_glob and not fnmatch.fnmatchcase(path, stack_glob):
            continue
        dep = deployments.get(sid, {})
        row: dict[str, Any] = {
            "stack": path or "(outside any stack)",
            "resources": r["resources"], "data": r["data"], "instances": r["instances"], "possible_instances": r["possible_instances"],
            "attributes": {"total": r["attrs"], "resolved": r["attrs"] - r["unresolved"], "unresolved": r["unresolved"],
                           "unresolved_pct": _pct(r["unresolved"], r["attrs"]), "by_cause": dict(sorted(r["by_cause"].items()))},
            "diagnostics": {"total": r["diagnostics"], "by_cause": dict(sorted(r["diag_by_cause"].items()))},
            "scopes": dict(sorted(r["scopes"].items())),
        }
        if dep:
            row["account"] = _compact(dep["account"])
            row["region"] = _compact(dep["region"])
            backend = dep["state_backend"]
            row["state_backend"] = {k: (_compact(v) if isinstance(v, dict) else v) for k, v in backend.items() if k in ("backend", "bucket", "region", "unresolved", "file", "line")}
        stack_rows.append(row)
    stack_rows.sort(key=lambda s: (-s["attributes"]["unresolved"], -s["diagnostics"]["total"], s["stack"]))

    causes: list[dict[str, Any]] = []
    for name, entry in diags["by_cause"].items():
        details = sorted(entry["details"].items(), key=lambda kv: (-kv[1]["diagnostics"], kv[0]))
        causes.append({
            "cause": name, "meaning": CAUSES[name], "diagnostics": entry["diagnostics"], "stacks": len(entry["stacks"]),
            "distinct": len(details),  # every distinct detail; "top" below is capped for display
            "top": [{"detail": d, "diagnostics": v["diagnostics"], "stacks": len(v["stacks"]), "codes": dict(v["codes"])} for d, v in details[:10]],
            "examples": entry["examples"],
        })
    causes.sort(key=lambda c: (-c["diagnostics"], c["cause"]))

    fixes = sorted(
        (
            {"action": f["action"], "cause": f["cause"], "stacks": len(f["stacks"]), "diagnostics": f["diagnostics"], "key": k,
             **({"on_path": f["on_path"]} if "on_path" in f else {})}
            for k, f in {**diags["fixes"], **access_gaps["fixes"]}.items()
        ),
        key=lambda f: (-f.get("on_path", 0), -f["stacks"], -f["diagnostics"], f["key"]),
    )
    attr_causes = [
        {"cause": c, "meaning": CAUSES[c], "attributes": n, "top": [{"detail": d, "attributes": k} for d, k in attr_details[c].most_common(5)],
         "examples": attr_examples.get(c, [])}
        for c, n in sorted(total["by_cause"].items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    distinct = store.count_diagnostics(conn)
    stack_total = len(stacks.path_of)
    return {
        "snapshot": {"stacks": stack_total, "incomplete": incomplete, **({"notes": sorted(notes)} if notes else {})},
        "overall": {
            "resources": total["resources"], "data": total["data"], "instances": total["instances"], "possible_instances": total["possible_instances"],
            "attributes": {"total": total["attrs"], "resolved": total["attrs"] - total["unresolved"], "unresolved": total["unresolved"],
                           "unresolved_pct": _pct(total["unresolved"], total["attrs"])},
            "diagnostics": {"total": diags["total"], "distinct_locations": distinct},
            "scopes": dict(sorted(total["scopes"].items())),
        },
        "diagnostics_by_cause": causes,
        "attributes_by_cause": attr_causes,
        "access_gaps": {"total": len(access_gaps["gaps"]), "by_cause": access_gaps["by_cause"], "gaps": access_gaps["gaps"]},
        "unlinked_workloads": {"total": sum(unlinked.values()), "by_type": unlinked},
        "best_action": fixes[0] if fixes else None,
        "actions": fixes[:10],
        "unresolved_policies": policies,
        "stacks": stack_rows,
        "verification": dict(deploy.VERIFICATION),
    }


def stack_table(conn: sqlite3.Connection, stack_glob: str | None = None) -> list[dict[str, Any]]:
    """One row per stack for `map --stacks`: where it deploys, where its state lives, size and unresolved share."""
    payload = build_coverage(conn, stack_glob)
    out: list[dict[str, Any]] = []
    for s in payload["stacks"]:
        item = {k: s[k] for k in ("stack", "resources", "account", "region", "state_backend") if k in s}
        item["unresolved_pct"] = s["attributes"]["unresolved_pct"]
        item["unresolved"] = s["attributes"]["unresolved"]
        item["attrs"] = s["attributes"]["total"]
        item["global_resources"] = s["scopes"].get("global", 0) + s["scopes"].get("global_name", 0)
        out.append(item)
    out.sort(key=lambda s: s["stack"])
    return out


# ------------------------------------------------------------------------------------------------ render


def render_coverage_json(payload: dict[str, Any]) -> str:
    return safe_json_dumps(payload, indent=2, sort_keys=True) + "\n"


def _cell(text: Any) -> str:
    return safe_inline(text).replace("|", "\\|")


def render_coverage_markdown(payload: dict[str, Any], top: int = 10, stacks_shown: int = 20, policies_shown: int = 20) -> str:
    si = safe_inline
    o = payload["overall"]
    a = o["attributes"]
    lines = ["# Coverage", ""]
    snap = payload["snapshot"]
    lines.append(
        f"{snap['stacks']} stacks, {o['resources']} resources ({o['instances']} instances incl. data), "
        f"{a['total']} attributes: {a['resolved']} resolved, {a['unresolved']} unresolved ({a['unresolved_pct']}%)."
    )
    lines.append(f"Diagnostics: {o['diagnostics']['total']} per stack ({o['diagnostics']['distinct_locations']} distinct by location and message).")
    if snap["incomplete"]:
        lines.append(f"SNAPSHOT INCOMPLETE ({si(', '.join(snap['incomplete']))}): files were left out, every answer is possible.")
    for note in snap.get("notes", []):
        lines.append(f"TRUNCATED: {si(note)}")
    lines.append(f"Static only: {si(payload['verification']['note'])}.")
    lines.append("")
    best = payload["best_action"]
    lines.append("## Single action that fixes the most")
    lines.append(f"- {si(best['action'])}: {best['stacks']} stacks, {best['diagnostics']} diagnostics" if best else "- none: no diagnostic has a flag or edit that fixes it")
    lines.append("")
    lines.append("## Diagnostics by root cause")
    lines.append("")
    lines.append("| cause | diagnostics | stacks | meaning |")
    lines.append("|---|---:|---:|---|")
    for c in payload["diagnostics_by_cause"]:
        lines.append(f"| {_cell(c['cause'])} | {c['diagnostics']} | {c['stacks']} | {_cell(c['meaning'])} |")
    lines.append("")
    for c in payload["diagnostics_by_cause"][:top]:
        lines.append(f"### {si(c['cause'])}")
        for t in c["top"][:5]:
            lines.append(f"- {si(t['detail'])}: {t['diagnostics']} diagnostics, {t['stacks']} stacks ({si(', '.join(f'{k} x{v}' for k, v in sorted(t['codes'].items())))})")
        for ex in c["examples"]:
            where = f" in {si(ex['stack'])}" if ex.get("stack") else ""
            via = f" via {si(ex['via_stack'])}" if ex.get("via_stack") else ""
            lines.append(f"  - e.g. {si(ex['file'])}:{ex['line']} {si(ex['code'])}{where}{via}: {si(ex['message'])}")
        lines.append("")
    if payload["actions"]:
        lines.append("## Actions, by stacks fixed")
        for f in payload["actions"][:top]:
            lines.append(f"- {si(f['action'])}: {f['stacks']} stacks, {f['diagnostics']} diagnostics")
        lines.append("")
    ag = payload.get("access_gaps") or {"total": 0, "by_cause": []}
    if ag["total"]:
        lines.append("## Access gaps (on the path to an escalation, sensitive data or another account first)")
        for c in ag["by_cause"]:
            lines.append(f"- {si(c['cause'])}: {c['gaps']} gaps, {c['on_path']} on path ({si(c['meaning'])})")
            for cmd in c["commands"]:
                lines.append(f"  - settle: {si(cmd)}")
        lines.append("")
    lines.append("## Unresolved attributes by cause")
    if payload["attributes_by_cause"]:
        for c in payload["attributes_by_cause"][:top]:
            lines.append(f"- {si(c['cause'])}: {c['attributes']} ({si(c['meaning'])})")
            if c["top"]:
                lines.append("  - top: " + si(", ".join(f"{t['detail']} x{t['attributes']}" for t in c["top"])))
            for ex in c["examples"]:
                lines.append(f"  - e.g. {si(ex['address'])} {si(ex['attr'])} at {si(ex['file'])}:{ex['line']}: {si(ex['reason'])}")
    else:
        lines.append("- none")
    lines.append("")
    pols = payload["unresolved_policies"]
    lines.append(f"## Unresolved IAM policy attributes ({len(pols)})")
    for p in pols[:policies_shown]:
        stack = f" [{si(p['stack'])}]" if p["stack"] else ""
        lines.append(f"- {si(p['address'])} {si(p['attr'])} at {si(p['file'])}:{p['line']}{stack}: {si(p['reason'])}")
        lines.append(f"  text: {si(p['text'], limit=400)}")
    if len(pols) > policies_shown:
        lines.append(f"- +{len(pols) - policies_shown} more (use --format json for all, with full stored text)")
    lines.append("")
    srows = payload["stacks"]
    lines.append(f"## Stacks (worst {min(stacks_shown, len(srows))} of {len(srows)} by unresolved attributes)")
    lines.append("")
    lines.append("| stack | account | region | resources | attrs | unresolved | % | diagnostics |")
    lines.append("|---|---|---|---:|---:|---:|---:|---:|")
    for s in srows[:stacks_shown]:
        lines.append(
            f"| {_cell(s['stack'])} | {_cell(deploy.short(s.get('account')))} | {_cell(deploy.short(s.get('region')))} | {s['resources']} "
            f"| {s['attributes']['total']} | {s['attributes']['unresolved']} | {s['attributes']['unresolved_pct']} | {s['diagnostics']['total']} |"
        )
    if len(srows) > stacks_shown:
        lines.append("")
        lines.append(f"+{len(srows) - stacks_shown} more stacks (use --format json, or --stack GLOB)")
    return "\n".join(lines) + "\n"


def render_stack_table(rows: list[dict[str, Any]], fmt: str = "markdown") -> str:
    if fmt == "json":
        return safe_json_dumps({"stacks": rows, "verification": dict(deploy.VERIFICATION)}, indent=2, sort_keys=True) + "\n"
    lines = [
        "# Stacks", "",
        "| stack | account | region | state backend | resources | global | unresolved % |",
        "|---|---|---|---|---:|---:|---:|",
    ]
    for r in rows:
        be = r.get("state_backend") or {}
        bucket = deploy.short(be.get("bucket")) if be.get("bucket") else deploy.short(be)
        region = deploy.short(be.get("region")) if be.get("region") else "-"
        lines.append(
            f"| {_cell(r['stack'])} | {_cell(deploy.short(r.get('account')))} | {_cell(deploy.short(r.get('region')))} "
            f"| {_cell(bucket)} / {_cell(region)} | {r['resources']} | {r['global_resources']} | {r['unresolved_pct']} |"
        )
    lines += ["", f"Static: {safe_inline(deploy.VERIFICATION['note'])}. State backend region is where state lives, not where resources deploy; global resources are not regional."]
    return "\n".join(lines) + "\n"
