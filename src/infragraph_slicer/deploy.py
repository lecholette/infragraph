"""Where a stack deploys: effective provider account and region with provenance, state backend, global services.

Pure functions over what sync stored (stack metadata and provider nodes). Nothing here reads a file, calls AWS or
decides what is secret: values arrive already scrubbed by the sensitivity closure, and a value that was never
resolved stays UNRESOLVED instead of being guessed. `sync` is static; whether the account really is the one these
files name is a separate read-only live check (`drift`, alias `verify`), which sync never runs."""

from __future__ import annotations

import re
from typing import Any

from .safe_text import safe_inline
from .scope import NONPROD_TOKENS, PROD_TOKENS

VERIFICATION = {
    "live_verified": False,
    "note": "static answer from the files; sync never calls AWS. Whether the account and region are really in use is a separate read-only live check: run `infragraph-slicer drift <root> --account <id>` (not run here)",
}

_ACCOUNT_RE = re.compile(r"^\d{12}$")
_ARN_ACCOUNT_RE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):")
_UNRESOLVED_RE = re.compile(r"^UNRESOLVED\b")
_REDACTED_RE = re.compile(r"^<redacted>")

GLOBAL = "global"
GLOBAL_NAME = "global_name"
REGIONAL = "regional"

# resource type prefixes of services that have no region (or whose names live in one global namespace)
_GLOBAL_PREFIXES = (
    "aws_iam_",
    "aws_cloudfront_",
    "aws_organizations_",
    "aws_waf_",  # classic WAF is global; aws_wafregional_ is regional
    "aws_shield_",
    "aws_globalaccelerator_",
    "aws_budgets_",
    "aws_route53_zone",
    "aws_route53_record",
    "aws_route53_health_check",
    "aws_route53_delegation_set",
    "aws_route53_hosted_zone_dnssec",
    "aws_route53_key_signing_key",
    "aws_route53_query_log",
    "aws_route53_traffic_policy",
    "aws_route53_vpc_association_authorization",
    "aws_route53_zone_association",
)


def resource_scope(type_: str, attrs: dict[str, Any] | None = None) -> str:
    """`global`, `global_name` (a globally unique name, regional data: S3 buckets) or `regional`.

    A type that is not an AWS resource type returns "" (no claim). `aws_wafv2_*` is global only for scope CLOUDFRONT;
    an unresolved scope is regional only when it is a literal REGIONAL, else it is not claimed."""
    if not type_.startswith("aws_"):
        return ""
    if type_ == "aws_s3_bucket":
        return GLOBAL_NAME
    if type_.startswith("aws_route53_resolver") or type_.startswith("aws_route53recovery"):
        return REGIONAL
    if type_.startswith(_GLOBAL_PREFIXES):
        return GLOBAL
    if type_.startswith("aws_wafv2_"):
        scope = str((attrs or {}).get("scope", "")).strip().strip('"').upper()
        return GLOBAL if scope == "CLOUDFRONT" else REGIONAL if scope == "REGIONAL" else ""
    return REGIONAL


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _scalar(value: Any) -> tuple[str | None, str]:
    """(value, "") or (None, reason) for one stored metadata scalar."""
    if isinstance(value, bool) or value is None:
        return None, "not a string"
    if isinstance(value, (int, float)):
        return str(value), ""
    if isinstance(value, str):
        if _UNRESOLVED_RE.match(value):
            return None, value[len("UNRESOLVED"):].strip(" ()") or "unresolved"
        if _REDACTED_RE.match(value):
            return None, "redacted"
        return value, ""
    return None, "not a scalar"


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _where(entry: dict[str, Any], field: str) -> dict[str, Any]:
    """file/line (and contributing literals) of one provider field; the provider block's own line when not traced."""
    rec = (entry.get("where") or {}).get(field)
    if isinstance(rec, dict) and rec.get("file"):
        out: dict[str, Any] = {"file": rec["file"], "line": rec.get("line", 0)}
        if rec.get("sources"):
            out["sources"] = rec["sources"]
        return out
    return {"file": entry.get("file", ""), "line": entry.get("line", 0)}


def _facts(entries: list[dict[str, Any]], field: str) -> list[dict[str, Any]]:
    """Every value one provider field takes across the (unaliased) provider entries, each with its location."""
    out: list[dict[str, Any]] = []
    for entry in entries:
        if field not in entry:
            continue
        raw = entry[field]
        if field == "assume_role":
            roles = [r.get("role_arn") for r in _items(raw) if isinstance(r, dict)]
            if not roles:
                continue
            raw = roles
        where = _where(entry, "role_arn" if field == "assume_role" else field)
        for item in _items(raw):
            value, reason = _scalar(item)
            fact: dict[str, Any] = {**where}
            if value is None:
                fact["unresolved"] = reason
            else:
                fact["value"] = value
            out.append(fact)
    return out


def _decide(facts: list[dict[str, Any]], what: str, via: str, absent: str) -> dict[str, Any]:
    """One answer from several facts: the single agreed value, or UNRESOLVED with every candidate kept."""
    if not facts:
        return {"unresolved": absent}
    bad = [f for f in facts if "unresolved" in f]
    good = sorted({f["value"] for f in facts if "value" in f})
    first = facts[0]
    out: dict[str, Any] = {"via": via, "file": first["file"], "line": first["line"]}
    if first.get("sources"):
        out["sources"] = first["sources"]
    if bad:
        out["unresolved"] = bad[0]["unresolved"]
    elif len(good) > 1:
        out["unresolved"] = f"conflicting {what}s: {', '.join(good)}"
    else:
        out["value"] = good[0]
        return out
    if good:
        out["candidates"] = good
    return out


def account_of_arn(arn: str) -> str | None:
    match = _ARN_ACCOUNT_RE.match(arn)
    return match.group(1) if match else None


def _account_facts(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for fact in _facts(entries, "allowed_account_ids"):
        out.append({**fact, "via": "allowed_account_ids"})
    for fact in _facts(entries, "assume_role"):
        if "value" in fact:
            account = account_of_arn(fact["value"])
            if account is None:
                out.append({**{k: v for k, v in fact.items() if k != "value"}, "unresolved": "role_arn names no account", "via": "assume_role.role_arn"})
            else:
                out.append({**fact, "value": account, "via": "assume_role.role_arn"})
        else:
            out.append({**fact, "via": "assume_role.role_arn"})
    for fact in out:
        value = fact.get("value")
        if value is not None and not _ACCOUNT_RE.match(value):
            fact.pop("value")
            fact["unresolved"] = "not a 12-digit account id"
    return out


def _decide_account(facts: list[dict[str, Any]]) -> dict[str, Any]:
    answer = _decide(facts, "account", "", "no allowed_account_ids or assume_role on the aws provider; the credentials in use decide the account")
    if facts:
        answer["via"] = sorted({f["via"] for f in facts})
        answer["from"] = [
            {k: f[k] for k in ("via", "value", "unresolved", "file", "line", "sources") if k in f} for f in facts
        ]
    return answer


def effective_provider(entries: list[dict[str, Any]], provider: str = "aws") -> dict[str, Any]:
    """Account and region of the stack's default (unaliased) provider, plus the aliased ones as listed facts.

    `entries` are provider metadata dicts (generate blocks and .tf provider blocks): name, alias, region,
    allowed_account_ids, assume_role {role_arn}, file, line, optional `where`, optional `unresolved`."""
    mine = [e for e in entries if e.get("name") == provider or ("unresolved" in e and "name" not in e)]
    unreadable = [e["unresolved"] for e in mine if "unresolved" in e and "name" not in e]
    named = [e for e in mine if e.get("name") == provider]
    default = [e for e in named if not e.get("alias")]
    aliased = [e for e in named if e.get("alias")]
    out: dict[str, Any] = {}
    if unreadable and not default:
        why = f"provider contents not readable ({unreadable[0]})"
        out["account"], out["region"] = {"unresolved": why}, {"unresolved": why}
    else:
        out["region"] = _decide(_facts(default, "region"), "region", "region", "no region set on the aws provider; AWS_REGION or the profile default decides")
        out["account"] = _decide_account(_account_facts(default))
        if unreadable:  # a block we could not read may set either
            for key in ("account", "region"):
                if "value" in out[key]:
                    out[key] = {**{k: v for k, v in out[key].items() if k != "value"}, "unresolved": f"another provider block was not readable ({unreadable[0]})", "candidates": [out[key]["value"]]}
    if aliased:
        out["aliases"] = [
            {
                "alias": str(e.get("alias")),
                "region": _decide(_facts([e], "region"), "region", "region", "no region set"),
                "account": _decide_account(_account_facts([e])),
            }
            for e in aliased
        ]
    return out


def state_backend(remote: dict[str, Any] | None) -> dict[str, Any]:
    """The state backend as recorded: bucket and region (resolved or UNRESOLVED) with where each was written.

    Where state lives says nothing about where resources deploy; the two are reported apart on purpose."""
    if not isinstance(remote, dict):
        return {"unresolved": "no remote_state block (local state or set by the module)"}
    out: dict[str, Any] = {"backend": remote.get("backend", "UNRESOLVED")}
    if remote.get("file"):
        out["file"], out["line"] = remote["file"], remote.get("line", 0)
    config = remote.get("config")
    where = remote.get("where") or {}
    for key in ("bucket", "region"):
        if isinstance(config, dict) and key in config:
            value, reason = _scalar(config[key])
            item: dict[str, Any] = {"value": value} if value is not None else {"unresolved": reason}
        elif remote.get("config_unresolved"):
            item = {"unresolved": str(remote["config_unresolved"])}
        else:
            item = {"unresolved": f"{key} not set in remote_state"}
        rec = where.get(key)
        if isinstance(rec, dict) and rec.get("file"):
            item.update({"file": rec["file"], "line": rec.get("line", 0)})
            if rec.get("sources"):
                item["sources"] = rec["sources"]
        elif remote.get("file"):
            item.update({"file": remote["file"], "line": remote.get("line", 0)})
        out[key] = item
    return out


PATH_VIA = "path convention"
_PATH_ACCOUNT_RE = re.compile(r"\d{12}")
_REGION_SEGMENT_RE = re.compile(r"^[a-z]{2}(?:-[a-z0-9]+)+-\d+$")
_ENV_TOKENS = PROD_TOKENS | NONPROD_TOKENS


def path_account(path: str) -> tuple[str, str] | None:
    """(account, path prefix up to and including it) from a 12-digit directory segment of a stack path
    (aws/<env>/<acct>/<region>/<stack>, or any single <acct> segment). None: no such segment, or two different ones."""
    segments = [s for s in path.replace("\\", "/").split("/") if s]
    found = [i for i, s in enumerate(segments) if _PATH_ACCOUNT_RE.fullmatch(s)]
    if not found or len({segments[i] for i in found}) != 1:
        return None
    return segments[found[0]], "/".join(segments[: found[0] + 1])


def _is_alias_slot(segment: str) -> bool:
    low = segment.lower()
    return not (
        _PATH_ACCOUNT_RE.fullmatch(segment)
        or low in _ENV_TOKENS
        or low == "aws"
        or _REGION_SEGMENT_RE.fullmatch(low)
    )


def _alias_after(segments: list[str], env_index: int) -> str:
    for region_index in (env_index + 1, env_index + 2):
        if region_index >= len(segments):
            continue
        if not _REGION_SEGMENT_RE.fullmatch(segments[region_index].lower()):
            continue
        slot = region_index - 1
        if slot > env_index and _is_alias_slot(segments[slot]):
            return segments[slot]
    return ""


def path_alias(path: str) -> str:
    """Directory alias in the account slot of a stack path (aws/<env>/<alias>/<region>/<stack>); "" when none."""
    segments = [s for s in path.replace("\\", "/").split("/") if s]
    for index, segment in enumerate(segments):
        if segment.lower() in _ENV_TOKENS:
            alias = _alias_after(segments, index)
            if alias:
                return alias
    return ""


def inferred_text(fact: dict[str, Any]) -> str:
    """`account inferred from path <prefix>`: the one phrase every view and reason uses for a path-only account."""
    return f"account inferred from path {fact.get('path', '')}"


def deployment(meta: dict[str, Any], extra_providers: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """The stack's `deployment` view: effective provider account and region, state backend, global-service note."""
    entries = [e for e in meta.get("providers") or [] if isinstance(e, dict)] + list(extra_providers or [])
    out = effective_provider(entries)
    _path_account_fact(out, meta)
    out["state_backend"] = state_backend(meta.get("remote_state"))
    out["provider_blocks"] = [
        {k: e[k] for k in ("name", "alias", "generate", "file", "line") if k in e} for e in entries
    ]
    out["global_services"] = "IAM, Route 53, CloudFront, Organizations, global WAF and S3 bucket names are not regional; their resources carry scope global / global_name"
    out["verification"] = dict(VERIFICATION)
    return out


def _path_account_fact(out: dict[str, Any], meta: dict[str, Any]) -> None:
    """No provider says which account: the path convention does, as a labelled fact that is shown and used for
    scope and settle commands but never clears a finding (`inferred`)."""
    account = out.get("account")
    if not isinstance(account, dict) or account.get("via") or "value" in account:
        return
    found = path_account(str(meta.get("path") or ""))
    if found is None:
        return
    value, prefix = found
    out["account"] = {"value": value, "via": [PATH_VIA], "inferred": True, "path": safe_inline(prefix, 200), "file": str(meta.get("hcl") or meta.get("path") or ""), "line": 1}


def short(fact: Any) -> str:
    """`value` or `UNRESOLVED (why)` for table cells."""
    if not isinstance(fact, dict):
        return "?"
    if "value" in fact:
        if fact.get("inferred"):
            return f"{fact['value']} ({PATH_VIA}: {inferred_text(fact)}; never clears a finding on its own)"
        return str(fact["value"])
    return f"UNRESOLVED ({fact.get('unresolved', '?')})"
