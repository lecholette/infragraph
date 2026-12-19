"""The one vocabulary of unresolved kinds, and the one place that turns a kind into reason text.

A possible finding must say WHAT is unresolved and WHY. The resolver notes the kind and the source text of the
reference that failed; consumers phrase it here. Reasons are source text, never resolved values, and are
safe_inline'd before they leave this module.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .safe_text import safe_inline

VAR_NO_VALUE = "var-no-value"
MODULE_OUTPUT = "module-output"
DATA_SOURCE = "data-source"
KNOWN_AFTER_APPLY = "known-after-apply"
FUNCTION = "function"
ITERATION_KEY = "iteration-key"
MALFORMED_POLICY = "malformed-policy"
ACCOUNT_UNRESOLVED = "account-unresolved"
EXPRESSION = "expression"  # nothing more specific is known: the source text itself is named
TG_PREFIX = "tg-input:"

BASE_KINDS = (
    VAR_NO_VALUE, MODULE_OUTPUT, DATA_SOURCE, KNOWN_AFTER_APPLY, FUNCTION,
    ITERATION_KEY, MALFORMED_POLICY, ACCOUNT_UNRESOLVED, EXPRESSION,
)
TG_FORMS = ("get_env", "get_aws_account_id", "missing-include", "no-input", "dependency-output")

# The fixed set of questions a possible finding's reason can ask. Every settle step declares the one it answers.
TRUST = "trust"  # who may assume the role (its trust policy)
ATTACHMENTS = "attachments"  # which policies are attached to the identity and what they grant
POLICY_DOCUMENT = "policy-document"  # the contents of an attached managed or customer policy
ACCOUNT = "account"  # which account the stack or identity belongs to
RESOURCE_POLICY = "resource-policy"  # the bucket or key policy that grants access
CONTEXT = "context"  # a value or condition outside the code (tfvars, state, request context)
CODE = "code"  # an infragraph evaluation limit: no AWS read answers it
QUESTION_TYPES = (TRUST, ATTACHMENTS, POLICY_DOCUMENT, ACCOUNT, RESOURCE_POLICY, CONTEXT, CODE)

KIND_QUESTION: dict[str, str] = {
    VAR_NO_VALUE: CONTEXT,
    MODULE_OUTPUT: CONTEXT,
    DATA_SOURCE: CONTEXT,
    KNOWN_AFTER_APPLY: CONTEXT,
    FUNCTION: CODE,
    ITERATION_KEY: CODE,
    MALFORMED_POLICY: CODE,
    ACCOUNT_UNRESOLVED: ACCOUNT,
    EXPRESSION: CODE,
    TG_PREFIX + "get_env": CONTEXT,
    TG_PREFIX + "get_aws_account_id": ACCOUNT,
    TG_PREFIX + "missing-include": CONTEXT,
    TG_PREFIX + "no-input": CONTEXT,
    TG_PREFIX + "dependency-output": CONTEXT,
}
KIND_QUESTIONS = KIND_QUESTION  # alias for readers that expect the plural name


def question_for_kind(kind: str) -> str:
    """The question type of an unresolved kind from the fixed vocabulary, or CODE for an unknown parser gap."""
    return KIND_QUESTION.get(kind, CODE)


_GENERIC = frozenset({"", "value unresolved", "unknown value", "possible", "unresolved", "unknown", "value unknown"})
_REF_LIMIT = 80


@dataclass(frozen=True)
class Unresolved:
    kind: str
    ref: str = ""

    def __post_init__(self) -> None:
        if self.kind.startswith(TG_PREFIX):
            if self.kind[len(TG_PREFIX):] not in TG_FORMS:
                raise ValueError(f"unknown Terragrunt input form: {self.kind!r}")
        elif self.kind not in BASE_KINDS:
            raise ValueError(f"unknown unresolved kind: {self.kind!r}")


def type_noun(value: Any) -> str:
    """What a value is, in words, for a reason: never the value itself (it may be a secret or a huge object)."""
    if isinstance(value, dict):
        return "an object"
    if isinstance(value, (list, tuple)):
        return "a list"
    if isinstance(value, bool):
        return "a bool"
    if isinstance(value, (int, float)):
        return "a number"
    if value is None:
        return "null"
    return "a value of another type"


def is_generic(reason: str) -> bool:
    return reason.strip().lower() in _GENERIC


def require(reason: str) -> str:
    """A possible finding's reason: specific, never blank or a bare generic phrase."""
    if is_generic(reason):
        raise ValueError(f"a possible finding needs a specific reason, got {reason!r}")
    return reason


def phrase(item: Unresolved) -> str:
    ref = safe_inline(item.ref, _REF_LIMIT) if item.ref else ""
    kind = item.kind
    if kind.startswith(TG_PREFIX):
        form = kind[len(TG_PREFIX):]
        who = ref or "a variable"
        return {
            "get_env": f"{who} is fed by a Terragrunt input from get_env(...), read at run time (pass --tg-env NAME=VALUE)",
            "get_aws_account_id": f"{who} is fed by get_aws_account_id(), read at run time (pass --account-id to exposure, or --tg-env to sync)",
            "missing-include": f"{who} is fed by a Terragrunt input that reads an include or locals attribute that is missing",
            "no-input": f"{who} has no value (no default; no Terragrunt input passes it)",
            "dependency-output": f"{who} is fed by a Terragrunt dependency output that does not resolve",
        }[form]
    if kind == VAR_NO_VALUE:
        return f"{ref or 'a variable'} has no value (no default; no caller or input passes it)"
    if kind == MODULE_OUTPUT:
        return f"{ref or 'a module output'} is unresolved (module output not resolved)"
    if kind == DATA_SOURCE:
        return f"{ref or 'a data source'} is a data source (read at plan time)"
    if kind == KNOWN_AFTER_APPLY:
        return f"{ref or 'a resource attribute'} is known after apply"
    if kind == FUNCTION:
        return f"function {ref or 'call'} cannot be evaluated here"
    if kind == ITERATION_KEY:
        return f"{ref or 'an iteration key'} depends on a for_each or count that does not resolve"
    if kind == MALFORMED_POLICY:
        return f"policy value has the wrong type ({ref})" if ref else "policy value has the wrong type"
    if kind == ACCOUNT_UNRESOLVED:
        return f"{ref or 'the account id'} is unresolved (account not decided)"
    return f"expression {ref} is unresolved" if ref else "an expression is unresolved"


_TOKEN = re.compile(
    r"(?P<each>\beach\.(?:key|value)\b)|(?P<count>\bcount\.index\b)"
    r"|\bvar\.(?P<var>[A-Za-z_][\w-]*)"
    r"|\bmodule\.(?P<mod>[A-Za-z_][\w-]*)(?P<modidx>\[[^\]]*\])?(?:\.(?P<modout>[A-Za-z_][\w-]*))?"
    r"|\bdata\.(?P<dtype>[A-Za-z_][\w-]*)\.(?P<dname>[A-Za-z_][\w-]*)(?:\.(?P<dattr>[A-Za-z_][\w-]*))?"
    r"|\b(?P<rtype>(?:aws|random|null|tls|time)_[A-Za-z0-9_]+)\.(?P<rname>[A-Za-z_][\w-]*)(?:\.(?P<rattr>[A-Za-z_][\w-]*))?"
    r"|\b(?P<fn>[a-z][a-z0-9_]*)\("
)
_ITER_INDEX = re.compile(r"\b(?:each\.(?:key|value)|count\.index)\b")
_PURE_FUNCTIONS = frozenset({
    "format", "join", "concat", "lower", "upper", "merge", "tolist", "toset", "tomap", "tostring", "jsonencode",
    "element", "lookup", "try", "can", "coalesce", "flatten", "keys", "values", "split", "replace", "regex",
    "contains", "length", "distinct", "compact", "sort", "formatlist", "zipmap", "slice", "substr", "trimprefix",
    "trimsuffix", "trimspace", "tonumber", "tobool", "one", "sum", "min", "max", "setunion", "setintersection",
    "setsubtract", "index", "toset", "templatefile", "jsondecode", "basename", "dirname", "startswith", "endswith",
})


def classify_expr(raw: Any) -> Unresolved | None:
    """The first reference in the expression text that names something unresolvable; None if nothing is recognised."""
    if not isinstance(raw, str):
        return None
    for match in _TOKEN.finditer(raw):
        group = match.lastgroup
        if match.group("each") or match.group("count"):
            return Unresolved(ITERATION_KEY, match.group(0))
        if match.group("var"):
            return Unresolved(VAR_NO_VALUE, f"var.{match.group('var')}")
        if match.group("mod"):
            index = match.group("modidx") or ""
            ref = f"module.{match.group('mod')}{index}" + (f".{match.group('modout')}" if match.group("modout") else "")
            if _ITER_INDEX.search(index):  # the output is not what fails: the instance key is not bound where this is read
                return Unresolved(ITERATION_KEY, ref)
            return Unresolved(MODULE_OUTPUT, ref)
        if match.group("dtype"):
            ref = f"data.{match.group('dtype')}.{match.group('dname')}" + (f".{match.group('dattr')}" if match.group("dattr") else "")
            return Unresolved(DATA_SOURCE, ref)
        if match.group("rtype"):
            ref = f"{match.group('rtype')}.{match.group('rname')}" + (f".{match.group('rattr')}" if match.group("rattr") else "")
            return Unresolved(KNOWN_AFTER_APPLY, ref)
        if match.group("fn") and match.group("fn") not in _PURE_FUNCTIONS:
            return Unresolved(FUNCTION, f"{match.group('fn')}(...)")
    return None


def describe(kind: str, ref: str, raw: Any, reason: str) -> str:
    """Specific reason text from what the resolver noted (kind, ref), else from the source text, else the text itself.
    A non-generic resolver reason ("conditional branch unresolved", "depth limit") is kept as a trailing detail."""
    if kind:
        item = Unresolved(kind, ref)
    else:
        item = classify_expr(raw)
        if item is None:
            text = safe_inline(raw, _REF_LIMIT) if isinstance(raw, str) and raw.strip() else ""
            item = Unresolved(EXPRESSION, text)
    detail = ""
    if reason and not is_generic(reason) and not item.kind.startswith(TG_PREFIX) and reason not in (
            "dependency output", "no value"):
        detail = f" ({safe_inline(reason, 60)})"
    return phrase(item) + detail
