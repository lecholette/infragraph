"""Settle paths: for every possible finding, what would settle it.

A possible finding says WHAT is unresolved (unresolved.py). This module says what to do about it, one of:
  command  a read-only argv built from a fixed template; every substituted value full-matches an anchored pattern.
           Only read-only AWS CLI calls, the fixed kubectl listing and this tool's own commands: never terraform, tofu or
           terragrunt, which load the scanned stack's backend and providers (terragrunt also runs its hooks) and so run
           the repo's code
  input    a fixed instruction that supplies a value to this tool (a sync flag) and needs no AWS call; a value that lives
           in a stack's state is read from a state or plan JSON the user trusts and passed to sync
  none     "no read-only command settles this: <why>", said out loud, never left blank

Steps come from two places: structured evidence the access layer already holds (the role whose trust is unproven, the
workload whose link is unproven), and the reason text itself, whose phrases are the fixed vocabulary of unresolved.py.
A finding whose reason matches nothing gets a `none` step that quotes the reason, and is counted by `fallback_count`,
so a new reason shape cannot silently go without a path. Nothing here reads a resolved value or calls AWS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from . import unresolved
from .safe_text import safe_inline

COMMAND = "command"
INPUT = "input"
NONE = "none"
NO_PREFIX = "no read-only command settles this: "
MAX_STEPS = 4
FALLBACK_ON = "this finding"  # a none step on this subject means no phrase of the reason was recognised: counted, never silent

_NAME_RE = re.compile(r"[\w+=,.@-]{1,64}", re.ASCII)
_IDX = r"(?:\[(?:\d+|\"[\w.-]{0,64}\")\])?"  # [0] or ["key"]: no space, no unquoted key, no half bracket
_ADDR_RE = re.compile(
    rf"(?:module\.[\w-]{{1,64}}{_IDX}\.){{0,4}}(?:data\.)?[a-z][a-z0-9_]{{0,80}}\.[\w-]{{1,64}}{_IDX}", re.ASCII)
_MODULE_RE = re.compile(rf"(?:module\.[\w-]{{1,64}}{_IDX}\.){{0,3}}module\.[\w-]{{1,64}}{_IDX}", re.ASCII)
_OUTPUT_RE = re.compile(r"[A-Za-z_][\w-]{0,63}", re.ASCII)
_PREFIX_LIST_RE = re.compile(r"pl-[0-9a-f]{8,17}", re.ASCII)

GET_CALLER = ("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text")
KUBECTL_SA = ("kubectl", "get", "serviceaccounts", "--all-namespaces", "-o",
              "custom-columns=NAME:.metadata.name,NAMESPACE:.metadata.namespace,ROLE:.metadata.annotations.eks\\.amazonaws\\.com/role-arn")


@dataclass(frozen=True)
class Step:
    kind: str
    on: str  # what it settles: the reference or the question, in words
    cmd: tuple[str, ...] = ()
    text: str = ""  # input: the instruction; none: why no command exists; command: a note on where to run it
    question: str = unresolved.CONTEXT  # which question from unresolved.QUESTION_TYPES this step answers

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind, "for": safe_inline(self.on, 160),
                               "question": safe_inline(self.question, 40)}
        if self.cmd:
            out["cmd"] = [safe_inline(a, 300) for a in self.cmd]
        if self.text:
            out["text"] = safe_inline(self.text, 400)
        return out

    def render(self) -> str:
        if self.kind == COMMAND:
            note = f" ({self.text})" if self.text else ""
            return f"`{safe_inline(' '.join(self.cmd), 400)}`{note}"
        if self.kind == INPUT:
            return safe_inline(self.text, 400)
        return NO_PREFIX + safe_inline(self.text, 400)


CODE_NOTE = ("no AWS read answers this: it is an infragraph evaluation limit, not a live AWS state to read")

def _flag(name: str) -> str:
    return "--" + name


_ATTACHED_CMDS: dict[str, tuple[str, ...]] = {
    "role": ("aws", "iam", "list-attached-role-policies", _flag("role-name")),
    "user": ("aws", "iam", "list-attached-user-policies", _flag("user-name")),
    "group": ("aws", "iam", "list-attached-group-policies", _flag("group-name")),
}
_CUSTOMER_POLICY_ARN_RE = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:policy/[\w+=,./@-]{1,512}", re.ASCII)
DRIFT_CMD = ("infragraph-slicer", "drift")
DRIFT_NOTE = ("infragraph-slicer drift reads every attached and inline policy document of the account in one read-only "
              "call (aws iam get-account-authorization-details)")


def none(on: str, why: str, question: str = unresolved.CONTEXT) -> Step:
    return Step(NONE, on, text=why, question=question)


def command(on: str, cmd: tuple[str, ...], note: str = "", question: str = unresolved.CONTEXT) -> Step:
    return Step(COMMAND, on, cmd, note, question=question)


def trust_step(role_name: str | None, role_id: str, question: str = unresolved.TRUST) -> Step:
    """Read the role's trust policy: the one command that settles "who may assume it"."""
    on = f"trust of {role_id}"
    if isinstance(role_name, str) and not role_name.startswith("-") and _NAME_RE.fullmatch(role_name):
        return command(on, ("aws", "iam", "get-role", "--role-name", role_name, "--query", "Role.AssumeRolePolicyDocument"),
                       "run in the account that owns the role", question=question)
    return none(on, f"the name of {role_id} is not a literal in the code (known only after apply); read it from the plan or state first",
                question=question)


def drift_step(question: str = unresolved.ATTACHMENTS) -> Step:
    """Read every attached policy document of the account in one read-only call."""
    return command("attached policy documents", DRIFT_CMD, DRIFT_NOTE, question=question)


def policy_fallback_step(policy_arn: str, question: str = unresolved.POLICY_DOCUMENT) -> Step:
    """One named customer-managed policy: a single fallback line, never the primary answer to attachments."""
    on = f"document of {safe_inline(policy_arn, 120)}"
    if (isinstance(policy_arn, str) and not policy_arn.startswith("-")
            and _CUSTOMER_POLICY_ARN_RE.fullmatch(policy_arn)):
        return command(on, ("aws", "iam", "get-policy", _flag("policy-arn"), policy_arn),
                       "fallback for one named customer-managed policy: get-policy-version reads the policy document using the "
                       "DefaultVersionId this call returns; infragraph-slicer drift reads every attached document in one read-only call",
                       question=question)
    return none(on, "no plain customer-managed policy ARN is named, so no single policy document is read; "
                    "infragraph-slicer drift reads every attached policy document in one read-only call", question=question)


def attachments_steps(identity_name: str | None, identity_kind: str = "role", policy_arn: str = "",
                      question: str = unresolved.ATTACHMENTS) -> tuple[Step, ...]:
    """List the identity's attached policies, then read every attached document in one drift call. A single named
    customer-managed ARN adds one fallback get-policy line; get-policy/get-policy-version are never the primary answer."""
    steps: list[Step] = []
    kind = identity_kind if identity_kind in _ATTACHED_CMDS else "role"
    on = f"attached policies of {identity_name or 'the identity'}"
    if isinstance(identity_name, str) and not identity_name.startswith("-") and _NAME_RE.fullmatch(identity_name):
        steps.append(command(on, _ATTACHED_CMDS[kind] + (identity_name,), "run in the account that owns the identity",
                             question=question))
    else:
        steps.append(none(on, f"the name of the {kind} is not a literal in the code (known only after apply); "
                              f"read it from the plan or state first", question=question))
    steps.append(drift_step(question))
    if policy_arn:
        steps.append(policy_fallback_step(policy_arn, question=unresolved.POLICY_DOCUMENT))
    return tuple(steps)


TRUSTED_STATE = ("from a state or plan JSON you trust (for example `terraform show -json` output you produced from a trusted "
                 "checkout; this tool never runs terraform or terragrunt in the scanned stack) and pass it with sync --state "
                 "(or --plan)")


def state_step(on: str, address: str, question: str = unresolved.CONTEXT) -> Step:
    """What the stack applied at <address>: an input read from state the user trusts, never a command run in the stack."""
    if not address.startswith("-") and _ADDR_RE.fullmatch(address):
        return Step(INPUT, on, text=f"read {address} {TRUSTED_STATE}", question=question)
    return none(on, f"{safe_inline(address, 80)} is not a plain resource address, so nothing is read for it", question=question)


def link_step(workload_id: str) -> Step:
    return state_step(f"role of {workload_id}", workload_id)


# ---- the reason text: phrases of unresolved.phrase and the fixed reasons the rules write ----

_REF = r"(?P<ref>[^\s;()]+)"
_Q_TRUST = unresolved.TRUST
_Q_ATT = unresolved.ATTACHMENTS
_Q_DOC = unresolved.POLICY_DOCUMENT
_Q_ACCT = unresolved.ACCOUNT
_Q_RES = unresolved.RESOURCE_POLICY
_Q_CTX = unresolved.CONTEXT
_Q_CODE = unresolved.CODE
_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("tg-get-env", re.compile(rf"{_REF} is fed by a Terragrunt input from get_env\(\.\.\.\)"), _Q_CTX),
    ("tg-account-id", re.compile(rf"{_REF} is fed by get_aws_account_id\(\)"), _Q_ACCT),
    ("tg-missing", re.compile(rf"{_REF} is fed by a Terragrunt input that reads an include or locals attribute that is missing"), _Q_CTX),
    ("tg-dependency", re.compile(rf"{_REF} is fed by a Terragrunt dependency output that does not resolve"), _Q_CTX),
    ("var", re.compile(rf"{_REF} has no value \(no default; (?:no caller or input passes it|no Terragrunt input passes it)\)"), _Q_CTX),
    ("module", re.compile(rf"{_REF} is unresolved \(module output not resolved\)"), _Q_CTX),
    ("data", re.compile(rf"{_REF} is a data source \(read at plan time\)"), _Q_CTX),
    ("account", re.compile(rf"{_REF} is unresolved \(account not decided\)"), _Q_ACCT),
    ("inferred-account", re.compile(r"account inferred from path (?P<ref>[\w./-]{1,200})"), _Q_ACCT),
    ("after-apply", re.compile(rf"{_REF} is known after apply"), _Q_CTX),
    ("function", re.compile(r"function (?P<ref>[\w-]+\(\.\.\.\)|call) cannot be evaluated here"), _Q_CODE),
    ("iteration", re.compile(rf"{_REF} depends on a for_each or count that does not resolve"), _Q_CODE),
    ("malformed", re.compile(r"policy value has the wrong type"), _Q_CODE),
    ("expression", re.compile(r"expression (?P<ref>.{1,80}?) is unresolved"), _Q_CODE),
    ("prefix-list", re.compile(r"prefix list (?P<ref>pl-[0-9a-f]+) is not resolved"), _Q_CTX),
    ("service-principal", re.compile(r"service principal without aws:SourceArn/aws:SourceAccount scoping"), _Q_RES),
    ("bucket-ref", re.compile(r"may apply to this bucket \(its bucket reference"), _Q_CTX),
    ("omitted", re.compile(r"more reachable identities carry ranked capabilities but are not named here"), _Q_CODE),
    ("target-wildcard", re.compile(r"no bindable target in code for (?P<entry>[\w-]+) \(Resource is a wildcard: it also covers every (?P<ref>[\w-]+) in the account"), _Q_CTX),
    ("target", re.compile(r"(?:resource target not proven|no bindable target in code)(?! for [\w-]+ \(Resource is a wildcard)(?: for (?P<ref>[\w-]+))?"), _Q_CODE),
    ("scope", re.compile(r"condition or scope not proven"), _Q_CTX),
    ("credential", re.compile(r"stored credential read not proven"), _Q_CTX),
    ("credential-use", re.compile(r"stored credential is readable but what it opens is not in this code"), _Q_CODE),
    ("repeat", re.compile(r"repeat expansion unresolved or truncated"), _Q_CODE),
    ("left-out", re.compile(r"some files were left out of the scan"), _Q_CODE),
    ("federated", re.compile(r"(?:federated principal|sub condition) in the trust statement at"), _Q_TRUST),
    ("no-capability", re.compile(r"no capability of the target is certain"), _Q_ATT),
    ("policy-unresolved", re.compile(r"policy value unresolved:"), _Q_ATT),
    ("attached-unresolved", re.compile(r"attached policy not resolved|inline policy document not resolved|policy document not resolved"), _Q_ATT),
    ("identity-policy", re.compile(r"identity policy not proven|identity policy allows sts:AssumeRole"), _Q_ATT),
    ("managed-policy", re.compile(r"managed policy ARN not resolved|policy ARN is not an AWS managed policy|managed policy not resolved"), _Q_DOC),
    ("policy-doc-proven", re.compile(r"policy document not proven"), _Q_DOC),
    ("trust-not-proven", re.compile(r"trust not proven"), _Q_TRUST),
    ("trust-policy-unresolved", re.compile(r"trust policy not resolved|trust principal unresolved"), _Q_TRUST),
    ("trusted-principal", re.compile(r"the trusted principal is not resolved|the trusted principal's account id is unresolved"), _Q_TRUST),
    ("trust-action", re.compile(r"sts:AssumeRole is matched only through an unresolved or wildcard action"), _Q_TRUST),
    ("principal", re.compile(r"the principal is not resolved"), _Q_RES),
    ("resource-policy", re.compile(r"resource policy not resolved|resource policy principal"), _Q_RES),
    ("action-list", re.compile(r"the action list is matched only through an unresolved or wildcard action"), _Q_ATT),
    ("deny-overlap", re.compile(r"an overlapping Deny statement is not evaluated"), _Q_CODE),
    ("link", re.compile(r"workload-to-role link not proven"), _Q_CTX),
    ("several-values", re.compile(r"a policy value has several possible values|has several possible values|has several candidate values"), _Q_CTX),
    ("launch-template", re.compile(r"launch_template this instance uses does not resolve"), _Q_CODE),
    ("hrd-value", re.compile(r"inline server_side_encryption_configuration unresolved|redacted_fields has a value that did not resolve|has a value that did not resolve"), _Q_CTX),
    ("account-proven", re.compile(r"account not proven"), _Q_ACCT),
]


# bind kind of an escalation entry -> the fixed read-only listing of the live objects a wildcard Resource reaches
_LIST_CMDS: dict[str, tuple[str, ...]] = {
    "policy": ("aws", "iam", "list-policies", "--scope", "Local"),
    "role": ("aws", "iam", "list-roles"),
    "principal": ("aws", "iam", "list-roles"),
    "other-user": ("aws", "iam", "list-users"),
    "group": ("aws", "iam", "list-groups"),
}
_CONTEXT_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._-]{0,127}", re.ASCII)
SIMULATE_NOTE = ("simulate; implicitDeny with MissingContextValues is unresolved (supply the key), not denied; "
                 "`infragraph-slicer settle-simulate <output.json>` reads the result")


# global condition keys whose simulate type is not `string` (keys arrive lower-cased); everything else is a string
_CONTEXT_TYPES = {
    "aws:sourceip": "ip", "aws:multifactorauthpresent": "boolean", "aws:securetransport": "boolean",
    "aws:viaawsservice": "boolean", "aws:principalisawsservice": "boolean", "aws:multifactorauthage": "numeric",
    "aws:currenttime": "date", "aws:tokenissuetime": "date", "aws:epochtime": "date",
}


def _context_type(key: str) -> str:
    return _CONTEXT_TYPES.get(key.lower(), "string")


def simulate_step(on: str, sim: tuple[str, ...], keys: Iterable[str], question: str = unresolved.CONTEXT) -> Step:
    """The simulate line with one --context-entries placeholder per Condition key of the granting statement. A key that
    is not a plain condition key name is left out and said so, never put into the argv."""
    good: list[str] = []
    bad = 0
    for key in dict.fromkeys(keys):
        if _CONTEXT_KEY_RE.fullmatch(key):
            good.append(f"ContextKeyName={key},ContextKeyValues=VALUE,ContextKeyType={_context_type(key)}")
        else:
            bad += 1
    cmd = (*sim, "--context-entries", *good) if good else sim
    note = SIMULATE_NOTE if good or not bad else "simulate"
    if good:
        note += "; replace each VALUE with the request context you want to test"
    if bad:
        note += f"; {bad} condition key(s) are not a plain condition key name and are left out (see the statement)"
    return command(on, cmd, note, question=question)


_TG_LABELS = {"tg-get-env", "tg-account-id", "tg-missing", "tg-dependency", "var"}
_REF_LABELS = {"module", "data", "account", "after-apply", "prefix-list"}
_CODE_LABELS = {"function", "iteration", "malformed", "expression", "credential-use", "repeat", "left-out",
                "omitted", "target", "deny-overlap", "launch-template"}
_ARM_LABELS = {"inferred-account", "service-principal", "bucket-ref", "federated", "target-wildcard", "link", "account-proven"}
_POLICY_LABELS = {"principal", "resource-policy"}
_ROLE_ARN_RE = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/(?:[\w+=,.@-]+/)*([\w+=,.@-]{1,64})", re.ASCII)
_CTX_LABELS = {"scope", "credential", "several-values", "hrd-value"}
_NO_DIRECT_STEP = {"no-capability", "policy-unresolved", "attached-unresolved", "identity-policy", "managed-policy",
                   "policy-doc-proven", "trust-not-proven", "trust-policy-unresolved", "trusted-principal",
                   "trust-action", "action-list", "principal", "resource-policy", "account-proven"}
_CODE_TEXTS: dict[str, tuple[str, str]] = {
    "function": ("{ref}", "{ref} is evaluated when Terraform runs, not stored anywhere; {note}"),
    "iteration": ("{ref}", "{ref} is indexed by an each or count key that is not bound where this value is read, or whose collection "
                           "does not resolve; read the same value for one literal instance, or settle the collection; {note}"),
    "malformed": ("policy value", "the policy value has the wrong type for its field, so there is nothing live to read; fix the source; {note}"),
    "expression": ("{ref}", "the expression {ref} is not a reference that can be looked up; {note}"),
    "credential-use": ("what the stored credential opens", "the grant to read it is proven; which identity or system the secret's value "
                                                           "unlocks is not in the code, so look up its consumers and rotate it if unsure; {note}"),
    "repeat": ("repeat expansion", "the for_each or count behind this resource does not resolve or is over the expansion budget; "
                                   "settle its collection (var or module output); {note}"),
    "left-out": ("unreadable files", "fix the files listed under Coverage (parse errors, size limits) and re-run sync; {note}"),
    "omitted": ("omitted targets", "the omitted identities are named in access.omitted_targets of `infragraph-slicer exposure --format json` "
                                    "(first 50; the count is exact); {note}"),
    "target": ("target of {ref}", "the granting statement is literal, but the code defines no target of the kind this entry needs that its "
                                   "Resource binds to; listing live objects shows what exists but not whether this code binds it; {note}"),
    "deny-overlap": ("overlapping Deny", "overlapping Deny statements are not evaluated here; read the policy document and evaluate the "
                                          "overlap by hand; {note}"),
    "launch-template": ("launch template", "the launch_template this instance uses does not resolve to a launch template in this code; {note}"),
}


def _step_for_tg(label: str, ref: str, question: str) -> Step:
    if label == "tg-get-env":
        return Step(INPUT, ref, text=f"{ref} comes from get_env(...): re-run sync with --tg-env NAME=VALUE (NAME is in the stack's get_env call; "
                                     f"`show` on the stack's var prints the input line)", question=question)
    if label == "tg-account-id":
        return Step(INPUT, ref, text=f"{ref} comes from get_aws_account_id(), read at run time: pass the account with --tg-env or set "
                                     f"allowed_account_ids on the stack's aws provider", question=question)
    if label == "tg-missing":
        return Step(INPUT, ref, text=f"{ref} reads an include or locals attribute that is not there: `show` on the stack's var prints "
                                     f"the input line and the include file:line to fix", question=question)
    if label == "tg-dependency":
        return Step(INPUT, ref, text=f"{ref} comes from a Terragrunt dependency output: sync the dependency stack, or read the output "
                                     f"value {TRUSTED_STATE}", question=question)
    return none(ref, f"{ref} has no default and nothing in the code passes it; its value is set outside the code (tfvars, "
                     f"workspace, CI). Supply it by syncing a plan JSON you trust (sync --plan)", question=question)


def _module_ref_step(ref: str, question: str) -> Step:
    head, _, _out = ref.rpartition(".")
    module = head if head and _MODULE_RE.fullmatch(head) else ref
    if _MODULE_RE.fullmatch(module):
        return Step(INPUT, ref, text=f"read the resources of {module} {TRUSTED_STATE}; the output's value is the expression in "
                                     f"the module's source", question=question)
    return none(ref, f"{ref} is not a plain module reference, so nothing is read for it", question=question)


def _data_ref_step(ref: str, question: str) -> Step:
    parts = ref.split(".")
    if len(parts) >= 2 and parts[1] == "aws_caller_identity":
        return command(ref, GET_CALLER, "the account of the credentials you run with", question=question)
    return state_step(ref, ".".join(parts[:3]), question=question)


def _account_ref_step(ref: str, question: str) -> Step:
    if ref.startswith("data.aws_caller_identity"):
        return command(ref, GET_CALLER, "the account of the credentials you run with; the code decides it only through allowed_account_ids",
                       question=question)
    return command(ref, GET_CALLER, "the account of the credentials you run with", question=question)


def _prefix_ref_step(ref: str, question: str) -> Step:
    if _PREFIX_LIST_RE.fullmatch(ref):
        return command(ref, ("aws", "ec2", "get-managed-prefix-list-entries", "--prefix-list-id", ref), question=question)
    return none(ref, f"{ref} is not a plain prefix list id", question=question)


def _step_for_ref(label: str, ref: str, question: str) -> Step:
    if label == "module":
        return _module_ref_step(ref, question)
    if label == "data":
        return _data_ref_step(ref, question)
    if label == "account":
        return _account_ref_step(ref, question)
    if label == "after-apply":
        head = ref.rpartition(".")[0]
        return state_step(ref, head if _ADDR_RE.fullmatch(head) else ref, question=question)
    return _prefix_ref_step(ref, question)


def _step_for_code(label: str, ref: str, question: str) -> Step:
    on_fmt, why_fmt = _CODE_TEXTS[label]
    on = on_fmt.format(ref=ref or "the entry")
    why = why_fmt.format(ref=ref, note=CODE_NOTE)
    return none(on, why, question=question)


def _step_for_inferred(ref: str, question: str) -> Step:
    found = re.search(r"(?:^|/)(\d{12})(?:/|$)", ref)
    if found is None:
        return none("account of the stack", f"no 12-digit account in {safe_inline(ref, 80)}", question=question)
    return command("account of the stack", GET_CALLER, f"run with the stack's credentials; the path names {found.group(1)}, "
                   "and only allowed_account_ids or assume_role on the provider decides it", question=question)


def _step_for_wildcard(ref: str, question: str) -> Step:
    argv = _LIST_CMDS.get(ref)
    if argv is not None:
        return command(f"{ref}s the wildcard covers", argv, "read-only listing: the live objects the statement's wildcard Resource reaches, "
                                                           "whether or not this code defines them", question=question)
    return none(f"{ref}s the wildcard covers", "the wildcard Resource covers objects outside this code; list them with the service's list API",
                question=question)


def _step_for_arm(label: str, ref: str, finding: Any, question: str) -> Step:
    if label == "inferred-account":
        return _step_for_inferred(ref, question)
    if label == "service-principal":
        return none("service principal scoping", "the statement itself lacks aws:SourceArn or aws:SourceAccount, a live read would show "
                                                  "the same; add the condition", question=question)
    if label == "bucket-ref":
        return none("bucket reference", "the bucket named by the configuration is an unresolved expression; settle that expression "
                                        "(its address is in the reason) and the configuration's bucket follows", question=question)
    if label == "federated":
        anchor = getattr(finding, "anchor", "")
        return state_step(f"trust of {anchor}", anchor, question=question)
    if label == "target-wildcard":
        return _step_for_wildcard(ref, question)
    if label == "link":
        anchor = getattr(finding, "anchor", "")
        if anchor:
            return link_step(anchor)
        return none("role of the workload", "the workload's role is not proven; read what the stack applied " + TRUSTED_STATE, question=question)
    return command("account of the stack", GET_CALLER, "the account of the credentials you run with", question=question)


def _step_for_policy(label: str, ref: str, question: str) -> Step:
    if label == "principal":
        return none("resource policy principal", "the resource policy's principal is not resolved; read the bucket or key policy and compare "
                                                  "its principal with the code", question=question)
    return none("resource policy", "the resource policy is not resolved; read the bucket or key policy live and compare it with the code",
                question=question)


def _step_for_scope_or_credential(label: str, question: str, sim: tuple[str, ...], keys: tuple[str, ...]) -> Step:
    if label == "scope":
        on, why = "condition or scope", "a Condition narrows the grant and no read-only command evaluates a condition without request context"
    else:
        on, why = "stored credential read", "whether the role may read the stored credential depends on a grant not proven here"
    if sim:
        return simulate_step(on, sim, keys, question=question)
    return none(on, why, question=question)


def _step_for_ctx(label: str, ref: str, question: str, sim: tuple[str, ...], keys: tuple[str, ...]) -> Step:
    if label in ("scope", "credential"):
        return _step_for_scope_or_credential(label, question, sim, keys)
    if label == "several-values":
        return none("possible values", f"{ref or 'the value'} has several possible values; supply the one value with a plan or state JSON "
                                        "you trust (sync --plan or sync --state)", question=question)
    return none("value of the configuration", "the configuration or field value did not resolve; supply its address with a plan or state "
                                               "JSON you trust (sync --plan or sync --state)", question=question)


def _step_for(label: str, ref: str, finding: Any, question: str) -> Step | None:
    if label in _NO_DIRECT_STEP:
        return None
    if label in _TG_LABELS:
        return _step_for_tg(label, ref, question)
    if label in _REF_LABELS:
        return _step_for_ref(label, ref, question)
    if label in _CODE_LABELS:
        return _step_for_code(label, ref, question)
    if label in _ARM_LABELS:
        return _step_for_arm(label, ref, finding, question)
    if label in _POLICY_LABELS:
        return _step_for_policy(label, ref, question)
    access = getattr(finding, "access", None) or {}
    return _step_for_ctx(label, ref, question, tuple(access.get("simulate_cmd") or ()),
                         tuple(access.get("condition_keys") or ()))


_STRUCTURED = ("trust not proven", "workload-to-role link not proven")


def _hit_question(label: str, default: str, ref: str) -> str:
    if label == "data" and ref.startswith("data.aws_caller_identity"):
        return unresolved.ACCOUNT
    return default


def _reason_hits(reason: str) -> list[tuple[int, str, str, str]]:
    hits: list[tuple[int, str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for label, pattern, question in _PATTERNS:
        for match in pattern.finditer(reason):
            ref = match.groupdict().get("ref") or ""
            if (label, ref) not in seen:
                seen.add((label, ref))
                hits.append((match.start(), label, ref, question))
    hits.sort(key=lambda hit: hit[0])
    return hits


def questions_for_reason(reason: str) -> tuple[str, ...]:
    out: list[str] = []
    for _pos, label, ref, default in _reason_hits(reason or ""):
        question = _hit_question(label, default, ref)
        if question not in out:
            out.append(question)
    return tuple(out) or (unresolved.CONTEXT,)


def from_reason(reason: str, finding: Any) -> list[Step]:
    """Every settle step the reason text names, in reading order, without repeats."""
    steps: list[Step] = []
    for _pos, label, ref, default in _reason_hits(reason):
        question = _hit_question(label, default, ref)
        step = _step_for(label, ref, finding, question)
        if step is not None:
            steps.append(step)
    return steps


def _gaps(finding: Any) -> list[dict[str, Any]]:
    access = getattr(finding, "access", None) or {}
    return [gap for gap in (access.get("gaps") or ()) if isinstance(gap, dict)]


def _trust_answer(finding: Any) -> Step:
    for gap in _gaps(finding):
        resource = gap.get("resource")
        if gap.get("question") == "trust_unresolved" and resource:
            return trust_step(str(resource), str(resource), question=unresolved.TRUST)
    found = _ROLE_ARN_RE.search(getattr(finding, "possible_reason", "") or "")
    name = found.group(1) if found else None
    return trust_step(name, getattr(finding, "anchor", "") or "the role")


def _policy_arn_from_gap(gap: dict[str, Any]) -> str:
    cmd = gap.get("settle_cmd") or ()
    if len(cmd) == 5 and list(cmd[:4]) == ["aws", "iam", "get-policy", "--policy-arn"]:
        return str(cmd[4])
    if gap.get("question") == "managed_policy_unknown":
        return str(gap.get("resource") or "")
    return ""


def _missing_identity_step(question: str) -> Step:
    return none("attached policy listing", "the identity's name is not a literal in the code; read it from the plan or state first",
                question=question)


def _permission_kind(cmd: Iterable[str]) -> str:
    if _flag("user-name") in cmd:
        return "user"
    if _flag("group-name") in cmd:
        return "group"
    return "role"


def _permission_list_step(gap: dict[str, Any]) -> Step | None:
    if gap.get("question") != "permission_unresolved":
        return None
    resource = gap.get("resource")
    if not isinstance(resource, str) or resource.startswith("-") or _NAME_RE.fullmatch(resource) is None:
        return None
    cmd = tuple(gap.get("settle_cmd") or ())
    kind = _permission_kind(cmd)
    return command(f"policies attached to {resource}", _ATTACHED_CMDS[kind] + (resource,),
                   "run in the account that owns the identity", question=unresolved.ATTACHMENTS)


def _attachments_answer(finding: Any, question: str) -> list[Step]:
    steps: list[Step] = []
    arn = ""
    for gap in _gaps(finding):
        arn = arn or _policy_arn_from_gap(gap)
        step = _permission_list_step(gap) if question == unresolved.ATTACHMENTS and not steps else None
        if step is not None:
            steps.append(step)
    if question == unresolved.ATTACHMENTS and not steps:
        steps.append(_missing_identity_step(question))
    steps.append(drift_step(question))
    if arn:
        steps.append(policy_fallback_step(arn, question=unresolved.POLICY_DOCUMENT))
    return steps


def _resource_policy_answer(finding: Any) -> Step:
    for gap in _gaps(finding):
        cmd = gap.get("settle_cmd")
        if gap.get("question") == "resource_policy_unresolved" and cmd:
            return command(f"resource policy of {gap.get('resource') or 'the resource'}", tuple(cmd),
                           "run in the account that owns the resource", question=unresolved.RESOURCE_POLICY)
    return none("resource policy", "read the bucket or key policy live and compare it with the code", question=unresolved.RESOURCE_POLICY)


def _context_answer() -> Step:
    return none("context", "the reason names a value or condition set outside the code; no single AWS read settles it. Supply the value "
                          "with sync --plan or --state, or simulate the request with infragraph-slicer settle-simulate",
                question=unresolved.CONTEXT)


def _synthesize(question: str, finding: Any) -> list[Step]:
    if question == unresolved.CODE:
        return [none("infragraph evaluation limit", CODE_NOTE, question=unresolved.CODE)]
    if question == unresolved.TRUST:
        return [_trust_answer(finding)]
    if question in (unresolved.ATTACHMENTS, unresolved.POLICY_DOCUMENT):
        return _attachments_answer(finding, question)
    if question == unresolved.ACCOUNT:
        return [command("account of the stack", GET_CALLER, "the account of the credentials you run with", question=unresolved.ACCOUNT)]
    if question == unresolved.RESOURCE_POLICY:
        return [_resource_policy_answer(finding)]
    return [_context_answer()]


def _coverage_steps(unique: list[Step], questions: tuple[str, ...]) -> list[Step]:
    picked: list[Step] = []
    for question in questions:
        for step in unique:
            if step.question == question:
                picked.append(step)
                break
    return picked


def _pad_steps(picked: list[Step], ordered: list[Step]) -> None:
    for step in ordered:
        if len(picked) >= MAX_STEPS:
            break
        if step not in picked:
            picked.append(step)


def _select_steps(steps: list[Step], questions: tuple[str, ...], fallback: Step | None) -> list[Step]:
    unique: list[Step] = []
    for step in steps:
        if step not in unique:
            unique.append(step)
    if not unique:
        unique = [fallback or _context_answer()]
    picked = _coverage_steps(unique, questions)
    padded = list(picked)
    ordered = sorted(unique, key=lambda s: s.kind == NONE)
    _pad_steps(padded, ordered)
    extra = [step for step in ordered if step in padded and step not in picked]
    result = sorted(picked + extra, key=lambda s: s.kind == NONE)
    return result if len(questions) > MAX_STEPS else result[:MAX_STEPS]


def _add_answers(steps: list[Step], questions: tuple[str, ...], finding: Any, fallback: Step | None) -> None:
    for question in questions:
        if fallback is not None and question == unresolved.CONTEXT:
            continue
        if not any(step.question == question for step in steps):
            steps.extend(_synthesize(question, finding))


def complete(finding: Any) -> None:
    """Fill finding.settle for a possible finding: structured steps first, then the reason's own phrases; every question the
    reason asks is covered, and an unrecognised reason gets one explicit none that quotes it."""
    if finding.confidence != "possible":
        finding.settle = []
        return
    reason = finding.possible_reason or ""
    hits = _reason_hits(reason)
    questions = questions_for_reason(reason) if hits else (unresolved.CONTEXT,)
    steps: list[Step] = list(finding.settle)
    if hits:
        steps.extend(from_reason(reason, finding))
    fallback = None if hits else none(FALLBACK_ON, f"{reason} is not a reference that can be looked up", question=unresolved.CONTEXT)
    _add_answers(steps, questions, finding, fallback)
    if fallback is not None:
        steps.append(fallback)
    finding.settle = _select_steps(steps, questions, None)


def group_line(members: Iterable[Any]) -> str:
    """One line for a group of possible findings: the first command or input any member carries (the top reason's
    members first), else the gap command the access layer built, else the explicit none. Never empty for possible members."""
    possible = [m for m in members if m.confidence == "possible"]
    if not possible:
        return ""
    from collections import Counter
    top = Counter(m.possible_reason for m in possible).most_common(1)[0][0]
    ordered = [m for m in possible if m.possible_reason == top] + [m for m in possible if m.possible_reason != top]
    for m in ordered:
        for step in m.settle:
            if step.kind != NONE:
                return "settle: " + step.render()
    for m in ordered:
        for gap in (m.access or {}).get("gaps", ()):
            cmd = gap.get("settle_cmd") or (gap.get("settle_cmds") or [None])[0]
            if cmd:
                return "settle: `" + safe_inline(" ".join(str(a) for a in cmd), 400) + "`"
    for m in ordered:
        for step in m.settle:
            return "settle: " + step.render()
    return "settle: " + NO_PREFIX + "no step was derived for this finding"
