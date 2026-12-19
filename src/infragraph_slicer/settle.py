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

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind, "for": safe_inline(self.on, 160)}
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


def none(on: str, why: str) -> Step:
    return Step(NONE, on, text=why)


def command(on: str, cmd: tuple[str, ...], note: str = "") -> Step:
    return Step(COMMAND, on, cmd, note)


def trust_step(role_name: str | None, role_id: str) -> Step:
    """Read the role's trust policy: the one command that settles "who may assume it"."""
    on = f"trust of {role_id}"
    if isinstance(role_name, str) and not role_name.startswith("-") and _NAME_RE.fullmatch(role_name):
        return command(on, ("aws", "iam", "get-role", "--role-name", role_name, "--query", "Role.AssumeRolePolicyDocument"),
                       "run in the account that owns the role")
    return none(on, f"the name of {role_id} is not a literal in the code (known only after apply); read it from the plan or state first")


TRUSTED_STATE = ("from a state or plan JSON you trust (for example `terraform show -json` output you produced from a trusted "
                 "checkout; this tool never runs terraform or terragrunt in the scanned stack) and pass it with sync --state "
                 "(or --plan)")


def state_step(on: str, address: str) -> Step:
    """What the stack applied at <address>: an input read from state the user trusts, never a command run in the stack."""
    if not address.startswith("-") and _ADDR_RE.fullmatch(address):
        return Step(INPUT, on, text=f"read {address} {TRUSTED_STATE}")
    return none(on, f"{safe_inline(address, 80)} is not a plain resource address, so nothing is read for it")


def link_step(workload_id: str) -> Step:
    return state_step(f"role of {workload_id}", workload_id)


# ---- the reason text: phrases of unresolved.phrase and the fixed reasons the rules write ----

_REF = r"(?P<ref>[^\s;()]+)"
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("tg-get-env", re.compile(rf"{_REF} is fed by a Terragrunt input from get_env\(\.\.\.\)")),
    ("tg-account-id", re.compile(rf"{_REF} is fed by get_aws_account_id\(\)")),
    ("tg-missing", re.compile(rf"{_REF} is fed by a Terragrunt input that reads an include or locals attribute that is missing")),
    ("tg-dependency", re.compile(rf"{_REF} is fed by a Terragrunt dependency output that does not resolve")),
    ("var", re.compile(rf"{_REF} has no value \(no default; (?:no caller or input passes it|no Terragrunt input passes it)\)")),
    ("module", re.compile(rf"{_REF} is unresolved \(module output not resolved\)")),
    ("data", re.compile(rf"{_REF} is a data source \(read at plan time\)")),
    ("account", re.compile(rf"{_REF} is unresolved \(account not decided\)")),
    ("inferred-account", re.compile(r"account inferred from path (?P<ref>[\w./-]{1,200})")),
    ("after-apply", re.compile(rf"{_REF} is known after apply")),
    ("function", re.compile(r"function (?P<ref>[\w-]+\(\.\.\.\)|call) cannot be evaluated here")),
    ("iteration", re.compile(rf"{_REF} depends on a for_each or count that does not resolve")),
    ("malformed", re.compile(r"policy value has the wrong type")),
    ("expression", re.compile(r"expression (?P<ref>.{1,80}?) is unresolved")),
    ("prefix-list", re.compile(r"prefix list (?P<ref>pl-[0-9a-f]+) is not resolved")),
    ("service-principal", re.compile(r"service principal without aws:SourceArn/aws:SourceAccount scoping")),
    ("bucket-ref", re.compile(r"may apply to this bucket \(its bucket reference")),
    ("omitted", re.compile(r"more reachable identities carry ranked capabilities but are not named here")),
    ("target-wildcard", re.compile(r"no bindable target in code for (?P<entry>[\w-]+) \(Resource is a wildcard: it also covers every (?P<ref>[\w-]+) in the account")),
    ("target", re.compile(r"(?:resource target not proven|no bindable target in code)(?! for [\w-]+ \(Resource is a wildcard)(?: for (?P<ref>[\w-]+))?")),
    ("scope", re.compile(r"condition or scope not proven")),
    ("credential", re.compile(r"stored credential read not proven")),
    ("credential-use", re.compile(r"stored credential is readable but what it opens is not in this code")),
    ("repeat", re.compile(r"repeat expansion unresolved or truncated")),
    ("left-out", re.compile(r"some files were left out of the scan")),
    ("federated", re.compile(r"(?:federated principal|sub condition) in the trust statement at")),
    ("no-capability", re.compile(r"no capability of the target is certain")),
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


def simulate_step(on: str, sim: tuple[str, ...], keys: Iterable[str]) -> Step:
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
    return command(on, cmd, note)


def _step_for(label: str, ref: str, finding: Any) -> Step | None:
    access = getattr(finding, "access", None) or {}
    sim = tuple(access.get("simulate_cmd") or ())
    keys = tuple(access.get("condition_keys") or ())
    if label == "tg-get-env":
        return Step(INPUT, ref, text=f"{ref} comes from get_env(...): re-run sync with --tg-env NAME=VALUE (NAME is in the stack's get_env call; "
                                     f"`show` on the stack's var prints the input line)")
    if label == "inferred-account":
        found = re.search(r"(?:^|/)(\d{12})(?:/|$)", ref)
        if found is None:
            return none("account of the stack", f"no 12-digit account in {safe_inline(ref, 80)}")
        return command("account of the stack", GET_CALLER, f"run with the stack's credentials; the path names {found.group(1)}, "
                       "and only allowed_account_ids or assume_role on the provider decides it")
    if label == "tg-account-id":
        return Step(INPUT, ref, text=f"{ref} comes from get_aws_account_id(), read at run time: pass the account with --tg-env or set "
                                     f"allowed_account_ids on the stack's aws provider")
    if label == "tg-missing":
        return Step(INPUT, ref, text=f"{ref} reads an include or locals attribute that is not there: `show` on the stack's var prints "
                                     f"the input line and the include file:line to fix")
    if label == "tg-dependency":
        return Step(INPUT, ref, text=f"{ref} comes from a Terragrunt dependency output: sync the dependency stack, or read the output "
                                     f"value {TRUSTED_STATE}")
    if label == "var":
        return none(ref, f"{ref} has no default and nothing in the code passes it; its value is set outside the code (tfvars, "
                         f"workspace, CI). Supply it by syncing a plan JSON you trust (sync --plan)")
    if label == "module":
        head, _, _out = ref.rpartition(".")
        module = head if head and _MODULE_RE.fullmatch(head) else ref
        if _MODULE_RE.fullmatch(module):
            # a child module's output is not a root output: read what the module applied; the output's value is the expression
            # in the module's source
            return Step(INPUT, ref, text=f"read the resources of {module} {TRUSTED_STATE}; the output's value is the expression in "
                                         f"the module's source")
        return none(ref, f"{ref} is not a plain module reference, so nothing is read for it")
    if label == "data":
        parts = ref.split(".")
        addr = ".".join(parts[:3])
        if len(parts) >= 2 and parts[1] == "aws_caller_identity":
            return command(ref, GET_CALLER, "the account of the credentials you run with")
        return state_step(ref, addr)
    if label == "account":
        if ref.startswith("data.aws_caller_identity"):
            return command(ref, GET_CALLER, "the account of the credentials you run with; the code decides it only through allowed_account_ids")
        return command(ref, GET_CALLER, "the account of the credentials you run with")
    if label == "after-apply":
        head = ref.rpartition(".")[0]  # the attribute (arn, id, ...) is the last segment; the rest is the resource address
        return state_step(ref, head if _ADDR_RE.fullmatch(head) else ref)
    if label == "function":
        return none(ref, f"{ref} is evaluated when Terraform runs, not stored anywhere")
    if label == "iteration":
        return none(ref, f"{ref} is indexed by an each or count key that is not bound where this value is read, or whose collection does "
                         f"not resolve; read the same value for one literal instance, or settle the collection (the other unresolved "
                         f"reference on this finding)")
    if label == "malformed":
        return none("policy value", "the policy value has the wrong type for its field, so there is nothing live to read; fix the source")
    if label == "expression":
        return none(ref, f"the expression {ref} is not a reference that can be looked up")
    if label == "prefix-list":
        if _PREFIX_LIST_RE.fullmatch(ref):
            return command(ref, ("aws", "ec2", "get-managed-prefix-list-entries", "--prefix-list-id", ref))
        return none(ref, f"{ref} is not a plain prefix list id")
    if label == "service-principal":
        return none("service principal scoping", "the statement itself lacks aws:SourceArn or aws:SourceAccount, a live read would show "
                                                  "the same; add the condition")
    if label == "bucket-ref":
        return none("bucket reference", "the bucket named by the configuration is an unresolved expression; settle that expression "
                                        "(its address is in the reason) and the configuration's bucket follows")
    if label == "omitted":
        return Step(INPUT, "omitted targets", text="the omitted identities are named in access.omitted_targets of `infragraph-slicer exposure --format json` "
                                                          "(first 50; the count is exact)")
    if label == "target-wildcard":
        argv = _LIST_CMDS.get(ref)
        if argv is not None:
            return command(f"{ref}s the wildcard covers", argv, "read-only listing: the live objects the statement's wildcard Resource reaches, "
                                                               "whether or not this code defines them")
        return none(f"{ref}s the wildcard covers", "the wildcard Resource covers objects outside this code; list them with the service's list API")
    if label == "target":
        return none(f"target of {ref or 'the entry'}", "the granting statement is literal, but the code defines no target of the kind this entry "
                                                         "needs that its Resource binds to; whatever its Resource covers live (a wildcard covers "
                                                         "every object of that kind in the account) is outside this code, list it with the service's list API")
    if label == "scope":
        if sim:
            return simulate_step("condition or scope", sim, keys)
        return none("condition or scope", "a Condition narrows the grant and no read-only command evaluates a condition without request context")
    if label == "credential":
        if sim:
            return simulate_step("stored credential read", sim, keys)
        return none("stored credential read", "whether the role may read the stored credential depends on a grant not proven here")
    if label == "credential-use":
        return none("what the stored credential opens", "the grant to read it is proven; which identity or system the secret's value "
                                                         "unlocks is not in the code, so look up the secret's consumers and rotate it if unsure")
    if label == "repeat":
        return none("repeat expansion", "the for_each or count behind this resource does not resolve or is over the expansion budget; "
                                        "settle its collection (var or module output)")
    if label == "left-out":
        return Step(INPUT, "unreadable files", text="fix the files listed under Coverage (parse errors, size limits) and re-run sync")
    if label == "federated":
        anchor = getattr(finding, "anchor", "")
        return state_step(f"trust of {anchor}", anchor)
    if label == "no-capability":
        return None  # the capability reason names its own unresolved element; that is matched separately
    return None


_STRUCTURED = ("trust not proven", "workload-to-role link not proven")


def from_reason(reason: str, finding: Any) -> list[Step]:
    """Every settle step the reason text names, in reading order, without repeats."""
    hits: list[tuple[int, str, str]] = []
    for label, pattern in _PATTERNS:
        for match in pattern.finditer(reason):
            ref = match.groupdict().get("ref") or ""
            hits.append((match.start(), label, ref))
    hits.sort()
    steps: list[Step] = []
    seen: set[tuple[str, str]] = set()
    for _pos, label, ref in hits:
        if (label, ref) in seen:
            continue
        seen.add((label, ref))
        step = _step_for(label, ref, finding)
        if step is not None:
            steps.append(step)
    return steps


def complete(finding: Any) -> None:
    """Fill finding.settle for a possible finding: structured steps first, then the reason's own phrases; if the reason
    has neither, one explicit none that quotes it. Never leaves a possible finding without a step."""
    if finding.confidence != "possible":
        finding.settle = []
        return
    steps: list[Step] = list(finding.settle)
    steps.extend(from_reason(finding.possible_reason, finding))
    unique: list[Step] = []
    for step in steps:
        if step not in unique:
            unique.append(step)
    if not unique:
        unique = [none(FALLBACK_ON, f"{finding.possible_reason} is not a reference that can be looked up")]
    ordered = sorted(unique[:MAX_STEPS * 2], key=lambda s: s.kind == NONE)  # a way to settle comes before a statement that there is none
    finding.settle = ordered[:MAX_STEPS]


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
