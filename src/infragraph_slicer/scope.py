"""Scope tag for a finding: prod, nonprod or unknown, with the evidence for it.

Tagging never removes a finding; only the markdown view filters on it. "unknown" is a real answer and is never
treated as nonprod. Path evidence needs an environment segment right next to a 12-digit account segment
(aws/prod/<acct>/...), so a stray "test" or "prod" directory proves nothing.
"""
from __future__ import annotations

import re

PROD_TOKENS = frozenset({"prod", "production", "prd"})
NONPROD_TOKENS = frozenset({"nonprod", "non-prod", "dev", "development", "stg", "stage", "staging", "test", "qa", "uat", "sandbox"})
_ACCOUNT_RE = re.compile(r"\d{12}", re.ASCII)


def infer_scope(file: str, line: int, account: str | None, prod_accounts: set[str], *, account_required: bool = False) -> tuple[str, str]:
    """(scope, evidence). A named --prod account list decides when the finding's account is known. A finding about a
    target account (account_required) whose target is not known is unknown under a named list: its source path does
    not say where the target lives."""
    if prod_accounts and account:
        if account in prod_accounts:
            return "prod", f"account {account} is in --prod"
        return "nonprod", f"account {account} is not in --prod"
    if prod_accounts and account_required:
        return "unknown", "target account not resolved, so --prod cannot place it"
    segments = [s.lower() for s in file.replace("\\", "/").split("/")[:-1]]
    kinds: set[str] = set()
    for i, seg in enumerate(segments):
        kind = "prod" if seg in PROD_TOKENS else "nonprod" if seg in NONPROD_TOKENS else ""
        if not kind:
            continue
        near = segments[max(0, i - 1):i] + segments[i + 1:i + 2]
        if any(_ACCOUNT_RE.fullmatch(n) for n in near):
            kinds.add(kind)
    where = f"{file}:{line}"
    if kinds == {"prod"}:
        return "prod", f"inferred from path {where}: prod segment next to an account id"
    if kinds == {"nonprod"}:
        return "nonprod", f"inferred from path {where}: nonprod segment next to an account id"
    if kinds:
        return "unknown", f"conflicting prod and nonprod path segments in {where}"
    return "unknown", f"no prod or nonprod segment next to an account id in {where}" if file else "no source path"
