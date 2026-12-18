"""Read-only live IAM read for `drift`: exactly two aws CLI calls, scrubbed environment, 0600 snapshot."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .safe_text import safe_inline

STS_TIMEOUT = 30.0
IAM_TIMEOUT = 180.0
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
ALLOWED_CALLS: frozenset[tuple[str, str]] = frozenset(
    {("sts", "get-caller-identity"), ("iam", "get-account-authorization-details")}
)
_ENV_EXACT = frozenset(
    {
        "PATH", "HOME", "AWS_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_REGION",
        "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_CA_BUNDLE",
        "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
    }
)
_ENV_PREFIX = ("AWS_SSO",)
_PROFILE_RE = re.compile(r"^[A-Za-z0-9_.@+-]{1,64}$")
_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
_ACCOUNT_RE = re.compile(r"^\d{12}$")
_AUTH_HINT = re.compile(
    r"AccessDenied|UnauthorizedOperation|ExpiredToken|InvalidClientTokenId|Unable to locate credentials|"
    r"could not be found|SignatureDoesNotMatch|AuthFailure"
)
_SSO_HINT = re.compile(r"retrieving token from sso|Token has expired|UnauthorizedSSOTokenError|SSO session", re.IGNORECASE)

Runner = Callable[[list[str], dict[str, str], float], tuple[int, str, str]]


class DriftRunError(Exception):
    """The live check could not run (exit 2)."""


def account_arg(value: str) -> str:
    if not _ACCOUNT_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("account must be exactly 12 digits")
    return value


def scrubbed_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    source = os.environ if environ is None else environ
    out: dict[str, str] = {}
    for key, value in source.items():
        if key.startswith("AWS_ENDPOINT_URL"):
            continue  # an endpoint override could send the credentials elsewhere (kept even if the allowlist widens)
        if key in _ENV_EXACT or key.startswith(_ENV_PREFIX):
            out[key] = value
    return out


def default_runner(argv: list[str], env: dict[str, str], timeout: float) -> tuple[int, str, str]:
    done = subprocess.run(
        argv, shell=False, env=env, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
    )
    return done.returncode, done.stdout, done.stderr


def _flags(profile: str | None, region: str | None) -> list[str]:
    flags = ["--output", "json"]
    if profile is not None:
        if not _PROFILE_RE.fullmatch(profile) or profile.startswith("-"):
            raise DriftRunError(f"invalid --profile {safe_inline(profile, 40)!r}")
        flags += ["--profile", profile]
    if region is not None:
        if not _REGION_RE.fullmatch(region):
            raise DriftRunError(f"invalid --region {safe_inline(region, 40)!r}")
        flags += ["--region", region]
    return flags


def _sts_argv(profile: str | None, region: str | None) -> list[str]:
    return ["aws", "sts", "get-caller-identity", *_flags(profile, region)]


def _iam_argv(profile: str | None, region: str | None) -> list[str]:
    return ["aws", "iam", "get-account-authorization-details", *_flags(profile, region)]


def _run(runner: Runner, argv: list[str], env: dict[str, str], timeout: float) -> str:
    if len(argv) < 3 or argv[0] != "aws" or (argv[1], argv[2]) not in ALLOWED_CALLS:
        raise DriftRunError(f"refusing to run {safe_inline(' '.join(argv[:3]), 80)!r}: not an allowed call")
    try:
        rc, out, err = runner(argv, env, timeout)
    except FileNotFoundError:
        raise DriftRunError("aws CLI not found on PATH; install it or use --from <snapshot.json>") from None
    except subprocess.TimeoutExpired:
        raise DriftRunError(f"aws {argv[1]} {argv[2]} timed out after {timeout:g}s") from None
    except OSError as exc:
        raise DriftRunError(f"could not run aws: {safe_inline(exc, 120)}") from None
    if rc != 0:
        raise DriftRunError(_failure(argv, err))
    if len(out.encode("utf-8", "replace")) > MAX_OUTPUT_BYTES:
        raise DriftRunError(f"aws {argv[1]} output is larger than {MAX_OUTPUT_BYTES // (1024 * 1024)} MiB")
    return out


def _failure(argv: list[str], err: str) -> str:
    detail = safe_inline(err.strip(), 300)
    head = f"aws {argv[1]} {argv[2]} failed"
    if _SSO_HINT.search(err):
        profile = argv[argv.index("--profile") + 1] if "--profile" in argv[:-1] else None  # validated by _flags
        login = (
            f"aws sso login --profile {profile}"
            if profile
            else "aws sso login (for the profile in AWS_PROFILE; pass drift --profile <name> to name one)"
        )
        return f"{head}: {detail}. The SSO session has expired. Run: {login}"
    if _AUTH_HINT.search(err):
        if argv[1] == "iam":
            return (
                f"{head}: {detail}. The caller needs iam:GetAccountAuthorizationDetails "
                "(included in the SecurityAudit and ReadOnlyAccess managed policies)."
            )
        return f"{head}: {detail}. Check the credentials or --profile."
    return f"{head}: {detail}"


def read_caller_account(out: str) -> str:
    try:
        data = json.loads(out)
    except ValueError:
        raise DriftRunError("sts get-caller-identity did not return JSON") from None
    account = data.get("Account") if isinstance(data, dict) else None
    if not isinstance(account, str) or not _ACCOUNT_RE.fullmatch(account):
        raise DriftRunError("sts get-caller-identity returned no valid 12-digit Account")
    return account


def fetch_snapshot(
    account: str,
    profile: str | None = None,
    region: str | None = None,
    runner: Runner = default_runner,
    environ: Mapping[str, str] | None = None,
    sts_timeout: float = STS_TIMEOUT,
    iam_timeout: float = IAM_TIMEOUT,
) -> dict[str, Any]:
    """Two read-only calls: who am I, then the account's IAM. The IAM call is never made for another account."""
    sts_argv = _sts_argv(profile, region)
    iam_argv = _iam_argv(profile, region)  # validates profile/region before anything runs
    env = scrubbed_env(environ)
    caller = read_caller_account(_run(runner, sts_argv, env, sts_timeout))
    if caller != account:
        raise DriftRunError(f"caller account {caller} is not --account {account}; no IAM call was made")
    out = _run(runner, iam_argv, env, iam_timeout)
    try:
        data = json.loads(out)
    except (ValueError, RecursionError):
        raise DriftRunError("iam get-account-authorization-details did not return JSON") from None
    if not isinstance(data, dict):
        raise DriftRunError("iam get-account-authorization-details did not return a JSON object")
    return data


def write_snapshot(raw: dict[str, Any], out_dir: Path | str, account: str) -> Path:
    """Write the raw IAM JSON (policy text: sensitive) mode 0600, refusing to follow a symlink."""
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"drift-{account}.json"
    if path.is_symlink():
        raise DriftRunError(f"{path} is a symlink; refusing to write the snapshot through it")
    # write a fresh private file beside the target and rename it over the path: a hardlink or symlink planted at the
    # path is replaced, never written through, and no other file's content or mode is touched
    fd, tmp = tempfile.mkstemp(prefix=".drift-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(raw, handle, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path
