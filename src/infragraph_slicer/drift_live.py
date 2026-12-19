"""Read-only live IAM read for `drift`: exactly two aws CLI calls, scrubbed environment, 0600 snapshot."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .live_model import SnapshotError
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

EMULATOR_ACCOUNT = "000000000000"
_EMULATOR_ENDPOINT_RE = re.compile(r"https://(?:127\.0\.0\.1|localhost):([0-9]{1,5})", re.ASCII)

Runner = Callable[[list[str], dict[str, str], float], tuple[int, str, str]]


class DriftRunError(Exception):
    """The live check could not run (exit 2)."""


@dataclass(frozen=True)
class Emulator:
    """An explicitly requested local AWS Emulator: loopback https endpoint plus the CA that signs it."""
    endpoint: str
    ca_bundle: str


def emulator_config(endpoint: str | None, ca_bundle: str | None) -> Emulator:
    """The only way to get an endpoint override into the aws calls: https on 127.0.0.1 or localhost with a port,
    no path, user info or query, and an existing CA file. Anything else is refused before a call is made."""
    match = _EMULATOR_ENDPOINT_RE.fullmatch(endpoint) if endpoint is not None else None
    if endpoint is None or match is None or not 1 <= int(match.group(1)) <= 65535:
        raise DriftRunError("--emulator-endpoint must be https://127.0.0.1:<port> or https://localhost:<port>")
    if not ca_bundle or not Path(ca_bundle).is_file():
        raise DriftRunError("--emulator-ca must name the emulator's CA certificate file")
    return Emulator(endpoint, str(Path(ca_bundle).resolve()))


def account_arg(value: str) -> str:
    if not _ACCOUNT_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("account must be exactly 12 digits")
    return value


def _emulator_env(source: Mapping[str, str], emulator: Emulator) -> dict[str, str]:
    """Nothing of the caller's AWS identity reaches the emulator: fixed dummy keys, the endpoint and CA, PATH/HOME, region."""
    region = source.get("AWS_REGION") or source.get("AWS_DEFAULT_REGION") or ""
    return {
        **{k: source[k] for k in ("PATH", "HOME") if k in source},
        "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test",
        "AWS_REGION": region if _REGION_RE.fullmatch(region) else "us-east-1",
        "AWS_ENDPOINT_URL": emulator.endpoint, "AWS_CA_BUNDLE": emulator.ca_bundle,
    }


def scrubbed_env(environ: Mapping[str, str] | None = None, emulator: Emulator | None = None) -> dict[str, str]:
    source = os.environ if environ is None else environ
    if emulator is not None:
        return _emulator_env(source, emulator)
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
    emulator: Emulator | None = None,
) -> dict[str, Any]:
    """Two read-only calls: who am I, then the account's IAM. The IAM call is never made for another account."""
    sts_argv = _sts_argv(profile, region)
    iam_argv = _iam_argv(profile, region)  # validates profile/region before anything runs
    if emulator is not None and (account != EMULATOR_ACCOUNT or profile is not None):
        raise DriftRunError(f"--emulator reads only account {EMULATOR_ACCOUNT} and takes no --profile")
    env = scrubbed_env(environ, emulator)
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


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class LoadedSnapshot:
    """A snapshot file read safely once: parsed JSON, SHA-256 of the exact bytes, and its fetch time."""
    raw: Any
    sha256: str
    fetched_at: str


def _open_snapshot_fd(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)  # a FIFO never blocks the open
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP or path.is_symlink():
            raise SnapshotError(f"{path} is a symlink; refusing to read the snapshot through it") from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SnapshotError(f"{path} is not a regular file; refusing to read the snapshot")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_snapshot_bytes(path: Path, max_bytes: int) -> bytes:
    fd = _open_snapshot_fd(path)
    try:
        if os.fstat(fd).st_size > max_bytes:
            raise SnapshotError("snapshot file is larger than 64 MiB")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > max_bytes:
                raise SnapshotError("snapshot file is larger than 64 MiB")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _fetched_at(raw: Any) -> str:
    value = raw.get("fetched_at") if isinstance(raw, dict) else None
    return value if isinstance(value, str) and value.strip() else "time unknown"


def read_snapshot(path: Path | str, max_bytes: int = MAX_OUTPUT_BYTES) -> LoadedSnapshot:
    """Read and parse a saved snapshot safely: size cap, regular file only, never through a symlink."""
    p = Path(path)
    data = _read_snapshot_bytes(p, max_bytes)
    sha256 = hashlib.sha256(data).hexdigest()
    try:
        raw = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise SnapshotError("snapshot is not valid JSON (not UTF-8)") from None
    except ValueError as exc:
        raise SnapshotError(f"snapshot is not valid JSON ({exc})") from None
    except RecursionError:
        raise SnapshotError("snapshot JSON is nested too deeply") from None
    return LoadedSnapshot(raw, sha256, _fetched_at(raw))


def write_snapshot(raw: dict[str, Any], out_dir: Path | str, account: str) -> Path:
    """Write the raw IAM JSON (policy text: sensitive) mode 0600, refusing to follow a symlink."""
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"drift-{account}.json"
    if path.is_symlink():
        raise DriftRunError(f"{path} is a symlink; refusing to write the snapshot through it")
    payload = dict(raw)
    if _fetched_at(payload) == "time unknown":
        payload["fetched_at"] = _utc_now()
    # write a fresh private file beside the target and rename it over the path: a hardlink or symlink planted at the
    # path is replaced, never written through, and no other file's content or mode is touched
    fd, tmp = tempfile.mkstemp(prefix=".drift-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path
