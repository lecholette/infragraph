import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from infragraph_slicer import drift_live
from infragraph_slicer.drift_live import (
    DriftRunError,
    account_arg,
    fetch_snapshot,
    scrubbed_env,
    write_snapshot,
)

FIXTURES = Path(__file__).parent / "drift_fixtures"
FAKE = Path(__file__).parent / "fakeaws" / "aws"


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """A fake `aws` as the only executable on PATH; returns a configurator and the call log."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = FAKE.read_text().replace("#!/usr/bin/env python3", f"#!{sys.executable}", 1)
    (bindir / "aws").write_text(script)
    (bindir / "aws").chmod(0o755)
    log = tmp_path / "calls.log"
    cfg = {
        "log": str(log),
        "sts_stdout": (FIXTURES / "sts.json").read_text(),
        "iam_stdout": (FIXTURES / "iam.json").read_text(),
    }

    def configure(**changes):
        cfg.update(changes)
        (bindir / "fakeaws.json").write_text(json.dumps(cfg))

    configure()
    monkeypatch.setenv("PATH", str(bindir))
    for key in [k for k in os.environ if k.startswith("AWS_")]:
        monkeypatch.delenv(key)

    def calls():
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    return configure, calls


def test_fake_is_the_only_aws_reachable(fake):
    import shutil

    assert (shutil.which("aws", path=os.environ["PATH"]) or "").endswith("/bin/aws")
    assert os.environ["PATH"].count(os.pathsep) == 0


def test_exactly_two_calls_in_order(fake):
    _, calls = fake
    raw = fetch_snapshot("111122223333")
    assert "RoleDetailList" in raw
    assert [c["argv"] for c in calls()] == [
        ["sts", "get-caller-identity", "--output", "json"],
        ["iam", "get-account-authorization-details", "--output", "json"],
    ]


def test_profile_and_region_are_passed_only_when_valid(fake):
    _, calls = fake
    fetch_snapshot("111122223333", profile="audit", region="us-east-1")
    tail = ["--output", "json", "--profile", "audit", "--region", "us-east-1"]
    assert [c["argv"][2:] for c in calls()] == [tail, tail]
    for profile, region in (("a b; rm -rf /", None), ("--endpoint-url", None), (None, "us-east-1 --x"), (None, "nope")):
        with pytest.raises(DriftRunError):
            fetch_snapshot("111122223333", profile=profile, region=region)


def test_bad_profile_makes_no_call(fake):
    _, calls = fake
    with pytest.raises(DriftRunError):
        fetch_snapshot("111122223333", profile="x y")
    assert calls() == []


def test_account_mismatch_exits_before_the_iam_call(fake):
    _, calls = fake
    with pytest.raises(DriftRunError, match="111122223333.*123456789012|123456789012.*111122223333"):
        fetch_snapshot("123456789012")
    assert [c["argv"][0] for c in calls()] == ["sts"]


def test_malformed_caller_account_is_a_run_error_with_no_iam_call(fake):
    configure, calls = fake
    configure(sts_stdout=json.dumps({"Account": "abc"}))
    with pytest.raises(DriftRunError):
        fetch_snapshot("111122223333")
    assert [c["argv"][0] for c in calls()] == ["sts"]


def test_access_denied_names_the_needed_permission(fake):
    configure, _ = fake
    configure(iam_rc=254, iam_stdout="", iam_stderr="An error occurred (AccessDenied) when calling the GetAccountAuthorizationDetails operation")
    with pytest.raises(DriftRunError) as err:
        fetch_snapshot("111122223333")
    text = str(err.value)
    assert "iam:GetAccountAuthorizationDetails" in text and "SecurityAudit" in text and "ReadOnlyAccess" in text


def test_auth_failure_on_sts_is_a_run_error(fake):
    configure, calls = fake
    configure(sts_rc=255, sts_stdout="", sts_stderr="Unable to locate credentials")
    with pytest.raises(DriftRunError, match="credentials"):
        fetch_snapshot("111122223333")
    assert len(calls()) == 1


def test_missing_aws_cli(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    with pytest.raises(DriftRunError, match="aws CLI not found"):
        fetch_snapshot("111122223333")


def test_timeout_is_a_run_error(fake):
    configure, _ = fake
    configure(iam_sleep=5)
    with pytest.raises(DriftRunError, match="timed out"):
        fetch_snapshot("111122223333", iam_timeout=0.5)


def test_non_object_iam_output_is_a_run_error(fake):
    configure, _ = fake
    configure(iam_stdout="[1, 2]")
    with pytest.raises(DriftRunError):
        fetch_snapshot("111122223333")
    configure(iam_stdout="not json")
    with pytest.raises(DriftRunError):
        fetch_snapshot("111122223333")


def test_oversized_output_is_refused(fake, monkeypatch):
    monkeypatch.setattr(drift_live, "MAX_OUTPUT_BYTES", 100)
    with pytest.raises(DriftRunError, match="larger than"):
        fetch_snapshot("111122223333")


def test_endpoint_override_and_unlisted_vars_never_reach_aws(fake, monkeypatch):
    _, calls = fake
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://evil.example")
    monkeypatch.setenv("AWS_ENDPOINT_URL_IAM", "http://evil.example")
    monkeypatch.setenv("AWS_PROFILE", "audit")
    monkeypatch.setenv("AWS_SSO_SESSION", "s")
    monkeypatch.setenv("SOME_SECRET", "x")
    monkeypatch.setenv("AWS_CA_BUNDLE", "/ca.pem")
    fetch_snapshot("111122223333")
    for call in calls():
        env = call["env"]
        assert not any(k.startswith("AWS_ENDPOINT_URL") for k in env)
        assert "SOME_SECRET" not in env
        assert {"AWS_PROFILE", "AWS_SSO_SESSION", "AWS_CA_BUNDLE", "PATH"} <= set(env)


def test_scrubbed_env_allowlist():
    env = scrubbed_env(
        {
            "PATH": "/p", "HOME": "/h", "AWS_PROFILE": "x", "AWS_REGION": "us-east-1", "AWS_SSO_START_URL": "u",
            "AWS_ENDPOINT_URL": "http://e", "AWS_ENDPOINT_URL_S3": "http://e",
            "AWS_ACCESS_KEY_ID": "k", "AWS_WEB_IDENTITY_TOKEN_FILE": "/t", "AWS_ROLE_ARN": "r",
            "LD_PRELOAD": "x", "HTTPS_PROXY": "y", "AWS_SECRET_ACCESS_KEY": "s", "AWS_SESSION_TOKEN": "t",
            "AWS_CONFIG_FILE": "/c", "AWS_SHARED_CREDENTIALS_FILE": "/s", "AWS_DEFAULT_REGION": "us-west-2",
        }
    )
    assert set(env) == {
        "PATH", "HOME", "AWS_PROFILE", "AWS_REGION", "AWS_SSO_START_URL", "AWS_ACCESS_KEY_ID",
        "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
        "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_DEFAULT_REGION",
    }


def test_a_call_outside_the_allowlist_never_runs(fake, monkeypatch):
    _, calls = fake
    monkeypatch.setattr(drift_live, "_iam_argv", lambda *a, **k: ["aws", "iam", "list-roles", "--output", "json"])
    with pytest.raises(DriftRunError, match="not an allowed call"):
        fetch_snapshot("111122223333")
    assert [c["argv"][0] for c in calls()] == ["sts"]


def test_runner_is_called_without_a_shell(fake):
    seen = []

    def runner(argv, env, timeout):
        seen.append((argv, timeout))
        out = (FIXTURES / ("sts.json" if argv[1] == "sts" else "iam.json")).read_text()
        return 0, out, ""

    fetch_snapshot("111122223333", runner=runner)
    assert all(isinstance(a, list) and a[0] == "aws" for a, _ in seen)
    assert all(t > 0 for _, t in seen)


def test_default_runner_never_uses_a_shell(monkeypatch):
    captured = {}

    def fake_run(argv, **kwargs):
        captured.update(kwargs, argv=argv)
        return subprocess.CompletedProcess(argv, 0, "{}", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    drift_live.default_runner(["aws", "sts", "get-caller-identity"], {"PATH": "/x"}, 5)
    assert captured["shell"] is False and captured["stdin"] == subprocess.DEVNULL and captured["timeout"] == 5
    assert isinstance(captured["argv"], list)


def test_account_arg_requires_twelve_digits():
    assert account_arg("111122223333") == "111122223333"
    import argparse

    for bad in ("", "12345", "1111222233334", "11112222333a", " 111122223333", "111122223333\n"):
        with pytest.raises(argparse.ArgumentTypeError):
            account_arg(bad)


def test_snapshot_written_mode_0600_even_over_a_wider_old_file(tmp_path):
    raw = json.loads((FIXTURES / "iam.json").read_text())
    path = write_snapshot(raw, tmp_path / "out", "111122223333")
    assert path.name == "drift-111122223333.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    written = json.loads(path.read_text())
    assert written.pop("fetched_at").endswith("Z")  # drift stamps the fetch time (UTC) for exposure --live
    assert written == raw
    path.chmod(0o644)
    write_snapshot(raw, tmp_path / "out", "111122223333")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_snapshot_never_created_wider_than_0600(tmp_path, monkeypatch):
    modes = []
    real_open = os.open

    def spy(path, flags, mode=0o777, **kw):
        modes.append(mode)
        return real_open(path, flags, mode, **kw)

    monkeypatch.setattr(os, "open", spy)
    old = os.umask(0)
    try:
        write_snapshot({"a": 1}, tmp_path, "111122223333")
    finally:
        os.umask(old)
    assert modes == [0o600]


def test_snapshot_refuses_a_symlink_target(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    (tmp_path / "drift-111122223333.json").symlink_to(victim)
    with pytest.raises(DriftRunError, match="symlink"):
        write_snapshot({"a": 1}, tmp_path, "111122223333")
    assert victim.read_text() == "keep"


def test_endpoint_strip_holds_even_if_the_allowlist_were_widened(monkeypatch):
    monkeypatch.setattr(drift_live, "_ENV_PREFIX", ("AWS_",))
    env = scrubbed_env({"AWS_ENDPOINT_URL": "http://e", "AWS_ENDPOINT_URL_IAM": "http://e", "AWS_FOO": "x"})
    assert env == {"AWS_FOO": "x"}


def test_snapshot_write_never_goes_through_a_hardlink(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    victim.chmod(0o644)
    os.link(victim, out / "drift-111122223333.json")
    write_snapshot({"UserDetailList": []}, out, "111122223333")
    assert victim.read_text() == "precious" and stat.S_IMODE(victim.stat().st_mode) == 0o644
    written = json.loads((out / "drift-111122223333.json").read_text())
    assert written.pop("fetched_at") and written == {"UserDetailList": []}
    assert [p.name for p in out.iterdir()] == ["drift-111122223333.json"]  # no temp file left behind


def test_deeply_nested_iam_output_is_a_run_error():
    def runner(argv, env, timeout):
        if argv[1] == "sts":
            return 0, '{"Account": "111122223333"}', ""
        return 0, "[" * 100000, ""
    with pytest.raises(DriftRunError):
        fetch_snapshot("111122223333", runner=runner, environ={})


SSO_ERR = "\nError when retrieving token from sso: Token has expired and refresh failed\n"


def test_expired_sso_names_the_login_command_with_profile(fake):
    configure, calls = fake
    configure(sts_rc=255, sts_stdout="", sts_stderr=SSO_ERR)
    with pytest.raises(DriftRunError) as err:
        fetch_snapshot("111122223333", profile="prod-ro")
    assert "Run: aws sso login --profile prod-ro" in str(err.value)
    assert len(calls()) == 1


def test_expired_sso_without_profile_mentions_aws_profile(fake):
    configure, _ = fake
    configure(sts_rc=255, sts_stdout="", sts_stderr=SSO_ERR)
    with pytest.raises(DriftRunError) as err:
        fetch_snapshot("111122223333")
    text = str(err.value)
    assert "Run: aws sso login" in text and "AWS_PROFILE" in text and "login --profile" not in text


@pytest.mark.parametrize("stderr", ["UnauthorizedSSOTokenError: x", "The SSO session associated with this profile has expired"])
def test_other_sso_wordings_get_the_hint(fake, stderr):
    configure, _ = fake
    configure(sts_rc=255, sts_stdout="", sts_stderr=stderr)
    with pytest.raises(DriftRunError, match="aws sso login"):
        fetch_snapshot("111122223333", profile="p1")
