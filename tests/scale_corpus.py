"""Synthetic Terragrunt corpus: a live repo of N stacks pinned to module tags in three URL spellings, plus a real
git modules repo with those tags. Small by default (tests); `python tests/scale_corpus.py OUT` builds 2,400 stacks.

Refs it plants: real tags, a branch, a commit sha, a tag that is missing, a branch that is missing, a commit that
is missing, a name that is both a tag and a branch on different commits (ambiguous), and a second repo that no
`--repo` is given for.
"""

from __future__ import annotations

import os
import random
import subprocess
import sys
from pathlib import Path

ORG_REPO = "acme/infra-modules"
OTHER_REPO = "acme/other-modules"
FORMS = (
    "git::ssh://git@github.com/{r}.git",
    "git@github.com:{r}.git",
    "https://GitHub.com/{r}",
)
MISSING_TAG = "v9.9.9"
MISSING_BRANCH = "feature/gone"
MISSING_COMMIT = "deadbeefcafe1234"
AMBIGUOUS = "release"


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
        "GIT_AUTHOR_DATE": "2024-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2024-01-01T00:00:00Z",
    }
    done = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-C", str(repo), *args],
        capture_output=True, text=True, check=True, env=env,
    )
    return done.stdout.strip()


def _w(path: Path, text: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text)


def make_modules_repo(dest: Path, modules: int = 8, tags: int = 3, filler_kb: int = 2) -> dict[str, str]:
    """A git repo with `modules` modules (modules/mNNN), `shared/` used by some via `../../shared`, big filler
    beside them, tags v1.0.0.. and a branch. Returns name -> commit for every tag/branch planted."""
    rng = random.Random(7)
    dest.mkdir(parents=True, exist_ok=True)
    _git(dest, "init", "-q", "-b", "main") if not (dest / ".git").exists() else None
    _w(dest / "shared" / "main.tf", 'variable "tag" {}\nresource "aws_sns_topic" "t" {\n  name = var.tag\n}\n')
    _w(dest / "README.md", "modules\n")
    _w(dest / "docs" / "guide.md", rng.randbytes(filler_kb * 1024 * 4).hex())
    for i in range(modules):
        base = dest / "modules" / f"m{i:03d}"
        _w(base / "main.tf", _module_text(i, 0, uses_shared=i % 4 == 0))
        _w(base / "variables.tf", 'variable "name" {\n  default = "x"\n}\n')
        _w(base / "files" / "blob.bin", rng.randbytes(filler_kb * 1024))
    _git(dest, "add", "-A")
    _git(dest, "commit", "-q", "-m", "initial")
    named: dict[str, str] = {}
    for t in range(tags):
        name = f"v1.{t}.0"
        i = (t * 3) % max(modules, 1)
        _w(dest / "modules" / f"m{i:03d}" / "main.tf", _module_text(i, t + 1, uses_shared=i % 4 == 0))
        _git(dest, "add", "-A")
        _git(dest, "commit", "-q", "-m", f"release {name}")
        _git(dest, "tag", name)
        named[name] = _git(dest, "rev-parse", "HEAD")
    named["main"] = _git(dest, "rev-parse", "HEAD")
    _git(dest, "branch", "develop")
    named["develop"] = named["main"]
    _git(dest, "branch", AMBIGUOUS)  # the branch `release`, then a tag `release` on a later commit
    _w(dest / "modules" / "m000" / "main.tf", _module_text(0, 99, uses_shared=True))
    _git(dest, "add", "-A")
    _git(dest, "commit", "-q", "-m", "after release")
    _git(dest, "tag", AMBIGUOUS)
    named["main"] = _git(dest, "rev-parse", "HEAD")
    return named


def _module_text(i: int, rev: int, uses_shared: bool) -> str:
    shared = (
        f'module "shared" {{\n  source = "../../shared"\n  tag    = "m{i}"\n}}\n' if uses_shared else ""
    )
    return (
        f"# rev {rev}\n"
        f'variable "size" {{\n  default = {i}\n}}\n'
        f'resource "aws_security_group" "sg" {{\n  name = "m{i:03d}-${{var.size}}"\n}}\n' + shared
    )


def make_live(
    dest: Path,
    stacks: int,
    refs: dict[str, int],
    modules: int = 8,
    other_stacks: int = 2,
) -> list[str]:
    """`stacks` stacks under live/<acct>/<env>/<region>/sNNNN; `refs` maps a ref to its weight. Stack i uses URL
    form i % 3 of ORG_REPO, module m(i % modules); a few stacks use OTHER_REPO. Returns the stack dirs."""
    live = dest
    _w(live / "root.hcl", 'remote_state {\n  backend = "s3"\n  config = {\n    bucket = "state"\n    key = "${path_relative_to_include()}/tf.tfstate"\n  }\n}\n')
    wheel = [r for r, w in refs.items() for _ in range(w)]
    out: list[str] = []
    accounts = ("prod", "stage", "dev")
    for i in range(stacks):
        acct = accounts[i % 3]
        env = f"env{(i // 3) % 4}"
        region = ("us-east-1", "us-west-2")[(i // 12) % 2]
        base = live / acct / env / region
        _w(base.parent / "env.hcl", f'locals {{\n  env = "{env}"\n}}\n')
        _w(base / "region.hcl", f'locals {{\n  region = "{region}"\n}}\n')
        _w(base.parent.parent / "account.hcl", f'locals {{\n  account_id = "{100000000000 + accounts.index(acct)}"\n}}\n')
        form = FORMS[i % len(FORMS)].format(r=ORG_REPO)
        ref = wheel[i % len(wheel)]
        sdir = base / f"s{i:04d}"
        dep = (
            f'dependency "net" {{\n  config_path = "../s{i - 24:04d}"\n}}\n' if i >= 24 else ""
        )
        _w(
            sdir / "terragrunt.hcl",
            'include "root" {\n  path = find_in_parent_folders("root.hcl")\n}\n'
            "locals {\n"
            '  env    = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals.env\n'
            '  region = read_terragrunt_config(find_in_parent_folders("region.hcl")).locals.region\n'
            '  acct   = read_terragrunt_config(find_in_parent_folders("account.hcl")).locals.account_id\n'
            "}\n"
            + dep
            + f'terraform {{\n  source = "{form}//modules/m{i % modules:03d}?ref={ref}"\n}}\n'
            + "inputs = {\n  name = \"${local.env}-${local.region}\"\n}\n",
        )
        out.append(str(sdir))
    for j in range(other_stacks):
        sdir = live / "prod" / "other" / f"o{j}"
        _w(
            sdir / "terragrunt.hcl",
            f'terraform {{\n  source = "git::ssh://git@github.com/{OTHER_REPO}.git//modules/x?ref=v1.0.0"\n}}\n',
        )
        out.append(str(sdir))
    return out


def standard_refs(named: dict[str, str]) -> dict[str, int]:
    tags = [k for k in named if k.startswith("v1.")]
    refs = {t: 6 for t in tags}
    refs["main"] = 2
    refs[named["v1.0.0"]] = 2  # a full commit sha
    refs[MISSING_TAG] = 1
    refs[MISSING_BRANCH] = 1
    refs[MISSING_COMMIT] = 1
    refs[AMBIGUOUS] = 1
    return refs


def build(out: Path, stacks: int = 24, modules: int = 8, tags: int = 3, filler_kb: int = 2) -> dict[str, object]:
    named = make_modules_repo(out / "infra-modules", modules=modules, tags=tags, filler_kb=filler_kb)
    stack_dirs = make_live(out / "live", stacks, standard_refs(named), modules=modules)
    return {"modules": out / "infra-modules", "live": out / "live", "named": named, "stacks": stack_dirs}


if __name__ == "__main__":
    target = Path(sys.argv[1])
    info = build(target, stacks=2400, modules=400, tags=12, filler_kb=20)
    print(f"live={info['live']} modules={info['modules']} stacks={len(info['stacks'])}")  # type: ignore[arg-type]
