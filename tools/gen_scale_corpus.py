"""Generate a synthetic Terragrunt scale corpus (live repo plus module checkouts) for benchmarks.

    python tools/gen_scale_corpus.py OUT_DIR [--stacks 2400]

Writes OUT_DIR/live (a git repo layout: root terragrunt.hcl, account.hcl / region.hcl / env.hcl, one stack per
directory with include, dependency, get_env / run_cmd / sops helpers and git sources in three URL forms) and
OUT_DIR/modules-<tag> (one checkout per mapped tag; tag v0.9.0 is deliberately never checked out).
Nothing is fetched; nothing is executed."""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

ACCOUNTS = ["111111111111", "222222222222", "333333333333", "444444444444"]
REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]
TAGS = ["v1.2.3", "v1.1.0", "v0.9.0"]  # v0.9.0 has no checkout: an unmapped remote module
SERVICES = ["app", "queue", "bucket", "dns", "cdn", "role"]
FORMS = [
    "git::ssh://git@github.com/acme/infrastructure-modules.git//modules/{svc}?ref={tag}",
    "git@github.com:acme/infrastructure-modules.git//modules/{svc}?ref={tag}",
    "git::https://github.com/acme/infrastructure-modules.git//modules/{svc}?ref={tag}",
]

MODULES = {
    "app": """\
variable "name" {}
variable "vpc_id" { default = "none" }
variable "bucket_arn" { default = "" }
resource "aws_security_group" "this" {
  name   = var.name
  vpc_id = var.vpc_id
}
resource "aws_iam_role" "this" {
  name = var.name
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}
resource "aws_iam_role_policy" "this" {
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "${var.bucket_arn}/*" }]
  })
}
output "vpc_id" { value = var.vpc_id }
""",
    "queue": """\
variable "name" {}
resource "aws_sqs_queue" "this" { name = var.name }
""",
    "bucket": """\
variable "name" {}
resource "aws_s3_bucket" "this" { bucket = var.name }
output "arn" { value = aws_s3_bucket.this.arn }
""",
    "dns": """\
variable "zone" {}
resource "aws_route53_zone" "this" { name = var.zone }
""",
    "cdn": """\
variable "origin" {}
resource "aws_cloudfront_distribution" "this" {
  enabled = true
  origin { domain_name = var.origin }
}
""",
    "role": """\
variable "name" {}
variable "extra_actions" { default = [] }
resource "aws_iam_policy" "this" {
  name = var.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = concat(["logs:*"], var.extra_actions), Resource = "*" }]
  })
}
""",
}

ROOT = """\
locals {
  account = read_terragrunt_config(find_in_parent_folders("account.hcl"))
  region  = read_terragrunt_config(find_in_parent_folders("region.hcl"))
}
remote_state {
  backend = "s3"
  config = {
    bucket = "state-${local.account.locals.account_id}"
    key    = "${path_relative_to_include()}/terraform.tfstate"
    region = "us-east-1"
  }
}
generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite"
  contents  = <<-EOT
    provider "aws" {
      region              = "${local.region.locals.region}"
      allowed_account_ids = ["${local.account.locals.account_id}"]
    }
  EOT
}
"""


def _w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def generate(out: Path, stacks: int) -> int:
    live = out / "live"
    _w(live / "terragrunt.hcl", ROOT)
    for tag in TAGS[:2]:
        for svc, text in MODULES.items():
            _w(out / f"modules-{tag}" / "modules" / svc / "main.tf", text)
    made = 0
    per = max(1, stacks // (len(ACCOUNTS) * len(REGIONS)))
    for ai, account in enumerate(ACCOUNTS):
        _w(live / f"acct-{ai}" / "account.hcl", f'locals {{\n  account_id = "{account}"\n}}\n')
        for region in REGIONS:
            _w(live / f"acct-{ai}" / region / "region.hcl", f'locals {{\n  region = "{region}"\n}}\n')
            base = live / f"acct-{ai}" / region
            for n in range(per):
                svc = SERVICES[n % len(SERVICES)]
                tag = TAGS[(n + ai) % len(TAGS)]
                src = FORMS[(n // 2) % len(FORMS)].format(svc=svc, tag=tag)
                d = base / f"{svc}-{n:04d}"
                body = ['include "root" {\n  path = find_in_parent_folders()\n}', f'terraform {{\n  source = "{src}"\n}}']
                inputs: list[str]
                if svc == "app":
                    body.append('dependency "bucket" {\n  config_path = "../bucket-0002"\n}')
                    inputs = [f'name = "app-{ai}-{n}"', "vpc_id = dependency.bucket.outputs.arn",
                              "bucket_arn = dependency.bucket.outputs.arn"]
                elif svc == "bucket":
                    inputs = [f'name = "b-{ai}-{region}-{n}"' if n % 7 else 'name = get_env("BUCKET")']
                elif svc == "queue":
                    inputs = [f'name = "q-{n}"' if n % 5 else "name = run_cmd(\"echo\", \"q\")"]
                elif svc == "dns":
                    inputs = ['zone = "example.com"' if n % 4 else 'zone = sops_decrypt_file("z.enc")']
                elif svc == "cdn":
                    inputs = ['origin = "o.example.com"' if n % 3 else "origin = get_aws_account_id()"]
                else:
                    inputs = [f'name = "r-{n}"', 'extra_actions = ["s3:GetObject"]' if n % 2 else "extra_actions = local.undefined_extra"]
                body.append("inputs = {\n  " + "\n  ".join(inputs) + "\n}")
                _w(d / "terragrunt.hcl", "\n".join(body) + "\n")
                made += 1
    subprocess.run(["git", "init", "-q", str(live)], check=False)
    return made


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("--stacks", type=int, default=2400)
    args = p.parse_args()
    print(generate(Path(args.out), args.stacks), "stacks")


if __name__ == "__main__":
    main()
