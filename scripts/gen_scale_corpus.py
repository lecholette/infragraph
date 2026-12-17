#!/usr/bin/env python3
"""Generate a synthetic Terragrunt scale corpus (live repo + three tagged module checkouts).

Usage: gen_scale_corpus.py OUT_DIR [--stacks 2400]
Writes OUT_DIR/live (a git repo root marker .git dir, stacks, env/region/account.hcl, root.hcl),
OUT_DIR/mods/<tag> (module checkouts) and OUT_DIR/sync.args (the --module-source flags).
Stacks pin one of three tags and one of three git URL forms. Benchmarks only; never committed output.
"""
import argparse
import os
from pathlib import Path

REPO = "acme/infrastructure-modules"
FORMS = [
    f"git::ssh://git@github.com/{REPO}.git",
    f"git::https://github.com/{REPO}.git",
    f"git@github.com:{REPO}.git",
]
TAGS = ["v1.0.0", "v1.1.0", "v1.2.0"]
N_MODULES = 400


def w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def module(i: int) -> dict[str, str]:
    kind = i % 8
    variables = (
        'variable "name" { type = string }\nvariable "env" { type = string }\n'
        'variable "vpc_id" {\n  type    = string\n  default = ""\n}\n'
        'variable "cidr" {\n  type    = string\n  default = "10.0.0.0/16"\n}\n'
    )
    role = (
        'resource "aws_iam_role" "this" {\n  name = var.name\n  assume_role_policy = jsonencode({\n'
        '    Version = "2012-10-17"\n    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]\n  })\n}\n'
    )
    if kind == 0:
        main = (
            'resource "aws_s3_bucket" "this" {\n  bucket = "${var.name}-${var.env}"\n}\n'
            'resource "aws_s3_bucket_public_access_block" "this" {\n  bucket = aws_s3_bucket.this.id\n'
            "  block_public_acls = true\n  block_public_policy = true\n}\n"
        )
        out_expr = "aws_s3_bucket.this.id"
    elif kind == 1:
        main = (
            'resource "aws_security_group" "this" {\n  name   = var.name\n  vpc_id = var.vpc_id\n'
            '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
            'resource "aws_security_group_rule" "in" {\n  type = "ingress"\n  from_port = 443\n  to_port = 443\n'
            '  protocol = "tcp"\n  cidr_blocks = [var.cidr]\n  security_group_id = aws_security_group.this.id\n}\n'
        )
        out_expr = "aws_security_group.this.id"
    elif kind == 2:
        main = role + (
            'resource "aws_iam_role_policy" "inline" {\n  name = "p"\n  role = aws_iam_role.this.id\n  policy = jsonencode({\n'
            '    Version = "2012-10-17"\n    Statement = [\n'
            '      { Effect = "Allow", Action = ["s3:*"], Resource = "*" },\n'
            '      { Effect = "Allow", Action = ["iam:PassRole", "sts:AssumeRole"], Resource = "arn:aws:iam::123456789012:role/*" },\n'
            '    ]\n  })\n}\n'
        )
        out_expr = "aws_iam_role.this.arn"
    elif kind == 3:
        main = (
            'resource "aws_sqs_queue" "this" {\n  name = var.name\n}\n'
            'resource "aws_sns_topic" "this" {\n  name = "${var.name}-topic"\n}\n'
        )
        out_expr = "aws_sqs_queue.this.arn"
    elif kind == 4:
        main = role + (
            'resource "aws_lambda_function" "this" {\n  function_name = var.name\n  role = aws_iam_role.this.arn\n'
            '  handler = "index.handler"\n  runtime = "python3.12"\n  filename = "x.zip"\n'
            '  environment {\n    variables = { ENV = var.env }\n  }\n}\n'
            'resource "aws_lambda_permission" "any" {\n  statement_id = "AllowAny"\n  action = "lambda:InvokeFunction"\n'
            '  function_name = aws_lambda_function.this.function_name\n  principal = "*"\n}\n'
        )
        out_expr = "aws_lambda_function.this.arn"
    elif kind == 5:
        main = (
            'resource "aws_instance" "this" {\n  ami = "ami-0123456789abcdef0"\n  instance_type = "t3.micro"\n'
            '  subnet_id = "subnet-0001"\n  vpc_security_group_ids = [aws_security_group.this.id]\n}\n'
            'resource "aws_security_group" "this" {\n  name = var.name\n  vpc_id = var.vpc_id\n}\n'
            'resource "aws_security_group_rule" "web" {\n  type = "ingress"\n  from_port = 0\n  to_port = 65535\n'
            '  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n  security_group_id = aws_security_group.this.id\n}\n'
        )
        out_expr = "aws_instance.this.id"
    elif kind == 6:
        main = (
            'resource "aws_s3_bucket" "pub" {\n  bucket = "${var.name}-pub"\n}\n'
            'resource "aws_s3_bucket_policy" "pub" {\n  bucket = aws_s3_bucket.pub.id\n  policy = jsonencode({\n'
            '    Version = "2012-10-17"\n    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "${aws_s3_bucket.pub.arn}/*" }]\n  })\n}\n'
        )
        out_expr = "aws_s3_bucket.pub.id"
    else:
        main = role + (
            'resource "aws_iam_policy" "p" {\n  name = var.name\n  policy = jsonencode({\n    Version = "2012-10-17"\n'
            '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n  })\n}\n'
            'resource "aws_iam_role_policy_attachment" "a" {\n  role = aws_iam_role.this.name\n  policy_arn = aws_iam_policy.p.arn\n}\n'
        )
        out_expr = "aws_iam_role.this.arn"
    outputs = 'output "id" {\n  value = ' + out_expr + "\n}\n"
    return {"main.tf": main, "variables.tf": variables, "outputs.tf": outputs, "versions.tf": 'terraform {\n  required_version = ">= 1.5"\n}\n'}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--stacks", type=int, default=2400)
    a = ap.parse_args()
    out = Path(a.out).resolve()
    live = out / "live"
    top = live / "orgs" / "acme" / "platform" / "prod-like"  # deep paths, as in a real repo
    (live / ".git").mkdir(parents=True, exist_ok=True)
    for tag in TAGS:
        for i in range(N_MODULES):
            for name, text in module(i).items():
                w(out / "mods" / tag / "modules" / f"mod_{i:03d}" / name, text)
        (out / "mods" / tag / ".git").mkdir(exist_ok=True)
    w(live / "_common" / "tags.hcl", 'locals {\n  tags = { owner = "platform" }\n}\n')
    w(live / "_common" / "naming.hcl", 'locals {\n  prefix = "acme"\n}\n')
    w(live / "root.hcl", 'locals {\n  org = "acme"\n}\nremote_state {\n  backend = "s3"\n  config = {\n    bucket = "acme-tfstate"\n    key = "${path_relative_to_include()}/terraform.tfstate"\n    region = "us-east-1"\n  }\n}\n')
    accounts, regions, envs = 6, 2, 4
    per_dir = max(2, a.stacks // (accounts * regions * envs))
    n = 0
    for ai in range(accounts):
        base = top / f"acct{ai}"
        w(base / "account.hcl", f'locals {{\n  account_id = "1{ai:011d}"\n  account_name = "acct{ai}"\n}}\n')
        for ri in range(regions):
            rbase = base / f"region{ri}"
            w(rbase / "region.hcl", f'locals {{\n  aws_region = "us-{"east" if ri == 0 else "west"}-{ri + 1}"\n}}\n')
            for ei in range(envs):
                ebase = rbase / f"env{ei}"
                w(ebase / "env.hcl", f'locals {{\n  environment = "env{ei}"\n}}\n')
                for si in range(per_dir):
                    if n >= a.stacks:
                        break
                    n += 1
                    tag = TAGS[n % 3]
                    form = FORMS[(n // 3) % 3]
                    mod = (n * 7) % N_MODULES
                    dep = ""
                    inputs_vpc = '"vpc-0000"'
                    if si > 0:
                        dep = 'dependency "base" {\n  config_path = "../stack000"\n  mock_outputs = { id = "mock" }\n}\n'
                        inputs_vpc = "dependency.base.outputs.id"
                    text = (
                        'include "root" {\n  path = find_in_parent_folders("root.hcl")\n}\n'
                        'locals {\n  env    = read_terragrunt_config(find_in_parent_folders("env.hcl"))\n'
                        '  region = read_terragrunt_config(find_in_parent_folders("region.hcl"))\n'
                        '  acct   = read_terragrunt_config(find_in_parent_folders("account.hcl"))\n'
                        '  tags   = read_terragrunt_config(find_in_parent_folders("_common/tags.hcl"))\n'
                        '  naming = read_terragrunt_config("${get_repo_root()}/_common/naming.hcl")\n}\n'
                        f'terraform {{\n  source = "{form}//modules/mod_{mod:03d}?ref={tag}"\n}}\n{dep}'
                        'inputs = {\n  name   = "svc-' + str(n) + '"\n  env    = local.env.locals.environment\n'
                        f"  vpc_id = {inputs_vpc}\n}}\n"
                    )
                    w(ebase / f"stack{si:03d}" / "terragrunt.hcl", text)
    args = []
    for tag in TAGS:
        for form in FORMS:
            args.append(f"--module-source={form}@{tag}={out / 'mods' / tag}")
    w(out / "sync.args", "\n".join(args) + "\n")
    print(f"stacks={n} out={out}")


if __name__ == "__main__":
    main()
