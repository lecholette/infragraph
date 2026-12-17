"""Generate a synthetic Terragrunt scale corpus for sync benchmarks (not a test fixture).

    python tools/gen_scale_corpus.py OUT_DIR [N_STACKS [EXTRA_FILES_PER_MODULE]]

Writes OUT_DIR/live (stacks) and OUT_DIR/modules (one checkout of the module repo) and prints the
--module-source arguments to pass to `infragraph-slicer sync`."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = "github.com/acme/infrastructure-modules"
FORMS = [
    ("git::ssh://git@{r}.git", "git::ssh://git@github.com/acme/infrastructure-modules.git"),
    ("git::https://{r}.git", "git::https://github.com/acme/infrastructure-modules.git"),
    ("git@{r}.git", "git@github.com:acme/infrastructure-modules.git"),
]
TAGS = ["v1.0.0", "v1.1.0", "v1.2.0", "v2.0.0"]
MODS = ["vpc", "bucket", "queue", "sg", "role"]
ENVS = ["dev", "stg", "prod", "sandbox"]
REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]

MODULES = {
    "vpc": 'variable "cidr" {}\nresource "aws_vpc" "main" { cidr_block = var.cidr }\noutput "vpc_id" { value = aws_vpc.main.id }\n',
    "bucket": 'variable "name" {}\nvariable "vpc_id" { default = "" }\nresource "aws_s3_bucket" "b" { bucket = var.name }\noutput "arn" { value = aws_s3_bucket.b.arn }\n',
    "queue": 'variable "name" {}\nresource "aws_sqs_queue" "q" { name = var.name }\noutput "url" { value = aws_sqs_queue.q.url }\n',
    "sg": 'variable "vpc_id" { default = "" }\nvariable "cidr" { default = "10.0.0.0/8" }\nresource "aws_security_group" "s" {\n  vpc_id = var.vpc_id\n  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = [var.cidr]\n  }\n}\n',
    "role": 'variable "name" {}\nresource "aws_iam_role" "r" {\n  name = var.name\n  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })\n}\n',
}


def w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def main() -> None:
    out = Path(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 2400
    weight = int(sys.argv[3]) if len(sys.argv) > 3 else 0  # extra .tf files per module (0 = tiny modules)
    live = out / "live"
    for name, body in MODULES.items():
        w(out / "modules" / "modules" / name / "main.tf", body)
        for f in range(weight):  # extra files: locals, count/for_each, IAM policy, a nested child module
            res = "".join(
                f'resource "aws_sqs_queue" "q{f}_{k}" {{\n  name = "${{var.name}}-{f}-{k}"\n  tags = local.tags\n}}\n'
                f'resource "aws_iam_policy" "p{f}_{k}" {{\n  name = "p-{f}-{k}"\n  policy = jsonencode({{ Version = "2012-10-17", Statement = [{{ Effect = "Allow", Action = ["sqs:SendMessage"], Resource = aws_sqs_queue.q{f}_{k}.arn }}] }})\n}}\n'
                f'resource "aws_s3_bucket" "b{f}_{k}" {{\n  for_each = toset(["a", "b"])\n  bucket = "${{var.name}}-${{each.key}}-{f}-{k}"\n}}\n'
                for k in range(4)
            )
            w(out / "modules" / "modules" / name / f"extra{f}.tf", f'variable "name" {{ default = "x" }}\nlocals {{ tags = {{ Name = var.name, Env = "e" }} }}\n{res}')
        if weight:
            w(out / "modules" / "modules" / name / "child.tf", f'module "child" {{\n  source = "./child"\n  name = "c"\n}}\n')
            w(out / "modules" / "modules" / name / "child" / "main.tf", 'variable "name" {}\nresource "aws_sqs_queue" "c" { name = var.name }\n')
    w(live / "terragrunt.hcl", 'locals {\n  env = read_terragrunt_config(find_in_parent_folders("env.hcl"))\n  region = read_terragrunt_config(find_in_parent_folders("region.hcl"))\n  account = read_terragrunt_config(find_in_parent_folders("account.hcl"))\n}\n')
    made = 0
    for env in ENVS:
        w(live / env / "account.hcl", f'locals {{ account_id = "{100000000000 + ENVS.index(env)}" }}\n')
        w(live / env / "env.hcl", f'locals {{ env = "{env}" }}\n')
        for region in REGIONS:
            w(live / env / region / "region.hcl", f'locals {{ aws_region = "{region}" }}\n')
    i = 0
    while made < n:
        for env in ENVS:
            for region in REGIONS:
                if made >= n:
                    break
                mod = MODS[i % len(MODS)]
                tag = TAGS[(i // len(MODS)) % len(TAGS)]
                form = FORMS[(i // 7) % len(FORMS)][0].format(r=REPO)
                svc = f"svc{i:04d}"
                stack = live / env / region / svc
                deps = ""
                inputs = f'  name = "{env}-{svc}"\n'
                if mod in ("bucket", "sg") and i > 0 and (i - 1) % len(MODS) == 0 and (stack.parent / f"svc{i - 1:04d}").exists():
                    deps = f'dependency "vpc" {{\n  config_path = "../svc{i - 1:04d}"\n  mock_outputs = {{ vpc_id = "vpc-mock" }}\n}}\n'
                    inputs += "  vpc_id = dependency.vpc.outputs.vpc_id\n"
                if mod in ("vpc", "sg"):
                    inputs += f'  cidr = "10.{i % 250}.0.0/16"\n'
                w(
                    stack / "terragrunt.hcl",
                    f'include "root" {{\n  path = find_in_parent_folders()\n}}\n{deps}'
                    f'terraform {{\n  source = "{form}//modules/{mod}?ref={tag}"\n}}\n'
                    f"inputs = {{\n{inputs}}}\n",
                )
                made += 1
                i += 1
    args = []
    for t in TAGS:
        for _tmpl, canon in FORMS:
            args.append(f"--module-source={canon}@{t}={out / 'modules'}")
    print("\n".join(args))


if __name__ == "__main__":
    main()
