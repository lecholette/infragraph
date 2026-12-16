# infragraph-slicer v1 plan

Date: 2026-12-16. Status: approved 2026-12-16. Builder: ecocoder (`ecocoder delegate`), one phase per run.

## Goal

A static infrastructure graph for Terraform, AWS and `aws` CLI scripts, shaped like `codegraph-slicer`, built for security and hardening work. It gives Claude bounded, cited context ("what does this security group expose, what breaks if I tighten it") instead of a whole-repo read, and proves a stack deploys on AWS Emulator.

Non-goals for v1:
- CloudFormation, CDK or Pulumi.
- Live AWS account scanning.
- IAM policy *evaluation* on the emulator. The emulator does not enforce IAM; see "Trust boundary" below.

## Shape

Python 3.12+, `uv` tool install, CLI `infragraph-slicer`, SQLite store (one snapshot per DB, like codegraph). Dependencies:
- `python-hcl2` 8.3.0 to parse Terraform.
- `boto3` for `verify`.
- `moto[server]` as an optional extra.

Terraform itself is only needed for `verify` and for plan/state ingestion.

```
src/infragraph_slicer/
  cli.py            argparse, subcommands, exit codes (0 ok/empty, 2 error), hint: lines
  store.py          SQLite schema, snapshot metadata, staleness check (file hashes)
  tf_extractor.py   .tf -> nodes/edges (resources, data, modules, vars, locals, outputs, providers)
  refs.py           expression reference resolver (var.x, aws_s3_bucket.b.arn, module.m.out, each/count)
  iam.py            policy doc parsing (inline jsonencode, aws_iam_policy_document, heredoc JSON)
  cli_extractor.py  `aws <svc> <op>` calls in .sh/Makefile/.yml -> CLI_CALL nodes linked by name/ARN
  plan_ingest.py    optional: `terraform show -json` plan/state -> resolved values, actions
  slicer.py         slice (bounded neighborhood, token budget, xml/markdown/json/hybrid)
  impact.py         reverse reachability + replacement-forcing attribute table
  exposure.py       security path finder (see below)
  delta.py          base vs head graph diff with exposure-widening flags
  verify.py         emulator runner + boto3 readback + static-vs-live diff
  coverage.py       coverage block (unresolved refs, dynamic for_each, unknown computed values)
SKILL.md            Claude-facing skill, same structure as codegraph-slicer's
```

## Graph model

Nodes:
- `resource`, `data`, `module`, `variable`, `local` and `output`.
- `provider`. Its region, account alias and endpoint overrides are stored as attributes.
- `iam_statement`, one per Effect/Action/Resource/Principal/Condition statement.
- `cli_call`.
- `external`: the internet `0.0.0.0/0`, `Principal: *`, and other accounts.

Anchors:
- `path/main.tf:aws_s3_bucket.logs`
- `module.vpc.aws_subnet.private`
- `var.db_password`

Edges:
- `REFERENCES`: an expression reads another node.
- `DEPENDS_ON`
- `MODULE_INPUT` and `MODULE_OUTPUT`
- `GRANTS`: an IAM statement allows a principal an action on a resource.
- `ATTACHED_TO`: a policy is attached to a role, user or group, or a role is attached to an instance profile or Lambda.
- `INGRESS_FROM`: an SG rule admits a CIDR or SG.
- `ROUTES_TO`: a subnet's route goes through an IGW or NAT.
- `INVOKES`: a CLI call targets a resource.

## Commands (v1)

| Command | What it answers |
|---|---|
| `sync ROOT --db` | Index `.tf`, `.tfvars`, scripts; optional `--plan plan.json` / `--state state.json`. Incremental by file hash. |
| `map --recommend-workflow` | Ranked modules/resources, counts by type, exposure summary, slice-vs-read recommendation. |
| `route --prompt` | Natural-language task to candidate anchors + recommended command. |
| `slice ANCHOR...` | Resource body + what it references + what references it + attached IAM, token-bounded, with `coverage`. |
| `impact ANCHOR` | Transitive dependents; flags attributes whose change forces replacement (curated table for top ~40 AWS types). |
| `exposure` | Paths from `external` nodes to sensitive sinks (see below), every hop cited by file:line. |
| `delta --base-db --head-db` | Graph diff; `--fail-on widening` exits 1 when exposure grows. |
| `verify ROOT` | Apply on AWS Emulator, read back, diff against static graph. |

## Exposure rules (v1)

Each finding has a rule id, a severity, the hop path, and the file:line of every hop.

Sources:
- SG ingress from `0.0.0.0/0` or `::/0`.
- `Principal: "*"` or `AWS: "*"` with no restrictive Condition.
- Cross-account trust.
- A public subnet route to an IGW.
- `publicly_accessible = true`.
- A Lambda function URL with `authorization_type = NONE`.
- API Gateway with no authorizer.

Sinks:
- S3, RDS/Aurora, DynamoDB, Secrets Manager/SSM SecureString, KMS keys.
- EC2 instances, and any role with `iam:*`, `*:*` or `iam:PassRole`.

Hardening checks, which need no source-to-sink path:
- Encryption off: S3 SSE, RDS `storage_encrypted`, EBS, SQS/SNS KMS.
- S3 public access block missing or disabled.
- IMDSv1 allowed (`http_tokens != "required"`).
- CloudTrail or VPC flow logs absent.
- `Action: "*"` / `Resource: "*"` pairs.
- `iam:PassRole` on `*`.
- KMS key policy granting `kms:*` to `*`.
- Default SG allowing traffic.
- TLS/`ssl_policy` older than TLS 1.2 on ALB/CloudFront.

Rules live in a JSON spec, like codegraph's `taint --spec`, so users can add their own.

## Verify lane

1. Start AWS Emulator in Docker on macOS (native packages on Linux) with `EMULATOR_TELEMETRY=off`. It serves HTTPS on `127.0.0.1:9297`. Set `AWS_ENDPOINT_URL` and `AWS_CA_BUNDLE` to the generated CA under `~/.aws/emulator/9297/`. Fall back to `moto` `ThreadedMotoServer` with `--simulator moto` when Docker is absent.
2. Copy the root module to a temp dir and inject an override file (`zz_infragraph_override.tf`) with endpoint and skip-credential settings. Never edit the user's files.
3. Run `terraform init` and `apply -auto-approve`, each under a timeout.
4. Read back the resource types listed in the static graph with boto3.
5. Emit `deployed / missing / unexpected / attr-mismatch` per anchor, plus the emulator's `501 NotImplemented` operations as coverage gaps.
6. Run `destroy` and stop the emulator.

A preflight refuses to run if the provider config or environment points at a real AWS endpoint or real credentials (`AWS_PROFILE`, non-dummy keys). verify must never touch a real account.

**Trust boundary.** The emulator doesn't enforce IAM. `verify` proves that resources exist and are wired the way the graph says, and it never upgrades an IAM finding to "safe". The output states this every time it runs.

## Security of the tool itself

- Treat `.tf`, `.tfvars`, plan and state as untrusted input: parse only, never `eval`.
- Hide `sensitive = true` values and anything that looks like a secret in plan or state files in every output format.
- Write the SQLite DB outside the repo by default, or under a git-ignored `.infragraph/` directory.
- verify runs subprocesses with explicit argv (no shell), timeouts, and a scratch copy of the module.

## Phases (each lands with tests; ATDD via the atdd ledger)

| Phase | Scope | Tier | Acceptance |
|---|---|---|---|
| 0 | Repo scaffold, pyproject, uv, pytest, fixtures dir with 6 sample stacks (public S3, open SG to RDS, wildcard IAM role, cross-account trust, module chain, aws-cli deploy script) | sonnet | `uv run pytest -q` green on an empty suite; fixtures `terraform validate`-free (pure HCL parse) |
| 1 | store + tf_extractor + refs + `sync`/`map` | opus (L1 model) | sync of each fixture produces expected node/edge counts; re-sync of unchanged tree reparses 0 files; staleness exits 2 |
| 2 | `slice` + `coverage` + `route` | sonnet | slice of `aws_db_instance.main` includes its SG, subnet group, KMS key and referencing outputs, within the budget |
| 3 | iam.py + `exposure` + rule spec | opus (security) | each fixture's planted issue is found with the correct hop path; a hardened twin of each fixture yields zero findings (mutation check: delete the rule and the test fails) |
| 4 | `impact` + `delta --fail-on widening` | sonnet | widening an SG CIDR in head exits 1; a tag-only change exits 0 |
| 5 | cli_extractor + plan_ingest | sonnet | `aws s3 cp ... s3://logs-bucket` links to `aws_s3_bucket.logs`; plan JSON marks replace actions |
| 6 | verify (AWS Emulator + moto fallback) + preflight | opus | the fixture stacks deploy on the emulator and every static anchor reads back; preflight refuses when real credentials are present |
| 7 | SKILL.md + codex review of phases 3 and 6 | primary + codex | skill loads, and the worked example in it runs verbatim |

Prerequisites to install, with your OK:
- `terraform` from brew, needed for phase 6 and plan ingest.
- AWS CLI v2 ≥ 2.35.0, needed for the emulator's own skill and for testing CLI linkage.
- The AWS Emulator Docker image, built from AWS's Dockerfile, since there's no public image.

## Decisions (2026-12-16)

1. OpenTofu is the primary binary (`tofu`), with `--binary terraform` supported. Parsing is the same for both.
2. Severity is plain `high` / `medium` / `low`. No CVSS score.
3. Packaging is a standalone CLI (`uv tool install`) plus a `SKILL.md`, like codegraph-slicer. It is not a Claude Code plugin.
4. Every phase is built through ecocoder with `--verify-cmd "uv run pytest -q"` and `--allowed-paths` scoped to that phase.
