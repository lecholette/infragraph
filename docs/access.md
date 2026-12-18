# Access findings (ACC001, ACC002), settle commands, replay

## ACC001: which identities can grant themselves more access

Each finding names the escalating identity and the catalog entry. When workloads run as that role (an instance
profile, a Lambda `role`, an ECS `task_role_arn`, ...), one hop lists up to 5 of them and says how many more
are not listed; `access.workloads` / `access.workloads_omitted` carry the same data in JSON.

## ACC002: which workloads can obtain broader credentials

Sources are workloads that run as a role, and CI jobs. A GitHub Actions OIDC trust on a role (provider
`token.actions.githubusercontent.com`, `sub` condition) makes the CI job a source: the first hop reads
"CI job of GitHub Actions (<sub>) assumes <role> through OIDC provider ..." and the finding carries
`access.source = "ci"`. A wildcard or unresolved `sub` reads POSSIBLE. Provider URLs are not secrets.
Per source, targets are ordered cross-account first (source account and target account both known and
different; `access.cross_account` is true), then by the capability ranking (escalation, sensitive, account, other).

## Why a finding is only possible

`confidence: possible` prints its real reason, decided where the level is decided: `value unresolved`,
`trust not proven`, `condition or scope not proven`, `no bindable target in code` (the policy is fully literal but
no Resource names a target the escalation needs), `resource target not proven`, `workload-to-role link not
proven`. Findings with different reasons are never merged into one group. Unresolved never reads as safe.

## Settle commands (access gaps)

Every gap says what evidence is needed and, when one can be built, the read-only commands that settle it.
Commands come from fixed templates; every substituted value must full-match an anchored pattern, otherwise
no command is printed.

- Inline policy (`aws_iam_role_policy`): `aws iam list-role-policies --role-name X`, then
  `aws iam get-role-policy --role-name X --policy-name Y` (Y only when the policy's name is a literal that
  validates; otherwise pick it from the list output).
- Managed policy: `aws iam get-policy --policy-arn A`, then `aws iam get-policy-version --policy-arn A
  --version-id <DefaultVersionId>`; the version id is the `DefaultVersionId` returned by the first call.
- Unresolved ARN: no single command settles it; the evidence needed is the literal ARN or identity name the
  principal resolves to at apply time (`terraform plan`/state, module outputs) or a pinned value in the code.

## Replay

`infragraph-slicer replay tests/incidents` runs every incident case in-process (no network, no AWS) and prints
`PASS`, `FAIL` or `PENDING` per case; see [replay.md](replay.md) for the case layout and `expect.json`.
