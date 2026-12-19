# drift: source versus deployed IAM (read-only)

```
infragraph-slicer drift <root-or-db> --account <12-digit> [--profile P] [--region R] [--out DIR] [--json]
infragraph-slicer drift <root-or-db> --from <snapshot.json> [--account <12-digit>] [--json]
```

`verify` is an alias of `drift`. `<root-or-db>` is a Terraform/Terragrunt root (synced to a temp database) or an
existing sync database.

## What it reads

Live mode makes exactly two calls, as argv lists with no shell, and nothing else:

1. `aws sts get-caller-identity --output json`
2. `aws iam get-account-authorization-details --output json`

You type `--account`. If the caller's account differs, the run stops with exit 2 and the IAM call is never made.
The subprocess gets a scrubbed environment (PATH, HOME, the AWS credential/profile/region/SSO/CA variables);
`AWS_ENDPOINT_URL*` is always stripped. `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CA_BUNDLE` are kept, so an `endpoint_url` or `credential_process` in your own aws config is trusted exactly as it is for any aws command; the scrub does not defend against a hostile environment or home directory. A `--from` snapshot must carry all four lists (`UserDetailList`, `GroupDetailList`, `RoleDetailList`, `Policies`). Timeouts: 30s and 180s. Output over 64 MiB is refused. The permission
needed is `iam:GetAccountAuthorizationDetails` (in SecurityAudit and ReadOnlyAccess).

The raw response is saved to `<out>/drift-<account>.json`, mode 0600. It contains full policy text: treat it as
sensitive and keep `--out` out of version control. `--from` re-reads that file and makes no aws call at all.

## What it compares

For the account's roles, users, groups and customer-managed policies: trust policy (roles), inline policies,
attached managed policies, permissions boundary, path, and customer policy documents. Documents are compared
semantically (URL-decoded; statement order, single versus list, action case, `*` versus `{"AWS":"*"}` ignored).
AWS-managed policies are compared by attachment ARN only.

Status per item: `match`, `drift`, `live-only`, `code-only`, `unresolved`. A source value that sync could not
resolve is `unresolved`, never `match`. Identities whose account or name is unresolved are listed as `unplaced`.

## Controls

ACC001 (identity can grant itself more access) and ACC002 (workload can reach broader credentials) run on the live
snapshot through the same code as `exposure`: the live data is rendered into the node shapes the extractor
produces. Each row says whether the control holds live and whether that differs from source. A `possible` result
is `unresolved`, never `holds`.

## Live-only identities by class

A live account holds many identities no source defines. Each `live-only` identity is classed:

- `aws-reserved`: a role under `/aws-reserved/sso.amazonaws.com/` whose trust's Allow statements name only the Identity
  Center SAML provider of the snapshot's own account (`saml-provider/AWSSSO_..._DO_NOT_DELETE`). An `AWSReservedSSO_*`
  name alone counts for nothing.
- `service-linked`: a role under `/aws-service-role/` whose trust's Allow statements name only service principals.
  Only a role can take either class, and only Allow statements decide it (a Deny only narrows). A path or a name is free
  for anyone to pick, so neither classes an identity alone: a foreign account or provider, a mixed trust, an unread trust,
  a statement with NotPrincipal, unknown principals or an effect other than Allow/Deny, an Allow with no principal, or any
  user, group or policy is `not-in-code`.
- `not-in-code`: everything else.

The JSON carries `live_only_classes` (counts) and a `class` key on each live-only identity item; nothing is dropped.
Markdown leads with `## Needs a look` (drifted identities, not-in-code live-only identities that can escalate, any live
ACC001/ACC002 control that fails, including on a reserved role), then the summary with the counts per class, and lists
reserved and service-linked identities in their own section. They do not by themselves drive exit 1; a not-in-code live-only
identity still does, with or without escalation. JSON `needs_a_look` is the same list. A path can be chosen by whoever
creates the role, so a failing control on a reserved identity still exits 1.

## Exit codes and output

- 0: no drift and no live-only control failure.
- 1: an identity is `drift` or a not-in-code `live-only`, a control fails live but not in source, or a control differs.
  `aws-reserved` and `service-linked` live-only identities alone do not count.
- 2: could not run (missing aws CLI, auth error, AccessDenied, account mismatch, bad or truncated snapshot, JSON nested too deeply, bad source).
- 3: no drift seen, but something could not be compared (a live policy could not be read, or a source value is unresolved), so the account's state is unknown. Drift (1) wins over 3.

`code-only` alone exits 0 but marks the report INCOMPLETE; `unresolved` exits 3 (`"incomplete": true` in JSON), because a
clean exit with unresolved values is not a clean bill. JSON is `schema: 1`: account, snapshot.origin,
incomplete, summary (per kind: match, drift, live_only, code_only, unresolved), items, controls, rules,
unplaced, unattributed, exit.

## Limits

- Group membership is compared per user (facet `group:<name>`); a membership the source cannot resolve is `unresolved`.
- Instance profiles, S3/KMS resource policies, security groups and SCPs are out of scope (v7.1).
- If any source side is unresolved the item is `unresolved` even when the known part already differs.

## Reading a local AWS Emulator (`--emulator`)

`drift --emulator --emulator-endpoint https://127.0.0.1:<port> --emulator-ca <ca.pem> <source>` reads the emulator's IAM
instead of AWS. It is an explicit opt-in: the endpoint must be `https://127.0.0.1:<port>` or `https://localhost:<port>`
(no path, no other host), the emulator's CA file must exist, and the account is always `000000000000`. The aws calls get
dummy keys, never your own credentials, and `--profile` and `--from` are refused. Without `--emulator`, `AWS_ENDPOINT_URL*`
is still stripped from the environment.

## Reading a simulate line (`settle-simulate`)

A possible ACC001 finding whose reason is a condition or scope carries an `aws iam simulate-principal-policy` line with one
`--context-entries ContextKeyName=<key>,ContextKeyValues=VALUE,ContextKeyType=<type>` placeholder per Condition key of the
statement that grants the action (keys are validated; an odd key is left out and said so). Replace each `VALUE` (and the type, `ip` for aws:sourceip, `boolean`, `numeric` or `date` for the keys that need one) with the
request context you want to test, run it, then:

```
infragraph-slicer settle-simulate <aws-output.json>
```

It prints one line per action: `allowed`, `denied`, or `unresolved(missing keys: ...)`. `implicitDeny` that lists
`MissingContextValues` is unresolved (supply the key), not denied; the per-resource results are read too: `explicitDeny`
anywhere is denied, a top-level `allowed` never hides a resource that is not allowed. Exit 0 every action allowed, 1 any denied, 3 nothing denied
but something unresolved or the output truncated, 2 not simulate-principal-policy output. It only reads the file.
