# Terragrunt support

`sync` reads `terragrunt.hcl` directly (python-hcl2 plus the shared value resolver). It never runs
terragrunt or terraform, never fetches a module and never calls a cloud API.

- Every directory holding a `terragrunt.hcl` is a stack, represented as a root-level module call
  `module.stack_<path>` (`/` becomes `__`, other characters `_`). `query`, `show`, `--module`,
  `--name`, `--refs-to/--refs-from` also accept `stack.<dir relative to the synced root>`.
- `inputs` become the module call's arguments. Only names the module declares bind; a variable
  marked `sensitive` is redacted, as is any key that looks like a secret.
- Remote sources are mapped to a local checkout with `--module-source` (repeatable; ssh, scp-style
  and https spellings of one repository compare equal). Nothing about a checkout's git state is read.
  - `PREFIX@REF=DIR`: you assert DIR holds exactly REF. Stacks pinned to `?ref=REF` follow it normally.
  - `PREFIX=DIR`: a substitute for any ref. The stack is followed, but every value, instance and finding
    derived from it (also through `dependency` outputs into other stacks) is `possible` with the reason
    `substitute checkout for ref X`, and mitigation proofs over it are withheld.
  - No mapping for the stack's ref: stack node, dependency edges and a `REMOTE_MODULE` gap.
  - The requested ref and the mapping used are recorded in the stack metadata (`show`). `..` in the
    source name or `//subdir` never maps; containment is checked against the mapping's own directory
    before anything is probed.
- `get_env()` is UNRESOLVED unless `--tg-env NAME=VALUE`. `run_cmd`, `sops_decrypt_file` and the
  AWS identity functions are never executed (diagnostic `TG_UNEVALUATED_FUNCTION`).
- `dependency "x" { config_path }` adds a `DEPENDS_ON` edge and `dependency.x.outputs.y` is
  rewritten to the target stack's module output, so it resolves through that stack's graph.
  `mock_outputs` are never evaluated, used or stored.
- `generate` blocks are not evaluated (`TG_GENERATE` at the block). The module files a block could
  write stay parsed, but findings from them are `possible` (an UNRESOLVED path: every module file).
  Only provider metadata is read from a block's `contents` (parsed read-only as HCL, never as module
  code): provider name, alias, region, allowed/forbidden account ids, `assume_role.role_arn` and the keys
  of `default_tags`; anything else is ignored and an unresolvable value is `UNRESOLVED`.
  `remote_state` records the backend and the allowlisted keys bucket, key, region, dynamodb_table,
  encrypt and workspace_key_prefix (resolved, `UNRESOLVED`, or `<redacted>` when the sensitivity closure finds
  the value derived from `sensitive()`, a secret-looking name or a secret-named map key; provenance itself holds locations only).
- Provenance: `show` on a stack (and the `inputs_provenance` / `source_provenance` JSON fields on its
  query row) says, per input and for `terraform.source`, which file and line wrote each contributing
  literal, following includes (merge order: the winning definition), locals, `include.x.locals.y`,
  `read_terragrunt_config(...).locals.y` and string interpolation. Resources show "value from stack
  input X set at file:line" for attributes fed by a stack input. Locations only, never values.
- `extra_arguments` var-files (`-var-file`, `required_var_files`, `optional_var_files`), `-var` and
  `env_vars` with `TF_VAR_` are not emulated: each is a `TG_UNSUPPORTED_OVERRIDE` and every variable
  it could set is UNRESOLVED, even when the module has a default. `read_tfvars_file` is not evaluated.
- An include (or `read_terragrunt_config`) that cannot be applied fails closed: inputs are UNRESOLVED,
  and so is `terraform.source` unless the stack sets it itself; `try()` never falls back over it.
- Evaluation of one stack shares a budget (expressions and config files); past it `TG_BUDGET` and the
  rest is UNRESOLVED.
- A root `terragrunt.hcl` with no `terraform` source (and no `.tf` files beside it) that another stack
  includes is shared configuration, not a stack.
- Nothing sensitive is stored: no mock outputs, only allowlisted remote_state keys, the scrubbed original
  form of a source (`git::ssh://git@github.com/acme/m.git//x?ref=v1`; the `git@` login stays, other userinfo
  and non-plain query values are redacted; the normalized host/path form is `source_normalized`), and `--tg-env` names (stacks are re-evaluated on every sync
  while `--tg-env` is given, since its values are not recorded).
- Rows and `show` for nodes inside a stack carry `stack` (relative path) and `stack_address` (address
  inside the stack's root module). `query --stack GLOB` filters on the stack path.
- Reads stay inside the sync boundary (the enclosing git repository, else the synced root) plus
  directories passed with `--module-source`. `find_in_parent_folders` stops at the boundary.
- Re-sync reparses a stack only when a file it read changed (including `find_in_parent_folders`
  probes and the module's top-level `.tf` files).

Diagnostics: `TG_PARSE_ERROR`, `TG_UNEVALUATED_FUNCTION`, `TG_DEPENDENCY_MISSING`,
`TG_DEPENDENCY_UNRESOLVED`, `TG_INCLUDE_NOT_FOUND`, `TG_READ_NOT_FOUND`, `TG_OUTSIDE_BOUNDARY`,
`TG_UNSUPPORTED` (including `terragrunt.stack.hcl`), `TG_SOURCE_UNRESOLVED`, `TG_NO_SOURCE`,
`TG_GENERATE`, `TG_UNSUPPORTED_OVERRIDE`, `TG_INPUTS_UNRESOLVED`, `TG_BUDGET`.

## Confinement, secrets and staleness

- Every file a stack reads (`terragrunt.hcl`, included and `read_terragrunt_config` files) goes through the same confined-read helper as `.tf` files:
  regular files only, inside the enclosing git repository (or the synced root) or inside a
  `--module-source` directory, under the per-file and per-sync budgets (each file is charged once per
  sync, however many stacks use it). A refused read is a diagnostic (`FILE_OUTSIDE_BOUNDARY`,
  `FILE_NOT_REGULAR`, `FILE_TOO_LARGE`, `SYNC_BUDGET_EXCEEDED`), marks the snapshot incomplete (every
  answer becomes `possible`) and leaves the stack's inputs UNRESOLVED.
- Inputs bound to a variable the module declares `sensitive = true` are replaced
  by the redaction marker before the stack is stored; taint then follows the same fixed point as for
  ordinary module calls.
- `sync`'s staleness check covers every file a stack read, every path it probed for existence
  and the module directories it followed.

## Coverage, account and region

`infragraph-slicer coverage --db G.db [--format markdown|json] [--stack GLOB]` answers "what could not be
resolved, and why". It reads the snapshot only: no files, no network, no AWS call.

- Per stack and overall: resources, attributes resolved vs unresolved, diagnostics. Every diagnostic is
  counted in exactly one root cause (`unmapped_remote_module`, `missing_ref`, `dependency_output`,
  `helper_function` for get_env/run_cmd/sops/aws_*, `unsupported_function`, `generate_file`, `parse_error`,
  `budget_cut`, `outside_boundary`, `other`); unresolved attributes add `data_source`, `computed_after_apply`
  and `redacted`. A code the tool does not know is `other`, never dropped, so the cause counts add up to the total.
- A `UNRESOLVED_REF` that points into a stack that could not be analysed (unmapped module) is counted under that
  stack's cause, so "map repo X ref Y" shows every stack it fixes, dependents included.
- `best_action` is the one flag or edit that removes the most stacks (`--module-source REPO@REF=DIR`,
  `--tg-env NAME=VALUE`, a missing include file). Helpers that are never executed have no action.
- Unresolved IAM policy attributes are listed with the resource's file:line and the stored expression text
  (also in `show --format json` as `file`, `line` and `raw` on the attribute). The text is whatever the sensitivity
  closure stored; this command decides nothing about secrets.
- Counts are per stack occurrence; `distinct_locations` is the older `map` count, which merges the same
  file, line and message across stacks.

Where a stack deploys, static answer only:

- `deployment` on a stack node (`show`, and `query --kind module --stack GLOB --format json`) gives the effective
  provider `account` (from `allowed_account_ids` and `assume_role.role_arn`; the account in the ARN counts) and
  `region`, each with the file:line it was written at and the contributing literals (`sources`, e.g. `region.hcl:2`),
  or UNRESOLVED with the reason. Conflicting accounts or regions are UNRESOLVED with `candidates`, never picked.
  Aliased providers are listed apart. `provider` blocks in `.tf` files beside the stack count too.
- `state_backend` (bucket, region) is separate: where state lives says nothing about where resources deploy.
- Resources carry `scope`: `global` (IAM, Route 53 zones and records, CloudFront, Organizations, classic WAF,
  WAFv2 with scope CLOUDFRONT, Shield, Global Accelerator, Budgets), `global_name` (S3 buckets: the name is global,
  the bucket lives in the provider region) or `regional`. Global resources show region `global`.
- `map --stacks [--stack GLOB] [--format json]`: one row per stack with account, region, state backend
  bucket/region, resources, global resources and unresolved %.
- Nothing here is verified against a live account. `sync` never calls AWS; `verify` is a separate step that sync does
  not run, and every deployment view says `live_verified: false`. `iam_role` in terragrunt.hcl is not read.
