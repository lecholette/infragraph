# Terragrunt support

`sync` reads `terragrunt.hcl` directly (python-hcl2 plus the shared value resolver). It never runs
terragrunt or terraform, never fetches a module and never calls a cloud API.

- Every directory holding a `terragrunt.hcl` is a stack, represented as a root-level module call
  `module.stack_<path>` (`/` becomes `__`, other characters `_`). `query`, `show`, `--module`,
  `--name`, `--refs-to/--refs-from` also accept `stack.<dir relative to the synced root>`.
- `inputs` become the module call's arguments. Only names the module declares bind; a variable
  marked `sensitive` is redacted, as is any key that looks like a secret.
- Remote sources are mapped to a local checkout with `--module-source PREFIX=LOCAL_DIR`
  (repeatable; ssh, scp-style and https spellings of one repository compare equal). Unmapped
  sources stay a `REMOTE_MODULE` gap. `SOURCE_REF_MISMATCH` reports a checkout whose `.git`
  HEAD does not match `?ref=`, or says it cannot verify.
- `get_env()` is UNRESOLVED unless `--tg-env NAME=VALUE`. `run_cmd`, `sops_decrypt_file` and the
  AWS identity functions are never executed (diagnostic `TG_UNEVALUATED_FUNCTION`).
- `dependency "x" { config_path }` adds a `DEPENDS_ON` edge and `dependency.x.outputs.y` is
  rewritten to the target stack's module output, so it resolves through that stack's graph.
  `mock_outputs` are recorded in `show` and never used as a value.
- `generate` blocks that write `.tf` are parsed as extra files of the stack's module instance.
  `remote_state` is recorded as metadata only.
- Reads stay inside the sync boundary (the enclosing git repository, else the synced root) plus
  directories passed with `--module-source`. `find_in_parent_folders` stops at the boundary.
- Re-sync reparses a stack only when a file it read changed (including `find_in_parent_folders`
  probes, var files, the module's top-level `.tf` files and the `--module-source` checkout HEAD).

Diagnostics: `TG_PARSE_ERROR`, `TG_UNEVALUATED_FUNCTION`, `TG_DEPENDENCY_MISSING`,
`TG_DEPENDENCY_UNRESOLVED`, `TG_INCLUDE_NOT_FOUND`, `TG_READ_NOT_FOUND`, `TG_OUTSIDE_BOUNDARY`,
`TG_UNSUPPORTED` (including `terragrunt.stack.hcl`), `TG_SOURCE_UNRESOLVED`, `TG_NO_SOURCE`,
`TG_GENERATE_UNPARSED`, `TG_VARFILE_UNRESOLVED`, `TG_INPUTS_UNRESOLVED`, `SOURCE_REF_MISMATCH`.

## Confinement, secrets and staleness

- Every file a stack reads (`terragrunt.hcl`, included and `read_terragrunt_config` files, var-files,
  `.git` metadata of mapped checkouts) goes through the same confined-read helper as `.tf` files:
  regular files only, inside the enclosing git repository (or the synced root) or inside a
  `--module-source` directory, under the per-file and per-sync budgets (each file is charged once per
  sync, however many stacks use it). A refused read is a diagnostic (`FILE_OUTSIDE_BOUNDARY`,
  `FILE_NOT_REGULAR`, `FILE_TOO_LARGE`, `SYNC_BUDGET_EXCEEDED`), marks the snapshot incomplete (every
  answer becomes `possible`) and leaves the stack's inputs UNRESOLVED.
- Inputs and var-file values bound to a variable the module declares `sensitive = true` are replaced
  by the redaction marker before the stack is stored; taint then follows the same fixed point as for
  ordinary module calls.
- `sync`'s staleness check covers every file a stack read, every path it probed for existence
  (an optional var-file that appears later), the module directories it followed and the git state of
  mapped checkouts.
