# infragraph

## Why use infragraph

Big infra repos are too much to read, for you or an LLM agent. infragraph parses Terraform, OpenTofu and Terragrunt into a local SQLite graph, so questions get short answers with file and line.

- **Built for big repos.** Thousands of Terragrunt stacks sync in full in a few minutes.
- **Small answers.** A module-pin question comes back in a couple of lines instead of kilobytes of raw output.
- **Honest findings.** Confirmed, possible or mitigated, each with a reason. Unresolved never reads as safe.
- **Local.** Nothing leaves your machine except two optional read-only AWS calls in `drift`. Ships a Claude Code skill.

## What it answers

It answers questions like:

- What does this stack create, and where does this value actually come from? (file and line)
- What depends on this module or VPC? What breaks if I change it?
- Which identities can grant themselves more access? Which workloads or CI jobs can reach broader credentials?
- Did this PR widen access? Does the deployed IAM still match the code?

Everything runs locally against your checkout. Nothing is uploaded, and the only cloud calls are the two read-only ones `drift` makes when you run it.

The CLI is `infragraph-slicer`. It ships with a [Claude Code](https://docs.claude.com/en/docs/claude-code) skill so an agent can drive it.

## Install

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/) (or pipx).

```sh
uv tool install git+https://github.com/lecholette/infragraph
infragraph-slicer --version
```

If your shell can't find `infragraph-slicer` afterwards, run `uv tool update-shell` and open a new terminal.

With pipx: `pipx install git+https://github.com/lecholette/infragraph`.

From a clone:

```sh
git clone https://github.com/lecholette/infragraph
cd infragraph
uv tool install .
```

### Claude Code skill (optional)

Copy the skills into your Claude Code skills folder:

```sh
mkdir -p ~/.claude/skills
cp -R skill/infragraph-slicer skill/infragraph-wa-audit ~/.claude/skills/
```

Then ask Claude Code questions about your infra repo, for example "use infragraph-slicer with --db graph.db: which roles can be assumed from outside the account?"

### Update or remove

```sh
uv tool upgrade infragraph-slicer
uv tool uninstall infragraph-slicer
```

## Quick start

Build the graph once, then query it.

```sh
# Plain Terraform / OpenTofu
infragraph-slicer sync --db graph.db path/to/terraform

# Ask questions
infragraph-slicer query --db graph.db --kind resource --type aws_security_group
infragraph-slicer show  --db graph.db aws_iam_role.app
infragraph-slicer query --db graph.db --refs-to aws_vpc.main --depth 2
infragraph-slicer coverage --db graph.db          # what couldn't be resolved, and why
```

`sync` is incremental, so rerunning it after a change is fast.

### Terragrunt with private module repos

Terragrunt live repos usually pin modules from private git repos. infragraph never fetches over the network on its own. Point it at local clones instead:

```sh
# 1. See which module repos and refs the live repo pins
infragraph-slicer prepare-modules --live ~/src/live-repo --dry-run

# 2. Check out the pinned refs from your local clone (once per module repo; nothing is fetched unless you add --fetch)
infragraph-slicer prepare-modules --live ~/src/live-repo \
  --repo 'git@github.com:your-org/modules.git=~/src/modules'

# 3. Sync, using the module mappings step 2 wrote
infragraph-slicer sync --db graph.db ~/src/live-repo $(cat ~/infragraph-work/module_sources.args)
```

Each pinned commit is checked out once, as a sparse worktree under `~/infragraph-work/modules/`. Refs that can't be used (missing tag, repo not cloned and so on) are reported with the stacks they affect.

`get_env`, `run_cmd`, `sops_decrypt_file` and other helpers are never executed. Values built from them show as UNRESOLVED with the reason. See [docs/terragrunt.md](docs/terragrunt.md).

## Commands

| Command | What it does |
|---|---|
| `sync` | Parse a Terraform/Terragrunt root into the graph (`--plan`/`--state` to add plan or state JSON) |
| `query` | List nodes by kind, type, module, name, attribute or references |
| `show` | One node: attributes with source file:line, refs, instances, module chain |
| `map` | Repo overview: stacks, modules, counts |
| `slice` | A token-budgeted slice of the graph around targets, for feeding an LLM (markdown by default; falls back to stubs when the budget is too small) |
| `route` | Suggests which command answers a question |
| `impact` | Blast radius of changing a resource or module |
| `coverage` | Unresolved values and diagnostics by stack and root cause |
| `exposure` | Security findings (compact markdown, JSON, JSONL or SARIF; `--fail-on` for CI) |
| `delta` | What a change widens, base vs head (PR gate) |
| `drift` | Compare live IAM with the code (read-only, see below) |
| `replay` | Run incident and regression cases ([docs/replay.md](docs/replay.md)) |
| `wa` | Well-Architected review context and audit |
| `batch` | Run many read-only commands in one process |

Each command has `--help`.

## Security checks

`exposure` reports findings with a confidence: **confirmed** (proven from the code), **possible** (depends on a value that couldn't be resolved, with the reason) or **mitigated** (a guard was found, such as a condition or a disabled endpoint). Unresolved values never read as safe.

Every possible finding names what is unresolved (for example `var.aws_account_id has no value`, a `get_env` call, a module output) and carries a settle step: a read-only AWS command with validated values, an input to pass (`sync --state` / `--plan` with JSON you trust), or a plain statement that nothing read-only settles it. Settle steps never run terraform or terragrunt in the scanned repo. Every finding has an `id` that is stable across runs on the same input.

The default markdown is compact: confirmed findings first with full evidence, then possible and mitigated findings collapsed by identity and granting statement, each group with its top reason and the read-only command that settles it. `--expand possible|mitigated|all` shows every member, and `--format jsonl` gives one finding per line for `grep` or `jq`. JSON always keeps every finding.

A stack's account can come from its path (`aws/prod/<account>/<region>/`). It is labelled as a path convention and used for display, scope and settle steps, but never clears or confirms a finding on its own.

Each finding is tagged `prod`, `nonprod` or `unknown`, inferred from paths like `aws/prod/<account>/` and from the stack that instantiates a shared module. `--prod` and `--nonprod` filter the markdown only and say how many findings they hid; `unknown` never counts as nonprod.

JSON output is minified (add `--pretty` for people) and stores each rule's text and each unresolved-value gap once. `--confidence`, `--rule`, `--anchor` and `--limit` narrow the output, and every narrowed view says how many findings it left out, how many of those were unresolved, and the command that shows the rest. `--fail-on` always looks at every finding.

ACC001/ACC002 settle commands include a read-only `aws iam simulate-principal-policy` line naming the role that holds the permission. Condition keys appear as typed `--context-entries` placeholders. `infragraph-slicer settle-simulate <output.json>` reads AWS's answer and says allowed, denied, or unresolved with the missing keys named (exit 0/1/3). When AWS reports missing context keys, it prints the `--context-entries` flags to add and stays unresolved until a run reports none. Run it against your account to settle a possible finding with AWS's own evaluator, including your SCPs and permission boundaries.

Rules cover public exposure, cross-account trust, wildcard grants, hardening (IMDSv2, encryption, logging, WAF log redaction of Authorization and Cookie headers) and access paths:

- **ACC001:** an identity can grant itself more access (policy edits, PassRole chains, function code updates and similar).
- **ACC002:** a workload or CI role (EC2, Lambda, ECS, GitHub Actions OIDC) can reach broader credentials.

See [docs/access.md](docs/access.md).

### PR gate

```sh
infragraph-slicer delta --root . --git-base origin/main --fail-on widening
```

Exits 1 when the change widens access or exposure, 2 when something couldn't be parsed (so a broken file never passes as clean).

### Live drift (read-only)

```sh
infragraph-slicer drift graph.db --account 123456789012 --profile my-readonly-profile --out ./drift
```

`drift` makes exactly two read-only AWS calls: `sts get-caller-identity` and `iam get-account-authorization-details`. You type the account. If your credentials point at a different one, it stops before reading IAM. It needs `iam:GetAccountAuthorizationDetails`, which is included in the AWS managed `SecurityAudit` and `ReadOnlyAccess` policies. It then compares the IAM it read with the code and reruns ACC001/ACC002 on the live data. The snapshot it saves contains full policy text and is written mode 600. Keep it out of version control. Rerun offline with `--from drift/drift-<account>.json`. Details in [docs/drift.md](docs/drift.md).

If your AWS SSO session has expired, `drift` stops before reading IAM and tells you to run `aws sso login --profile <profile>`.

Live-only identities are split into `aws-reserved` (Identity Center), `service-linked` and `not-in-code`. A role counts as reserved or service-linked only when its path and its trust are the ones AWS itself creates; users, groups and policies are always `not-in-code`. Reserved and service-linked roles don't make `drift` exit 1 on their own, but a live escalation on any of them still does. A policy that isn't one whole document (a choice between documents, a merge, a dynamic block) reads `unresolved`, never as a guessed union.

## Code plus real state

infragraph reads code, so it tells you what's *declared*. Pair it with read-only cloud reads to check what's *real*. It's built for that split: the graph narrows a question down to the exact resource, file and line, and a handful of targeted reads confirm it, so you don't have to dump a whole account.

- **Plan and state.** `sync --plan plan.json --state state.json` (from `terraform show -json`) adds values that are only known after apply, so fewer things show as unresolved.
- **Settle commands.** A "possible" finding says what evidence would settle it and, where it can, prints the read-only `aws` command to run (for example `aws iam get-role-policy ...` or `aws s3api get-bucket-policy ...`). Run it yourself or let your agent run it.
- **`drift`.** One command that reads an account's IAM (two read-only calls) and compares it with the code. See above.
- **Live verdicts.** `exposure --live drift-<account>.json` reads the snapshot `drift` saved (no AWS call) and adds a live verdict to each ACC001/ACC002 finding in that account: `fails`, `holds`, `unresolved` or `absent`. Confidence never changes; `holds` only appears when the live re-run actually evaluated that identity or workload. Documents for attached AWS-managed policies in the snapshot are used ahead of the built-in table.
- **Questions, not findings.** `exposure --format questions` groups possible findings by the question they ask (trust, attachments, policy document, account, resource policy, context, or an infragraph evaluation limit), with how many findings each one blocks and how to answer it. The markdown summary also has an Accounts section: each account with the evidence that decides it.
- **Your own scripts.** Shell scripts that call `aws` are parsed into the graph too (`query --kind cli_call`), so out-of-band changes made by scripts show up next to the Terraform.

With an agent, a good loop is: ask infragraph, take the few resources it points at, confirm each with a read-only `aws ... get`/`describe`/`list` call under a read-only role (the AWS managed `ReadOnlyAccess` or `SecurityAudit` policy), and report what matched and what didn't. Keep write permissions out of the agent's credentials.

## Limits

- Static analysis: values only known after apply, or computed by helpers that aren't executed, show as unresolved.
- AWS rules only. Other providers (Kubernetes, Vault, Grafana and so on) are parsed into the graph but have no security rules.
- Permission boundaries, SCPs and session policies aren't subtracted from reach, so access findings can be overstated.
- `terragrunt.stack.hcl` isn't supported yet.

## Checked against AWS's own policy evaluator

`scripts/emulator_smoke.sh` builds the official [AWS Emulator](https://github.com/aws/aws-emulator) (latest LTS, telemetry off) in Docker, loads the IAM policies infragraph parsed from the replay corpus, and asks the emulator's `simulate-principal-policy` and Access Analyzer `check-access-not-granted` whether each ACC001/ACC002 verdict holds. It also checks the other direction: identities infragraph reports no escalation for must be denied. It exits nonzero on any disagreement, when nothing was compared, or when it couldn't clean up its containers. It never touches a real AWS account. See [docs/emulator.md](docs/emulator.md).

## Development

```sh
uv sync
uv run pytest -q
uv run pyright
uv run infragraph-slicer replay tests/incidents
```

Test fixtures use AWS documentation placeholder account IDs only. Tests never call AWS.

## License

Apache License 2.0. See [LICENSE](LICENSE).
