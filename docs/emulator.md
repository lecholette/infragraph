# Checking infragraph against the AWS Emulator

`scripts/emulator_smoke.sh` starts a local AWS Emulator, seeds its IAM from Terraform that infragraph itself parsed,
and compares what the emulator's IAM engine says with what infragraph reports. It never calls AWS: the only endpoint
is the container it starts.

```
scripts/emulator_smoke.sh [--no-build] [--corpus DIR] [--fixture DIR]
```

Exit 0: every comparison agrees. 1: a disagreement. 2: the emulator could not be used, the run compared no finding,
a confirmed finding could not be compared (a skip), or a container the run started could not be removed.
Containers are named `ig-v8b-emu-<pid>` and `ig-v8b-cli-<pid>`, so concurrent runs never touch each other. Each run
removes only its own; when a removal fails (the daemon connection dropped), the names still running are printed on
stderr. The image `ig-v8b-emu-img` is kept so the next run can use `--no-build`.

## What it starts

- The image is built from `scripts/emulator/Dockerfile` (the AWS-documented one) with `docker build --pull`, so the
  base image and the LTS package are always the latest.
- The emulator runs with `--telemetry off`, `--memory=2g` and `--auth off` (the client uses fixed dummy keys, exactly
  what `drift --emulator` sends). It has its own account, 000000000000, and ships one admin user (`emulator`) and two
  service-linked roles; the script never seeds or deletes those.
- A second container (`ig-v8b-cli-<pid>`, the official aws-cli image) shares the emulator's network namespace. A small `aws`
  shim on PATH runs `docker exec ... aws`, so the client reaches `https://127.0.0.1:9297` with the emulator's CA
  even when published ports are unreachable from the host (colima, a remote daemon). The same path works on Linux CI.
  Over an ssh docker host the script shares one ssh connection and retries a dropped one.
- Before anything is seeded the caller identity must be account 000000000000, or the run stops.

## What it compares

For every tree case under `tests/incidents` and `tests/emulator/cases` (or each `--corpus DIR`; delta cases have no
single account state and show as a `case` skip row, as does a case with nothing to compare), the code's
roles, users, inline policies, customer-managed policies, attachments (customer and AWS-managed) and permissions
boundaries are written into the emulator. An identity is seeded only from resolved values: any statement with an
unresolved value, a group membership, a duplicate name or an unresolved attachment marks the identity not seedable,
and every row about it reads `skip` with the reason. A skip never counts as agreement.

1. `simulate-principal-policy` for each ACC001/ACC002 finding that carries a settle line (the line infragraph prints,
   with the account rewritten to 000000000000). A confirmed finding must come back `allowed` for every required action
   and at least one other action of its catalog entry. A possible finding never disagrees; the row says either
   `emulator allowed (would confirm)` or `emulator denied`, and the summary counts both.
   ACC002 rows have check `role-caps`: they simulate the reachable role named in the row, so they test that role's
   capabilities only. The workload-to-role hop (trust, links, `lacking`) is infragraph's reasoning and is not tested.
2. `accessanalyzer check-access-not-granted` on the identity's policy documents for the same escalation actions
   (ACC001). A confirmed finding needs at least one document that grants them.
3. The deny side (`no-finding`): every seeded identity infragraph reports no ACC001 on, as anchor or as the role
   holding the grant, is simulated against the whole escalation catalog. The emulator must leave every entry
   incomplete. An entry it allows in full is an escalation infragraph missed, and the row is DISAGREE.
   `tests/emulator/cases/near_miss` holds roles one action short of an escalation (PassRole without a launch action,
   launch actions without PassRole) and one where `iam:*` is allowed and then denied outright.
4. `drift --emulator` on `tests/emulator/drift_fixture` (account 000000000000): every fixture identity and policy must
   match; then a live-only inline policy is added and the run must report it. The emulator's own built-ins show up as
   live-only and are the only live-only items allowed.

## Reading the table

`agree` and `DISAGREE` are comparisons. `info` is a possible finding with the emulator's answer beside it. `skip` means
the case cannot be compared (not seedable, no settle line, no policy document); read the reason column.

The summary line tallies each check on its own. A confirmed ACC001 gets a simulate row and an analyzer row on the same
facts, so the two are two views of one finding and are never added together.

What this does not test: the seeded documents are infragraph's own parse of the code (`policy_json` over the parsed
statements). The run checks the emulator's evaluation of what infragraph extracted; an extraction error such as a
mis-resolved variable or a dropped condition would be seeded as-is and could agree. Unresolved values are never seeded.

The emulator's IAM engine is not AWS's. A disagreement is a lead to check against a real account with the same settle
line, not proof either side is wrong.

## pytest

`pytest -m emulator` runs the script (skipped without docker or the image). The default run deselects the marker and
stays offline.
