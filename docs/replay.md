# Incident / regression replay

`infragraph-slicer replay DIR` runs every case directory under DIR (a case is a directory holding `expect.json`).
Cases live in `tests/incidents/`. Each case syncs into a temp database outside the repo and evaluates in-process,
the same functions the CLI calls. No network, no AWS.

## Case layout

- Tree case: `tf/` (plain Terraform) or, when there is no `tf/`, the case directory itself (Terragrunt
  `live/` + `modules/`). Findings are checked from `exposure`.
- Delta case: `base/` and `head/`, each a tree. Runs both syncs, then `delta --fail-on widening`.
  A sync that raises counts as exit code 2. `findings` entries are checked against the head tree.
- Drift case: a tree (`tf/` or the case dir) plus `live.json`, a saved IAM snapshot. Compared offline with
  `drift`; no aws call. `expect.json` may add `account` (12 digits), `drift` (`items`: kind, name, facet, status;
  `exit_code`) and `controls` (rule ACC001/ACC002, identity `kind:name`, optional `live` holds|fails|unresolved
  and `relation` same|differs|unresolved). See docs/drift.md.

## expect.json

```json
{
  "pending": "literal",
  "findings": [
    {"rule": "ACC002", "anchor": "stack.live/dev/fn.aws_lambda_function.f",
     "confidence": "possible", "target_account": "222222222222", "present": true}
  ],
  "widening": false,
  "exit_code": 0
}
```

- `findings[].rule` must be a known rule id; `anchor` is a resource address or `stack.<relpath>.<address>`;
  `present` is required; `confidence` (`confirmed`|`possible`) and `target_account` (ACC002) are optional.
  `present: false` fails when any finding matches rule + anchor (+ confidence, target_account when given).
- `widening` and `exit_code` apply to delta cases (optional).
- `attributes` (tree cases only; IAM policy attributes): `[{"address": "aws_iam_policy.p", "attr": "policy", "resolved": true}]`.
  Both `show` and `coverage` must call the attribute resolved (or unresolved, for `false`); a policy attribute is
  resolved only when every field of every statement the IAM reader parsed is known.
- `pending`: names the build step that fixes the case. The file states the CORRECT behavior. While it still
  mismatches the case reports `PENDING` (not a failure); pytest marks it `xfail(strict=True)`. When the fix
  lands the case reports `FAIL: pending ... now passes` and the strict xfail fails: delete the `pending` key.
- Unknown keys, unknown rules or wrong types are errors at load.

Output is one line per case (`PASS`, `FAIL` with mismatches, or `PENDING`); exit is 1 when any case fails,
2 when DIR has no cases.
