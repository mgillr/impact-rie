# Remediation planning

## What it does

`plan_remediation(report, advisories, releases)` converts affected or unknown findings into deterministic `RemediationAction` records:

| Reason | Confidence | Meaning |
|---|---|---|
| `upgrade_to_fixed` | certain | The current version is numerically below the highest comparable fixed version |
| `no_fixed_version` | manual | The advisory declares no fixed version |
| `incomparable_fixed_versions` | manual | Two declared fixed versions cannot be ordered |
| `incomparable_version` | manual | The installed version cannot be compared safely |
| `affected_despite_fixed_version` | manual | An explicit version match exists at or above the declared fix |
| `unknown_requires_review` | manual | The engine could not decide |

Every action names the release, advisory, component purl, current version and either a proposed version or an explicit manual reason.

## CI payload

`to_workflow_payload()` emits a GitHub `workflow_dispatch`-style object:

```json
{"event_type": "impact-remediation",
 "client_payload": {"actions": [], "auto_merge": false, "plan_digest": "..."}}
```

`to_pr_body()` renders the same actions as a review table. Auto-merge is structurally disabled and `from_dict` refuses any plan that sets it true.

## CLI

```bash
impact plan impact-bundle.json \
  --out remediation-plan.json \
  --payload remediation-payload.json \
  --pr-body remediation-pr.md
```

The bundle is re-verified before planning; a tampered bundle exits `1` and writes nothing. Outputs are the canonical plan, the workflow-dispatch payload and a reviewer-facing PR body. The command prints the action counts, the plan digest and `auto_merge=false`. It never opens a pull request or merges; a human (or a separately reviewed workflow) must act.

## Determinism

Actions are a sorted set; the plan digest is a SHA-256 commitment over the canonical plan. Permuting inputs cannot change the plan.

## Known limitation

A VEX `affected` statement for a component version outside the advisory's declared ranges (for example, a backported vulnerability) is not yet represented: the impact engine emits findings only for version matches. Until the engine models VEX identity matches, such a case produces no remediation action. This is recorded rather than guessed.

## Non-claims

A proposed version is not a tested patch, and the planner does not know whether an upgrade is API-compatible or safe. The plan is evidence for a human decision, not an autonomous release.
