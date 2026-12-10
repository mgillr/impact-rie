# Running on GitHub

## What is automatic and what is not

The Action automates fetching advisories, scanning, SARIF upload, evidence retention and policy exit. It does **not** generate SBOMs, open or merge remediation PRs without a workflow, or decide clinical risk. That is the human-in-the-loop boundary.

## Install the action

Reference the repository (no Marketplace release exists yet):

```yaml
- uses: your-org/impact-rie@main
  with:
    sbom: sbom.json
    fail-on: high
```

Inputs: `sbom`, `fail-on`, `max-skipped-ratio`, `osv-endpoint`, `cache`, `upload-sarif`, `out-dir`. Outputs: `receipt`, `status`, `sarif`.

The SBOM must already exist (for example from Syft or Trivy). The Action queries OSV for every component, scans, uploads SARIF and the evidence bundle, then fails on a policy breach.

## Scheduled monitoring

`.github/workflows/impact-watch.yml` runs daily and on demand:

- least privilege (`contents: read`, `actions: read`, `security-events: write` for SARIF);
- OSV snapshot cache restored between runs;
- SARIF uploaded to code scanning, evidence kept as an artifact.

## Remediation proposals (human approval required)

`.github/workflows/impact-remediate.yml`:

- runs only on `workflow_dispatch`;
- runs in the `impact-approval` environment, which you must configure with a required reviewer;
- opens a pull request with the plan and evidence;
- never enables auto-merge. A human reviews and merges.

## Fork policy

Fork PRs do not receive repository secrets or a write token. Do not use `pull_request_target` with a checkout of the fork head. The scheduled and remediation workflows run on the base repository only.

## Permissions

| Workflow | Needed |
|---|---|
| Scan/watch | `contents: read`, `actions: read`, `security-events: write` |
| Remediation | `contents: write`, `pull-requests: write` plus the approval environment |

## Trust boundary and exit codes

- Every third-party `uses:` is pinned to a 40-hex commit SHA with the tag in a trailing comment. Tags may move; SHAs do not.
- The Action runs `impact --exit-codes strict`: `0` success, `10` policy breach, `20` execution error. The enforcing step fails with `1` on a breach and `2` on an execution error, so CI can tell them apart. The CLI keeps the legacy `1` default unless `--exit-codes strict` is passed.
- `uv.lock` is not committed: dependency versions are resolved at install time. This is a known reproducibility gap.

## Before you rely on this

- Re-verify the pinned SHAs when a dependency needs updating; the pin, not the tag, is the contract.
- Store signing keys in secrets or use OIDC/Sigstore; never commit them.
- Cache the OSV snapshot to reduce load and rate-limit exposure.
- Read `SECURITY.md`: bundles and receipts are plaintext, and a receipt is not erasure.
- The Action is not yet released on the Marketplace or tested on a real consumer repository for a sustained period.
