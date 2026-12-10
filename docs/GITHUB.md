# Running on GitHub

## Fast path

The `sbom` input is optional. The composite Action generates an SBOM from the checked-out
repository when it is omitted. Add checkout first, then use the Action:

```yaml
name: impact

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      # Pinned to the action commit exercised by the remote-reference smoke workflow.
      - uses: mgillr/impact-rie@d1b1bd1819f821eea7cdaac4d4dc7724d5afb366
        with:
          fail-on: affected
          upload-sarif: "false"
```

The Action uses the SHA-pinned Syft action to produce CycloneDX JSON when `sbom` is empty.
Set `sbom` to a CycloneDX or SPDX JSON/XML file to use your own inventory instead. The
generated inventory is for the checked-out source and supported package manifests; it is
not a container-image scan or proof that the shipped artifact is complete.

The Action fetches OSV data, runs the policy, writes SARIF and a re-executable evidence
bundle, and uploads the evidence as a 30-day artifact. The output artifact contains the
SBOM and advisory data as well as scan outputs, so treat it as repository metadata.

## SARIF and permissions

The Action input `upload-sarif` defaults to `true`. To upload SARIF, grant
`security-events: write` and use a repository where code scanning is available:

```yaml
permissions:
  contents: read
  security-events: write
```

For private repositories without code-scanning access, or fork pull requests, set
`upload-sarif: "false"`. The evidence artifact and policy result still work.

## Reference and release status

Repository visibility controls who can resolve this Action; consumers need read access to
the repository. The example pins the exact commit that passed the remote Action smoke test.
There is no Marketplace listing. When updating the Action, change the reference only to a
newly tested full 40-hex commit SHA. Do not use a mutable branch or tag as a production
reference.

`.github/workflows/action-consumer-smoke.yml` exercises that immutable remote reference
through GitHub's Action resolver. It runs inside this repository; the separate real-CVE
client workflow exercises sample package manifests, but neither substitutes for customer
interviews or field use in an independently owned repository.

All third-party actions in this repository are pinned to full commit SHAs. The current
JavaScript actions use Node 24; re-check the upstream runtime as well as the SHA when
intentionally updating an action.

## Scheduled monitoring

`.github/workflows/impact-watch.yml` runs on pushes to `main`, pull requests, a daily
schedule, and manual dispatch. It uses the local Action, so it needs no committed `sbom.json`.
SARIF upload is disabled for private repositories and pull requests; evidence is retained
as an artifact.

## Remediation proposals (human review required)

`.github/workflows/impact-remediate.yml` is a separate, manual workflow:

- configure the `impact-approval` environment with a required reviewer before enabling it;
- it opens a proposal pull request with the plan and evidence;
- it never enables auto-merge. A human must review and merge.

The environment is a repository setting; merely naming it in YAML does not create reviewer
protection.

## Fork and trust boundaries

Fork pull requests receive no repository secrets and have a read-only token. Do not use
`pull_request_target` with a checkout of an untrusted fork head. The receipt proves
reproducibility from bundled inputs; it does not prove that the SBOM is complete, supplier
claims are honest, or the product is secure. Bundles are plaintext and are not erasure.

The Action exposes status `0` for success, `10` for policy breach, and `20` for execution
error. Its final enforcement step maps these to action-step exit codes `0`, `1`, and `2`.
The CLI retains legacy exit code `1` unless `--exit-codes strict` is requested.

CI installs from the committed `uv.lock` with `uv sync --locked`. The Action itself installs
the source package; its runtime has no third-party Python dependencies.

## Before relying on it

- Test the workflow in a consumer repository and check its SARIF/artifact permissions.
- Re-verify pinned SHAs during dependency updates.
- Configure the remediation environment's required reviewer if enabling that workflow.
- Read `SECURITY.md` and `SUPPORT.md`; this is not a hosted, multi-tenant, or regulated service.
