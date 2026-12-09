# CLI and validation

## Commands

```bash
impact scan --sbom product-a.json --sbom product-b.json \
            --advisories osv.json --vex vendor.openvex.json \
            --out impact-bundle.json

impact verify impact-bundle.json

impact diff impact-bundle-before.json impact-bundle-after.json
```

- `scan` ingests one or more CycloneDX/SPDX SBOMs, one or more OSV records or OSV API responses, and optional OpenVEX documents. It writes a canonical bundle and prints the status counts, receipt digest and elapsed milliseconds.
- `verify` re-executes the bundle and compares the report and every receipt field.
- `diff` revalidates only the cone changed between two bundles and refuses to print a result unless it equals re-execution of the after bundle.

Exit codes: `0` success, `1` invalid or failing evidence, `2` usage error.

## Real public corpus

The CLI test embeds the real OSV record `GHSA-35jh-r3h4-6jhm` (lodash, CVE-2021-23337), fetched from `api.osv.dev` on 9 December 2026 and trimmed to the affected lodash entry. It is matched against a CycloneDX SBOM containing `pkg:npm/lodash@4.17.20`, then replayed with the advisory withdrawn. The diff revalidates the affected release and reports zero reused releases.

## Measured latency

Measured with the Python implementation on this development machine (single run medians of five, 1,000 releases, 200 advisories, one release per product):

| Operation | Median | Range |
|---|---:|---:|
| Full impact | 1,334 ms | 1,054–2,209 ms |
| Revalidate after one advisory change | 212 ms | 161–345 ms |

The revalidation revalidated 20 releases and reused 980, and its report equalled a full recomputation. These are single-machine Python measurements, not a production latency guarantee; real-time monitoring would require indexing and likely a compiled core.

These numbers are reproducible in work counts with the committed script:

```bash
.venv/bin/python scripts/bench_engine.py --releases 1000 --advisories 200
# {"full_ms":1761.514,"releases":1000,"advisories":200,
#  "revalidate_ms":112.069,"revalidated_releases":20,"reused_releases":980,
#  "revalidated_report_equals_full":true}
```

Only the timings vary by machine; the construction and the revalidated/reused counts do not.

## Adversarial cases covered

- malformed JSON, empty SBOM, SBOM with no usable purl;
- advisory versions that cannot be compared safely;
- VEX statements for unknown products or vulnerabilities;
- conflicting signed payloads (in the layered protocol) and duplicate advisory IDs;
- tampered bundle report or receipt;
- withdrawn advisories and VEX-only changes.

## Residual limits

- Matching is by package identity and version; it does not establish exploitability or reachability.
- It is not a scanner: it does not discover components, fetch all feeds, or generate SBOMs.
- The bundle proves what this engine concluded from the inputs it was given, not that those inputs are complete.
- No hosted service, CI integration or live feed loop is part of this milestone.
- The product directions (always-on monitoring, remediation workflows) remain product hypotheses, not demonstrated demand.
