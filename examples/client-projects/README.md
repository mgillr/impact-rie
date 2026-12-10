# Real-CVE client demos

These are small, dependency-manifest examples for testing the GitHub Action's
source-to-SBOM path. They are templates (`*.in`) so the main repository SBOM
scan does not catalog intentionally vulnerable demo dependencies. The manual
workflow copies one template into a temporary client workspace, asks the
SHA-pinned Syft action to generate CycloneDX, runs `impact-rie` against live
OSV data, and checks for a known CVE alias.

| Demo | Package/version | Expected OSV identifier |
|---|---|---|
| `npm-lodash` | lodash 4.17.20 | CVE-2021-23337 |
| `python-django` | Django 4.2.1 | CVE-2023-43665 |
| `java-log4j` | log4j-core 2.14.1 | CVE-2021-44228 |
| `go-xnet` | golang.org/x/net v0.7.0 | CVE-2023-3978 |

These versions are deliberately vulnerable test inputs. Do not copy them into
production manifests. The committed unit-test corpus remains deterministic;
the `*.json.in` SBOM/advisory snapshots were captured from successful workflow
runs and are replayed offline by tests. The manual workflow is a live integration
test and can change as OSV updates.
`docs/CLIENTS.md` distinguishes the fixture evidence from real customer usage.
