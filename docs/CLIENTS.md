# Representative client corpus

Each directory under `clients/` is a self-contained case: `sbom.json`, `advisories.json`, optional `vex.json` and `expected.json`. `tests/test_clients.py` scans each one, checks the declared outcome and verifies the resulting receipt. `scripts/run_clients.sh` does the same through the CLI.

The expectations are derived from the documented status algebra, not from the implementation.

| Client | Format | Identity challenge | Evidence | Expected outcome |
|---|---|---|---|---|
| `python-saas` | CycloneDX | PyPI names | django range `0`–`4.2.2`; requests exact `2.31.0` | two `affected` findings |
| `java-monorepo` | CycloneDX | Maven purl splits `groupId` into the namespace | OSV names `org.apache.logging.log4j:log4j-core`, range to `2.15.0` | one `affected` finding |
| `go-service` | SPDX 2.3 | Go module path spans purl namespace and name | OSV `Go` package `github.com/acme/lib`, exact `1.2.3` | one `affected` finding; the `DEPENDS_ON` edge to the purl-less product is an unresolved reference |
| `npm-frontend` | CycloneDX | Scope is percent-encoded in the purl (`%40angular`) | OSV npm `@angular/core`, exact `1.0.0` | one `affected` finding |
| `container-image` | CycloneDX | One component has no purl | flask exact match plus supplier OpenVEX `not_affected` for the product | one `unaffected` finding; one skipped component reported |

## Why each expectation follows

- A version inside `introduced ≤ v < fixed` is a certain match; an exact `versions` entry is a certain match.
- Maven identity is `namespace:name`, Go identity is `namespace/name`, and npm identity is `namespace/name` after percent-decoding; the same package must be named the same way on both sides.
- A VEX statement for the product and vulnerability overrides the component match and is recorded with its justification.
- A component with no usable purl is never silently dropped: it appears in `skipped_components`.

## What this corpus establishes

It demonstrates that a team with an ordinary CycloneDX or SPDX JSON SBOM, an OSV advisory export and optional OpenVEX can run the standard path and get reproducible, receipt-verified results across Python, Java, Go and npm identities.

It does not establish:

- that every SBOM generator emits the required purls;
- that a real organisation's advisory set is complete;
- that the matching is semantically correct beyond package identity and version;
- that the Action has been field-tested on a real repository.
