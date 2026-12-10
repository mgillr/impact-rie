# Support

## What is supported

This is a research prototype. The supported surface is the latest commit on `main` and the latest tagged release (none is tagged yet):

- the documented CLI commands (`scan`, `verify`, `diff`, `watch`, `receipts`, `fetch-osv`, `sbom`, `plan`, `conformance`);
- the committed conformance corpus and client corpus;
- CycloneDX JSON/XML, SPDX 2.3 JSON, OSV and OpenVEX inputs as documented.

Not supported: the hosted/multi-tenant layer (it does not exist), Bitwise guarantees for every architecture and BLAS, or production security certification.

## Getting help

- Read the [documentation index](docs/README.md) first.
- Open a GitHub issue with the command, version or commit, expected and actual output, and a minimal input if possible.
- For a vulnerability, use the private channel in [SECURITY.md](SECURITY.md), never a public issue.

## Commercial contact

Licensing and collaboration: **rgillespie83@icloud.com**.

## Response expectations

Best-effort maintainer support. Security reports are triaged first; the target for a critical fix is 30 days.
