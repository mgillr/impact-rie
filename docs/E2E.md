# Client-shaped end-to-end rig

## What it does

`scripts/e2e_client.py` behaves like an adopter on a clean machine:

1. creates a **new virtualenv** and installs this checkout into it (never the development venv);
2. generates an SBOM from pinned requirements (and from the installed environment);
3. fetches OSV advisories from a **local stub endpoint** (no external network);
4. scans to an evidence bundle, verifies the receipt;
5. checks the policy exit codes (`--fail-on high` → 1, `--fail-on critical` → 0);
6. writes a remediation plan, workflow payload and PR body, asserting `auto_merge` is false;
7. runs the published conformance corpus;
8. scans and verifies all five representative client cases.

It prints one `[ok] <stage>` line per stage and ends with `E2E CLIENT PASS`.

## Running it

```bash
.venv/bin/python scripts/e2e_client.py
```

`tests/test_e2e_client.py` runs the same script and asserts every stage marker, so the rig cannot silently skip a stage.

## Requirements and limits

- `uv` must be on PATH; both the client venv and the stub server are local.
- The stub returns one advisory for every query, so it tests the pipeline, not advisory diversity.
- It does not run GitHub Actions itself; the workflows are validated structurally in `tests/test_github_action.py`.
- It does not test the hosted layer, which does not exist.
- It measures no performance target; timings are not asserted because they vary by machine.
