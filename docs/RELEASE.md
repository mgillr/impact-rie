# Release process

## Versioning

Semantic versioning applies to the CLI and the receipt/bundle schemas:

- **MAJOR:** incompatible CLI or receipt-schema change;
- **MINOR:** new command, field or supported format;
- **PATCH:** compatible fix.

The current version is `0.1.0`. It is declared in `pyproject.toml`, in `impact_rie.__version__` and in `impact_rie.model.ENGINE_VERSION`; a test asserts they agree.

## Release checklist

1. Full suite green (`.venv/bin/pytest`).
2. Every Proofline task verified: `proofline status`.
3. `CHANGELOG.md` updated with the version and its limits.
4. `SUPPORT.md` and `SECURITY.md` current.
5. Tag `v0.1.0` and build the sdist/wheel from that exact commit.
6. Attach the verification summary (task IDs, gate outcomes, suite count) to the release notes.
7. A GitHub Marketplace listing only after the Action is field-tested.

The release is not yet tagged or published: this repository is `v0.1.0`-ready.

## Support policy

The latest `main` and latest tag are supported. Security fixes target 30 days for critical reports. There is no commercial SLA unless separately agreed.

## Evidence

Proofline gate reports are the release evidence. They are local to the machine that produced them (see `docs/PROOFLINE.md`), so release notes should quote the task list and decisions rather than link a private log.
