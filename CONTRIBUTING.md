# Contributing

Thanks for considering a contribution. This project values small, evidence-backed changes.

## Setup

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e '.[dev]'
.venv/bin/pytest
```

## How work is organised

This repository uses [Proofline](docs/PROOFLINE.md): `proofline.json` is the contract of record, and each task has acceptance criteria (a red-to-green test, the full suite, scope, and a clean tree). Run `proofline next --owner lane-a` for the next task and `proofline status` for the state. Do not edit `proofline.json` or its gates to make a task pass.

## Pull requests

- One task per commit, with the task ID in the message.
- Add a test that fails before your change and passes after it.
- Keep the full suite green; never skip, delete or weaken a test.
- Stay inside the task's declared scope.
- Describe measured results, not intentions, and list anything still missing.

## Style

- Core code is standard-library only; `cryptography` is an optional `crypto` extra.
- Prefer explicit validation and deterministic ordering over implicit behaviour.
- Every module documents what it does **not** prove.

## Security

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md) and use GitHub's private advisory reporting.

## Conduct

All participation is covered by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
