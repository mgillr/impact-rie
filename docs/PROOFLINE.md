# Proofline in this repository

## What it is

[Proofline](https://github.com/mgillr) is an independent verification and delivery controller. `proofline.json` is the committed contract: it declares tasks, each with mandatory acceptance criteria and stop rules.

## How a task is proven

For every task, Proofline runs each criterion independently:

- **red-to-green:** the new test is replayed on the pinned base revision (where it must fail) and on the current tree (where it must pass);
- **suite:** the full test suite exits zero;
- **scope:** every changed file is inside the task's declared paths;
- **clean tree:** the work is committed locally.

A gate then issues PASS, FAIL or BLOCKED. Claims in a report are checked against the evidence; a task is never marked done by assertion.

## Why the evidence is not committed

`.proofline/` holds the local evidence log, pinned bases and gate reports. It is gitignored because it is machine- and clone-specific. The contract is committed instead, and the reports show the outcome of each gate.

## Evidence summary (snapshot)

As of 10 December 2026, the contract records **30+ verified tasks** across the I, J, K, L, M, N, O, Q, R, S, T, U and V tranches, covering exact arithmetic, admission, receipts, replication, multi-site inventory, feeds, remediation, the watch service, SARIF/policy output, the conformance corpus, five client cases, SBOM generation and the client end-to-end rig. This summary is a snapshot, not the authority: run `proofline status` in a checkout with the evidence store for the live state.

## Doing it yourself

```bash
proofline status
proofline next --owner lane-a
proofline verify <TASK>
proofline gate <TASK> --claims "<TASK> | done | <commit> | <tests> | <measured> | <missing>"
```

The claims line is checked against executed evidence: naming a test that does not exist, or a measurement that was not run, fails the gate.
