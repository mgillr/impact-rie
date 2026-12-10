# Policy gating and SARIF

## Severity

An `Advisory` carries the exact severity strings its source declared: each OSV `severity[].score` and any `database_specific.severity` word. `severity_level` maps recognised words (`critical`, `high`, `moderate`/`medium`, `low`) to the highest level and returns `unknown` otherwise.

A CVSS vector alone is **not** converted to a level: computing it would be a guess, and the vector is preserved verbatim instead.

## Policy thresholds

`impact scan --fail-on <threshold>`:

| Threshold | Breaches when |
|---|---|
| `none` | never (default, preserving earlier behaviour) |
| `affected` | a finding is `affected` |
| `unknown` | a finding is `unknown` |
| `low`/`medium`/`high`/`critical` | a non-unaffected finding's advisory level is at least the threshold |

Advisories with no recognised level never breach a named level. Exit status is `1` on a breach, with a message on stderr; `0` otherwise. `unaffected` findings never breach.

## SARIF

`impact scan --format sarif --out report.sarif` emits SARIF 2.1.0:

- one rule per advisory present in the findings, carrying identifiers and the severity level;
- one result per finding with level `error` (affected), `warning` (unknown) or `note` (unaffected);
- a logical location naming the product release;
- a deterministic `partialFingerprints` value derived from advisory, release, status and components;
- the bundle receipt digest in `runs[0].properties.receipt`.

The document is a deterministic function of the report and advisories, so it is safe to diff and archive.

## Limits

- Severity is the source's claim, not an independently scored CVSS.
- A policy gate proves deterministic evaluation of supplied evidence; it does not prove the advisory or SBOM correct.
- SARIF has no SARIF-native notion of a supplier withdrawal beyond the status and reason text we emit.
- The bundle remains the re-executable evidence; SARIF is a reporting projection.
