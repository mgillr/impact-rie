# Impact engine and incremental revalidation

## Status algebra

For each release with at least one matching component, one finding is emitted per advisory:

| Status | Cause |
|---|---|
| `affected` | A VEX `affected` statement, or no VEX and a component version certainly matches |
| `unaffected` | Withdrawn advisory, VEX `not_affected` (with justification), VEX `fixed` |
| `unknown` | VEX `under_investigation`, or the version cannot be compared defensibly |

Releases with no matching component produce no finding; the report records what was considered rather than inventing an unaffected verdict for every release/advisory pair. VEX statements that name no known product or vulnerability are listed in `unmatched_vex`.

A relevant VEX statement is also honoured when the installed version lies outside the advisory's OSV range but the package identity matches. This represents backports: a supplier may know a release is affected, or that the vulnerable code is absent, despite the upstream range. Without VEX, an out-of-range release stays silent, and a withdrawn advisory never creates a finding from identity alone. The finding's `components` then list the identity-matched purls.

## Conservative matching

- Exact membership in OSV `versions` is certain.
- Numeric dotted versions are compared by integer segments, with missing segments treated as zero. For Go only, a single leading `v` is ignored for this comparison.
- A known `fixed` or `last_affected` upper bound is checked before an incomparable pre-release `introduced` marker. Versions at or above the known upper bound stay silent; versions inside an interval with unsupported bounds remain `unknown`.
- Anything else (pre-release suffixes, epochs, distro revisions) returns `unknown`.
- Ecosystems are compared case-insensitively; an unmapped purl type or unknown advisory ecosystem yields `unknown` when the package name matches, never a guessed match.
- PyPI names are normalised for case and `-_.` separators; other ecosystems compare exactly.

## Identity and VEX products

Purl path segments are percent-decoded on parse, so `pkg:npm/%40angular/core@1.0.0` matches OSV's `@angular/core`. Maven advisories name packages `groupId:artifactId`, which is compared against the purl namespace and name. A VEX statement applies when its product is the release product ID, the release key, `*`, or a **versioned purl** of an installed component; unversioned or malformed purl products stay explicitly in `unmatched_vex`.

## VEX precedence

Statements are ordered by a total key over the parsed instant: timezone-aware timestamps rank above naive ones, which rank above an empty timestamp; within a class the instant decides, then the statement ID. String order is never used as if it were time. A supplier assertion is recorded as the reason, not treated as ground truth.

## Coverage

Findings are sparse by design, so `coverage()` reports the size of the release-advisory product space, how many pairs produced findings, and how many were evaluated without one. This distinguishes "clean" from "never considered"; absence of a finding is not by itself an evidenced `unaffected` verdict.

## Incremental cone

`revalidate(previous, ...)` computes the changed advisory evidence set (advisory content **and** its applicable VEX statements) and the changed release set, then:

- cone = releases with previous or new findings for changed advisories, plus releases whose SBOM changed;
- findings outside the cone are reused;
- cone releases are fully recomputed against all advisories.

Tests assert the resulting report is exactly equal to a full `impact(...)` run, for both advisory withdrawal and VEX-only changes, and record `revalidated_releases` versus `reused_releases`.

## Cost and limits

A revalidation costs `O(|cone| × advisories × components)` rather than the full product. The goal is output-sensitive work, not a proof that every cone is small: a global advisory change can legitimately revalidate everything.

No claim is made that a matching version means the vulnerable code is reachable, or that a VEX claim is correct.
