# OSV snapshots and alias resolution

## Snapshot

`AdvisorySnapshot(source, fetched_at, advisories)` is an immutable observation of an advisory source.

- Records are deduplicated by advisory ID. Two different records with one ID are refused.
- Withdrawals are preserved as `withdrawn=True` advisories rather than deleted, so a later receipt can show that a claim disappeared.
- The advisories are sorted, so `digest` (a SHA-256 commitment over source, time and content) is order-independent.
- `merge` resolves each ID from the snapshot observed later. Equal timestamps with different content are refused rather than guessed.

`fetch_osv_snapshot` POSTs OSV query objects through an injected transport (default `urllib.request.urlopen`) and accepts only responses containing `vulns`/`next_page_token`. Tests use a fake transport; the live query is skipped unless `OSV_LIVE=1`.

## Alias index

`AliasIndex.from_advisories` builds an identifier graph from each advisory's own ID and aliases. `resolve(identifier)` traverses the graph transitively and returns every reachable advisory ID, sorted. Queries are case-insensitive. Merging indexes unions their records.

This addresses the snowball problem where one flaw appears under a CVE, GHSA, PYSEC and OSV identifier: impact is attributed to all known records rather than whichever one a feed happened to name.

## Limits

- Aliases come from the advisory records; an unreported alias cannot be discovered.
- Alias equality is an identity claim, not proof that two records describe the same code path.
- Snapshots are not signed. The digest proves content, not origin.
- `fetched_at` is supplied by the caller; clock trust is external.
- OSV pagination (`next_page_token`) is not followed in this milestone.
