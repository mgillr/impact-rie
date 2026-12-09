# Watch service and scale index

## Release index

`ReleaseIndex.from_releases` maps `(ecosystem, package name)` to the sorted releases that contain it. For a changed advisory, `cone_for_advisory` unions the releases of its affected packages. In the 200-release test only one release contains the advisory's package, so the candidate cone is one release rather than 200.

An unversioned package identity is indexed regardless of version; exact version decisions remain with the impact engine.

## Watch service

`WatchService(releases, vex, store)` processes successive `AdvisorySnapshot`s:

1. An unchanged snapshot digest produces no new receipt.
2. Changed advisory IDs are computed from the previous snapshot.
3. The candidate cone is the union of releases that previously had findings for those advisories and the releases returned by the release index.
4. The proven `revalidate` path computes the new report.
5. If any revalidated release is outside the indexed candidate cone, the service refuses to store a receipt (`WatchError`): the fast index may not silently under-approximate.
6. A `WatchReceipt` records the snapshot digest, changed advisories, revalidated and reused releases, indexed candidates and a digest of the resulting report.

`WatchStore` retains receipts in SQLite keyed by snapshot digest, so duplicate observation is idempotent and history survives restart.

## Measured

- 200 releases, one advisory: indexed candidates = **1**, revalidated = **1**, reused = **199**.
- The test also asserts the watch report equals a full `impact` run after a withdrawal.

## Durable identity and restart

Receipts are keyed by `(inventory_digest, content_digest)`, where the content digest covers advisories only: polling the same evidence with a new `fetched_at` writes nothing. The latest snapshot per inventory is stored alongside its receipts, so a restart reloads its baseline instead of treating the feed as new. Two inventories observing the same snapshot keep separate receipts.

The store takes an exclusive `flock` on `<database>.lock`; a second writer fails with `WatchError` instead of silently interleaving. SQLite uses `busy_timeout`, WAL and `synchronous=FULL`, and `PRAGMA user_version` gates the schema migration from the original snapshot-keyed table.

`prune(keep_latest=N)` keeps the newest N receipts per inventory. `impact receipts --store watch.sqlite3` prints totals, inventories and each latest receipt.

## Limits

- Indexing is by package identity, so it narrows work but cannot prove sublinear worst-case cost; one advisory can name an ecosystem-wide package.
- The first observation materialises every release.
- Watch receipts are unkeyed commitments, not signed attestations.
- No background daemon, scheduler or network polling loop is included; the service is driven by supplied snapshots.
- Snapshot freshness depends on the caller's feed transport and clock.
