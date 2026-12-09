# Watch daemon

## Loop

`PollDaemon(service, queries, clock, opener, endpoint, interval)` repeatedly:

1. fetches an OSV snapshot through the injected transport (default `urllib.request.urlopen`);
2. keys it by *advisory content* rather than `fetched_at`, so polling an unchanged feed creates no new receipt;
3. asks `WatchService` to observe changed content and retain a receipt;
4. waits on a stop event for `interval` seconds.

`run(max_cycles=N)` is bounded for tests and batch jobs; `stop()` ends an unbounded loop.

## CLI

```bash
impact watch \
  --sbom product-a.json \
  --query '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}' \
  --endpoint https://api.osv.dev/v1/query \
  --store watch.sqlite3 \
  --interval 300 \
  --cycles 1
```

`--query` also accepts `@file.json`. `--cycles` bounds the run; receipts accumulate in the SQLite store. Output reports cycles, new receipts and stored totals.

## Tested behaviour

- three polls of an unchanged feed produce one receipt;
- a changed feed produces a second receipt naming the changed advisory;
- `stop()` before `run` performs no network call;
- a malformed API response raises and stores nothing;
- the CLI polls a real loopback HTTP server and prints `cycles=2 receipts=1`.

## Resilience and observability

- Transient `FeedError`, `WatchError`, `OSError` and `sqlite3.Error` failures are retried with exponential backoff (`backoff_base`, doubling, capped by `backoff_cap`) up to `max_failures`, then re-raised.
- A bounded run (`max_cycles`) that ends on a failed attempt re-raises that error; an explicit `stop()` returns cleanly.
- `install_signal_handlers()` maps SIGTERM/SIGINT to `stop()` in the main thread.
- `daemon.log` records one structured entry per attempt (`cycle`, `outcome`, `error`), and `last_success_at` is the heartbeat an operator can alert on.

## Limits

- No service manager, supervision, retry/backoff, TLS termination, authentication or multi-tenant hosting is included.
- One poll is synchronous; a slow endpoint delays the loop.
- Snapshot freshness depends on the caller's clock and network.
- A receipt records what this node concluded, not that the feed is complete or honest.
