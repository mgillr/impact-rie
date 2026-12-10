# Sixty-second withdrawal demo

```bash
python scripts/withdrawal_demo.py
```

It builds two releases in a temporary watch store, observes one advisory, withdraws it, and shows that only the affected cone is revalidated while the untouched release is reused. It verifies that the incremental report equals a fresh full impact run, then prints the retained receipt count.

Recorded output:

```text
[1] initial observe: advisories=1 affected=1 revalidated=2 reused=0
[2] advisory withdrawn: changed=1 revalidated=1 reused=1
[3] retained receipts=2
[4] report equals fresh impact: true
DEMO PASS
```

## What it demonstrates

- One withdrawal propagates through the release index to exactly one release.
- The other release is reused, not recomputed.
- The incremental result is checked against a full recomputation in the same run.
- Receipts are durable, so the before/after evidence is retained.

## What it does not demonstrate

- Real clinical or customer data; the inputs are inline fixtures.
- Network partitions, Byzantine contributions or the hosted service.
- Any performance target; it prints counts rather than timing claims.
