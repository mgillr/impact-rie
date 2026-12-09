"""Command-line interface: scan, verify and diff impact bundles.

Exit codes: 0 success, 1 invalid or failing evidence, 2 usage error
(argparse).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from fractions import Fraction
from pathlib import Path

from .advisory import parse_openvex, parse_osv
from .daemon import PollDaemon
from .engine import revalidate
from .model import Advisory, ValidationError, VexStatement
from .receipt import (
    ReceiptError,
    load_bundle,
    make_bundle,
    save_bundle,
    verify_bundle,
)
from .sbom import load_sbom
from .watch import WatchService, WatchStore


def _load_advisories(paths: list[Path]) -> list[Advisory]:
    advisories: list[Advisory] = []
    for path in paths:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(document, dict) and isinstance(document.get("vulns"), list):
            records = document["vulns"]  # an OSV API response
        elif isinstance(document, list):
            records = document
        else:
            records = [document]
        advisories.extend(parse_osv(record) for record in records)
    return advisories


def _load_vex(paths: list[Path]) -> list[VexStatement]:
    statements: list[VexStatement] = []
    for path in paths:
        statements.extend(
            parse_openvex(json.loads(Path(path).read_text(encoding="utf-8")))
        )
    return statements


def _scan(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    reports = [
        load_sbom(path, max_skipped_ratio=args.max_skipped_ratio) for path in args.sbom
    ]
    releases = [report.release for report in reports]
    for report in reports:
        names = " ".join(report.skipped_components)
        print(
            f"skipped={len(report.skipped_components)} "
            f"ratio={report.skipped_ratio} {names}".rstrip()
        )
    advisories = _load_advisories(args.advisories)
    vex = _load_vex(args.vex)
    bundle = make_bundle(releases, advisories, vex)
    save_bundle(args.out, bundle)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    counts = bundle.report.counts()
    print(f"releases={len(releases)} advisories={len(advisories)} vex={len(vex)}")
    print(
        f"affected={counts['affected']} "
        f"unaffected={counts['unaffected']} unknown={counts['unknown']}"
    )
    print(f"receipt={bundle.receipt.digest()}")
    print(f"bundle={args.out}")
    print(f"elapsed_ms={elapsed_ms:.3f}")
    return 0


def _verify(args: argparse.Namespace) -> int:
    bundle = load_bundle(args.bundle)
    verify_bundle(bundle)
    expected = getattr(args, "expect_inputs", None)
    if expected and bundle.receipt.inputs_digest != expected:
        raise ReceiptError(
            f"expected inputs digest {expected}, got {bundle.receipt.inputs_digest}"
        )
    print(f"VERIFIED receipt={bundle.receipt.digest()} inputs={bundle.receipt.inputs_digest}")
    return 0


def _diff(args: argparse.Namespace) -> int:
    before = load_bundle(args.before)
    after = load_bundle(args.after)
    # Both endpoints must be genuine before any comparison is meaningful.
    verify_bundle(before)
    verify_bundle(after)
    result = revalidate(before.report, after.releases, after.advisories, after.vex)
    if result.report != after.report:
        raise ReceiptError(
            "incremental revalidation does not equal re-execution of the after bundle"
        )
    for advisory_id in result.changed_advisories:
        print(f"advisory {advisory_id}")
    print(f"revalidated={len(result.revalidated_releases)}")
    print(f"reused={len(result.reused_releases)}")
    if not result.changed_advisories:
        print("no changes")
    return 0


def _watch(args: argparse.Namespace) -> int:
    releases = [load_sbom(path).release for path in args.sbom]
    vex = _load_vex(args.vex)
    queries = []
    for value in args.query:
        text = Path(value[1:]).read_text(encoding="utf-8") if value.startswith("@") else value
        queries.append(json.loads(text))
    store = WatchStore(args.store)
    try:
        service = WatchService(releases, vex, store)
        daemon = PollDaemon(
            service,
            queries,
            opener=None,
            endpoint=args.endpoint,
            interval=args.interval,
        )
        receipts = daemon.run(max_cycles=args.cycles)
        print(f"cycles={daemon.cycles} receipts={len(receipts)} stored={len(store.receipts())}")
        for receipt in receipts:
            print(
                f"snapshot={receipt.snapshot_digest[:16]} "
                f"revalidated={len(receipt.revalidated_releases)} "
                f"reused={len(receipt.reused_releases)}"
            )
    finally:
        store.close()
    return 0


def _receipts(args: argparse.Namespace) -> int:
    store = WatchStore(args.store)
    try:
        rows = store.receipts()
        inventories = store.inventories()
        print(f"receipts={len(rows)} inventories={len(inventories)}")
        for inventory in inventories:
            latest = store.latest(inventory)
            print(
                f"inventory={inventory[:16]} latest={latest.snapshot_digest[:16]} "
                f"issued={latest.issued_at} "
                f"revalidated={len(latest.revalidated_releases)} "
                f"reused={len(latest.reused_releases)}"
            )
    finally:
        store.close()
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="impact",
        description="Revocation impact for regulated software interoperability scopes.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="classify SBOMs against advisories and write a bundle")
    scan.add_argument("--sbom", action="append", required=True, type=Path)
    scan.add_argument("--advisories", action="append", required=True, type=Path)
    scan.add_argument("--vex", action="append", default=[], type=Path)
    scan.add_argument("--out", type=Path, default=Path("impact-bundle.json"))
    scan.add_argument(
        "--max-skipped-ratio",
        type=Fraction,
        default=None,
        help="refuse an SBOM when the share of unidentifiable components exceeds this (e.g. 1/4)",
    )
    scan.set_defaults(handler=_scan)

    verify = commands.add_parser("verify", help="re-execute a bundle and check its receipt")
    verify.add_argument("bundle", type=Path)
    verify.add_argument(
        "--expect-inputs",
        help="pin the expected inputs digest obtained out of band",
    )
    verify.set_defaults(handler=_verify)

    diff = commands.add_parser("diff", help="show the cone revalidated between two bundles")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    diff.set_defaults(handler=_diff)

    watch = commands.add_parser("watch", help="poll OSV and retain one receipt per changed snapshot")
    watch.add_argument("--sbom", action="append", required=True, type=Path)
    watch.add_argument("--query", action="append", required=True)
    watch.add_argument("--vex", action="append", default=[], type=Path)
    watch.add_argument("--endpoint", default="https://api.osv.dev/v1/query")
    watch.add_argument("--store", type=Path, default=Path("watch.sqlite3"))
    watch.add_argument("--interval", type=float, default=60.0)
    watch.add_argument("--cycles", type=int, default=1)
    watch.set_defaults(handler=_watch)

    receipts = commands.add_parser("receipts", help="inspect the durable watch receipt store")
    receipts.add_argument("--store", type=Path, default=Path("watch.sqlite3"))
    receipts.set_defaults(handler=_receipts)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.handler(args)
    except (ValidationError, OSError, json.JSONDecodeError) as error:
        print(f"impact: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
