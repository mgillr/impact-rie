# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Command-line interface: scan, verify and diff impact bundles.

Exit codes: 0 success, 1 invalid or failing evidence, 2 usage error
(argparse).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

from .advisory import parse_openvex, parse_osv
from .conformance import run_corpus
from .generate import sbom_from_installed, sbom_from_requirements
from .feeds import (
    FeedError,
    fetch_osv_snapshot,
    load_cached_snapshot,
    queries_from_release,
    save_snapshot,
    snapshot_to_osv_documents,
)
from .daemon import PollDaemon
from .engine import revalidate
from .model import (
    Advisory,
    ValidationError,
    VexStatement,
    canonical_json,
    severity_level,
)
from .remediation import plan_remediation
from .receipt import (
    EvidenceBundle,
    ReceiptError,
    load_bundle,
    make_bundle,
    save_bundle,
    verify_bundle,
)
from .sarif import sarif_report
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
    if args.format == "sarif":
        document = sarif_report(bundle.report, bundle.advisories, bundle.receipt.digest())
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    else:
        save_bundle(args.out, bundle)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    counts = bundle.report.counts()
    print(f"releases={len(releases)} advisories={len(advisories)} vex={len(vex)}")
    print(
        f"affected={counts['affected']} "
        f"unaffected={counts['unaffected']} unknown={counts['unknown']}"
    )
    print(f"receipt={bundle.receipt.digest()}")
    print(f"output={args.out} format={args.format}")
    print(f"elapsed_ms={elapsed_ms:.3f}")

    breaches = _policy_breaches(bundle, args.fail_on)
    if breaches:
        print(
            f"impact: policy breach (--fail-on {args.fail_on}): "
            f"{len(breaches)} finding(s) [{', '.join(breaches[:5])}]",
            file=sys.stderr,
        )
        return 10 if args.exit_codes == "strict" else 1
    return 0


_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _policy_breaches(bundle: EvidenceBundle, fail_on: str) -> list[str]:
    """Names of findings that breach the requested policy threshold."""

    if fail_on == "none":
        return []
    levels = {advisory.advisory_id: severity_level(advisory.severity) for advisory in bundle.advisories}
    breaches = []
    for finding in bundle.report.findings:
        if finding.status == "unaffected":
            continue
        name = f"{finding.release_key}:{finding.advisory_id}:{finding.status}"
        if fail_on == "affected":
            if finding.status == "affected":
                breaches.append(name)
        elif fail_on == "unknown":
            if finding.status == "unknown":
                breaches.append(name)
        elif _SEVERITY_RANK.get(levels.get(finding.advisory_id, "unknown"), 0) >= _SEVERITY_RANK[fail_on]:
            breaches.append(name)
    return breaches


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


def _fetch_osv(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    now = args.now or datetime.now(timezone.utc).isoformat()
    releases = [load_sbom(path).release for path in args.sbom]
    unique: dict[tuple[str, str, str], dict] = {}
    for release in releases:
        for query in queries_from_release(release):
            package = query["package"]
            unique[(package["ecosystem"], package["name"], query["version"])] = query
    queries = tuple(unique[key] for key in sorted(unique))
    if not queries:
        raise FeedError("no SBOM component has a mappable ecosystem")

    snapshot = None
    if args.cache is not None and args.cache.exists():
        snapshot = load_cached_snapshot(args.cache, args.max_age_seconds, now)
    cache_state = "off" if args.cache is None else ("reused" if snapshot else "written")
    if snapshot is None:
        snapshot = fetch_osv_snapshot(queries, now, endpoint=args.endpoint)
        if args.cache is not None:
            save_snapshot(snapshot, args.cache)

    document = {"vulns": snapshot_to_osv_documents(snapshot)}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    print(f"queries={len(queries)} advisories={len(snapshot.advisories)} cache={cache_state}")
    print(f"output={args.out} elapsed_ms={elapsed_ms:.3f}")
    return 0


def _plan(args: argparse.Namespace) -> int:
    bundle = load_bundle(args.bundle)
    verify_bundle(bundle)
    plan = plan_remediation(bundle.report, bundle.advisories, bundle.releases)
    outputs = (
        (args.out, canonical_json(plan.to_dict()) + "\n"),
        (args.payload, json.dumps(plan.to_workflow_payload(), indent=2, sort_keys=True) + "\n"),
        (args.pr_body, plan.to_pr_body()),
    )
    for path, text in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    certain = sum(1 for action in plan.actions if action.confidence == "certain")
    print(
        f"actions={len(plan.actions)} certain={certain} "
        f"manual={len(plan.actions) - certain} digest={plan.digest()}"
    )
    print("auto_merge=false")
    return 0


def _sbom(args: argparse.Namespace) -> int:
    if args.installed:
        document, skipped = sbom_from_installed(), ()
    else:
        document, skipped = sbom_from_requirements(args.requirements)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(
        f"components={len(document['components'])} skipped={len(skipped)} "
        f"output={args.out}"
    )
    return 0


def _conformance(args: argparse.Namespace) -> int:
    results = run_corpus(args.corpus)
    failed = [result for result in results if not result.passed]
    for result in failed:
        print(f"FAIL {result.case_id}: {result.message}")
    print(f"cases={len(results)} passed={len(results) - len(failed)} failed={len(failed)}")
    return 1 if failed else 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="impact",
        description="Withdrawal-aware impact analysis for SBOM-backed releases.",
    )
    parser.add_argument(
        "--exit-codes",
        choices=("legacy", "strict"),
        default="legacy",
        help="legacy: 1 for a breach or an error; strict: 10 breach, 20 error",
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
    scan.add_argument(
        "--format",
        choices=("bundle", "sarif"),
        default="bundle",
        help="write the evidence bundle or a SARIF 2.1.0 report",
    )
    scan.add_argument(
        "--fail-on",
        choices=("none", "affected", "unknown", "low", "medium", "high", "critical"),
        default="none",
        help="exit 1 when a finding breaches this policy threshold (default: never)",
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

    fetch = commands.add_parser(
        "fetch-osv", help="query OSV for an SBOM's components, reusing a bounded-age cache"
    )
    fetch.add_argument("--sbom", action="append", required=True, type=Path)
    fetch.add_argument("--out", type=Path, default=Path("advisories.json"))
    fetch.add_argument("--cache", type=Path)
    fetch.add_argument("--max-age-seconds", type=int, default=86400)
    fetch.add_argument("--endpoint", default="https://api.osv.dev/v1/query")
    fetch.add_argument("--now", help="ISO timestamp used for cache age and snapshot metadata")
    fetch.set_defaults(handler=_fetch_osv)

    sbom = commands.add_parser(
        "sbom", help="generate a CycloneDX SBOM from pinned requirements or the environment"
    )
    source = sbom.add_mutually_exclusive_group(required=True)
    source.add_argument("--requirements", type=Path)
    source.add_argument("--installed", action="store_true")
    sbom.add_argument("--out", type=Path, default=Path("sbom.json"))
    sbom.set_defaults(handler=_sbom)

    plan = commands.add_parser(
        "plan", help="write a remediation plan, workflow payload and PR body (never merges)"
    )
    plan.add_argument("bundle", type=Path)
    plan.add_argument("--out", type=Path, default=Path("remediation-plan.json"))
    plan.add_argument("--payload", type=Path, default=Path("remediation-payload.json"))
    plan.add_argument("--pr-body", type=Path, default=Path("remediation-pr.md"))
    plan.set_defaults(handler=_plan)

    conformance = commands.add_parser(
        "conformance", help="run the published conformance corpus"
    )
    conformance.add_argument(
        "--corpus", type=Path, default=Path("conformance/corpus.json")
    )
    conformance.set_defaults(handler=_conformance)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.handler(args)
    except OSError as error:
        print(f"impact: error: {error}", file=sys.stderr)
        print(
            "hint: generate inputs with `impact sbom` and `impact fetch-osv`.",
            file=sys.stderr,
        )
        return 20 if args.exit_codes == "strict" else 1
    except (ValidationError, json.JSONDecodeError) as error:
        print(f"impact: error: {error}", file=sys.stderr)
        if "cannot read" in str(error):
            print(
                "hint: generate inputs with `impact sbom` and `impact fetch-osv`.",
                file=sys.stderr,
            )
        return 20 if args.exit_codes == "strict" else 1


if __name__ == "__main__":
    raise SystemExit(main())
