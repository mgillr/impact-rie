# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from dataclasses import replace

import pytest

from impact_rie.engine import impact
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
    VexStatement,
)
from impact_rie.receipt import (
    EvidenceBundle,
    ReceiptError,
    load_bundle,
    make_bundle,
    save_bundle,
    verify_bundle,
)

DJANGO = Purl.parse("pkg:pypi/django@4.2.1")
REQUESTS = Purl.parse("pkg:pypi/requests@2.31.0")


def inputs():
    releases = [
        ProductRelease("product-a", "1.0.0", frozenset({DJANGO})),
        ProductRelease("product-b", "2.0.0", frozenset({REQUESTS})),
    ]
    advisories = [
        Advisory("GHSA-1", ("CVE-2026-1",), (AffectedPackage("PyPI", "django", ranges=(VersionRange("0", fixed="4.2.2"),)),)),
        Advisory("OSV-2", (), (AffectedPackage("PyPI", "requests", versions=frozenset({"2.31.0"})),)),
    ]
    vex = [VexStatement("s1", "product-b", "OSV-2", "under_investigation")]
    return releases, advisories, vex


def test_bundle_round_trips_and_verifies(tmp_path):
    bundle = make_bundle(*inputs())
    assert verify_bundle(bundle) is True
    assert bundle.report == impact(*inputs())
    path = tmp_path / "bundle.json"
    save_bundle(path, bundle)
    assert load_bundle(path) == bundle
    assert verify_bundle(load_bundle(path)) is True


def test_receipt_is_order_independent_and_binds_inputs():
    releases, advisories, vex = inputs()
    receipt = make_bundle(releases, advisories, vex).receipt
    shuffled = make_bundle(
        list(reversed(releases)), list(reversed(advisories)), list(reversed(vex))
    ).receipt
    assert receipt == shuffled
    changed = replace(advisories[0], withdrawn=True)
    assert make_bundle(releases, [changed, advisories[1]], vex).receipt != receipt


@pytest.mark.parametrize("target", ["release", "advisory", "vex", "report", "receipt"])
def test_every_tampered_commitment_is_detected(target):
    bundle = make_bundle(*inputs())
    if target == "release":
        bad = replace(
            bundle,
            releases=(replace(bundle.releases[0], product_id="product-z"),) + bundle.releases[1:],
        )
    elif target == "advisory":
        bad = replace(
            bundle,
            advisories=(replace(bundle.advisories[0], withdrawn=True),) + bundle.advisories[1:],
        )
    elif target == "vex":
        bad = replace(
            bundle,
            vex=(replace(bundle.vex[0], status="affected"),),
        )
    elif target == "report":
        bad = replace(bundle, report=replace(bundle.report, findings=()))
    else:
        bad = replace(bundle, receipt=replace(bundle.receipt, findings_digest="0" * 64))
    with pytest.raises(ReceiptError, match="does not match"):
        verify_bundle(bad)


def test_policy_and_engine_versions_are_bound():
    bundle = make_bundle(*inputs())
    with pytest.raises(ReceiptError, match="policy"):
        verify_bundle(replace(bundle, policy_version="other-policy"))
    with pytest.raises(ReceiptError, match="engine"):
        verify_bundle(replace(bundle, engine_version="9.9.9"))


def test_empty_or_malformed_bundles_are_rejected():
    with pytest.raises(ReceiptError):
        make_bundle([], [], [])
    with pytest.raises(ReceiptError):
        EvidenceBundle.from_dict({"schema": "wrong"})


def test_bundle_canonical_bytes_are_stable():
    first = make_bundle(*inputs())
    second = make_bundle(*[list(reversed(part)) for part in inputs()])
    assert first.to_canonical_json() == second.to_canonical_json()
