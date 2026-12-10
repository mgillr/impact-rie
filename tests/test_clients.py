# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
from pathlib import Path

import pytest

from impact_rie.advisory import parse_openvex, parse_osv
from impact_rie.engine import impact
from impact_rie.receipt import make_bundle, verify_bundle
from impact_rie.sbom import parse_sbom

CLIENTS = Path(__file__).resolve().parents[1] / "clients"


def case_dirs():
    return sorted(path for path in CLIENTS.iterdir() if path.is_dir())


def load(case):
    sbom = json.loads((case / "sbom.json").read_text(encoding="utf-8"))
    advisories = json.loads((case / "advisories.json").read_text(encoding="utf-8"))
    vex_path = case / "vex.json"
    vex = json.loads(vex_path.read_text(encoding="utf-8")) if vex_path.exists() else None
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    return sbom, advisories, vex, expected


def test_corpus_is_representative():
    cases = case_dirs()
    assert len(cases) >= 5
    formats = {parse_sbom(load(case)[0]).format for case in cases}
    assert formats == {"cyclonedx", "spdx"}


@pytest.mark.parametrize("case", case_dirs(), ids=lambda path: path.name)
def test_client_case_matches_its_declared_expectation(case):
    sbom, advisories, vex, expected = load(case)
    parsed = parse_sbom(sbom)
    advisory_records = [parse_osv(document) for document in advisories]
    statements = parse_openvex(vex) if vex is not None else ()

    report = impact([parsed.release], advisory_records, statements)
    assert report.counts() == expected["counts"], case.name
    for release_key, pairs in expected["statuses"].items():
        for advisory_id, status in pairs.items():
            assert report.status(release_key, advisory_id) == status, (case.name, release_key, advisory_id)
    assert len(parsed.skipped_components) == expected["skipped_components"], case.name

    bundle = make_bundle([parsed.release], advisory_records, statements)
    assert verify_bundle(bundle)
    assert (
        bundle.receipt.digest()
        == make_bundle([parsed.release], advisory_records, statements).receipt.digest()
    )
