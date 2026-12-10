# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import pytest

from impact_rie.advisory import AdvisoryError, parse_openvex, parse_osv
from impact_rie.model import AffectedPackage, VersionRange

OSV = {
    "id": "GHSA-aaaa-bbbb-cccc",
    "aliases": ["CVE-2026-1234", "ghsa-aaaa-bbbb-cccc"],
    "summary": "Example advisory",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "django"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "4.2.2"},
                        {"introduced": "5.0"},
                        {"last_affected": "5.0.3"},
                    ],
                }
            ],
            "versions": ["4.2.1"],
        }
    ],
}

OPENVEX = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://example.test/vex/1",
    "author": "Example",
    "timestamp": "2026-01-01T00:00:00Z",
    "statements": [
        {
            "@id": "stmt-1",
            "vulnerability": {"name": "CVE-2026-1234"},
            "products": [{"@id": "pkg:pypi/demo-app@1.0.0"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
        },
        {
            "vulnerability": {"name": "CVE-2026-9999"},
            "products": [{"identifiers": {"purl": "pkg:pypi/demo-app@1.0.0"}}],
            "status": "under_investigation",
        },
    ],
}


def test_osv_ranges_versions_and_withdrawal():
    advisory = parse_osv(OSV)
    assert advisory.advisory_id == "GHSA-aaaa-bbbb-cccc"
    assert advisory.aliases == ("CVE-2026-1234",)
    assert advisory.withdrawn is False
    assert advisory.affected == (
        AffectedPackage(
            "PyPI",
            "django",
            frozenset({"4.2.1"}),
            (VersionRange("0", "4.2.2"), VersionRange("5.0", last_affected="5.0.3")),
        ),
    )
    assert parse_osv({**OSV, "withdrawn": "2026-02-01T00:00:00Z"}).withdrawn is True


def test_osv_rejects_unusable_records():
    with pytest.raises(AdvisoryError):
        parse_osv({"affected": OSV["affected"]})
    with pytest.raises(AdvisoryError):
        parse_osv({**OSV, "affected": []})
    with pytest.raises(AdvisoryError):
        parse_osv({**OSV, "affected": [{"package": {"ecosystem": "PyPI"}, "versions": ["1.0"]}]})
    git_only = {
        **OSV,
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "django"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "abc123"}]}],
            }
        ],
    }
    with pytest.raises(AdvisoryError):
        parse_osv(git_only)


def test_openvex_statements_and_timestamp_inheritance():
    statements = parse_openvex(OPENVEX)
    assert len(statements) == 2
    first, second = statements
    assert first.statement_id == "stmt-1"
    assert first.product_id == "pkg:pypi/demo-app@1.0.0"
    assert first.status == "not_affected"
    assert first.timestamp == "2026-01-01T00:00:00Z"
    assert second.statement_id.startswith("openvex:")
    assert second.status == "under_investigation"


def test_openvex_rejects_invalid_status_and_missing_justification():
    with pytest.raises(AdvisoryError):
        parse_openvex({**OPENVEX, "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "maybe"}]})
    with pytest.raises(AdvisoryError):
        parse_openvex(
            {
                **OPENVEX,
                "statements": [
                    {"vulnerability": {"name": "CVE-1"}, "status": "not_affected"}
                ],
            }
        )


def test_openvex_without_products_is_an_explicit_wildcard():
    statement = parse_openvex(
        {**OPENVEX, "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "affected"}]}
    )[0]
    assert statement.product_id == "*"
