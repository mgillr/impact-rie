# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import pytest

from impact_rie.advisory import parse_osv

BASE = {
    "id": "GHSA-1",
    "affected": [
        {
            "package": {"name": "django", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.2"}]}],
        }
    ],
}


@pytest.mark.parametrize("aliases", [None, [], ["cve-2026-1"]])
def test_absent_null_or_empty_aliases_are_valid(aliases):
    document = dict(BASE)
    if aliases is not None:
        document["aliases"] = aliases
    advisory = parse_osv(document)
    expected = () if not aliases else ("CVE-2026-1",)
    assert advisory.aliases == expected


def test_a_non_list_alias_field_is_refused():
    with pytest.raises(Exception, match="aliases"):
        parse_osv({**BASE, "aliases": "CVE-2026-1"})
