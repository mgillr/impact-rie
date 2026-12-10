# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_readme_leads_with_the_withdrawal_wedge():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    tagline = text.split("\n\n")[1].lower()
    assert "withdraw" in tagline
    assert "revalidat" in tagline


def test_readme_states_non_claims_explicitly():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Non-claims" in text
    lowered = text.lower()
    for phrase in (
        "regulator-ready",
        "tenant-safe",
        "new category",
        "clinically validated",
        "clinical efficacy",
        "patient benefit",
        "why regulated scopes",
        "scientific priority",
    ):
        assert phrase not in lowered


def test_readme_describes_an_industry_neutral_use_case():
    text = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    assert "where it fits" in text
    assert "software and model supply chains" in text
    assert "existing sbom and advisory feed" in text
    assert "case study" in text
    assert "cve-2021-23337" in text
    assert "not a customer case" in text


def test_comparison_names_real_tools_and_stays_qualified():
    text = (ROOT / "docs" / "COMPARISON.md").read_text(encoding="utf-8")
    for tool in ("Grype", "Trivy", "Dependency-Track", "OpenVEX"):
        assert tool in text
    lowered = text.lower()
    assert "not" in lowered
    assert "differs" in lowered or "different" in lowered
