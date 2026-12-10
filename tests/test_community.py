# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_contribution_path_is_actionable():
    text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    lowered = text.lower()
    assert "pytest" in text
    assert "proofline" in lowered
    assert "pull request" in lowered
    assert "security" in lowered


def test_conduct_and_ownership_are_declared():
    conduct = (ROOT / "CODE_OF_CONDUCT.md").read_text(encoding="utf-8")
    assert "Contributor Covenant" in conduct
    owners = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    assert "@mgillr" in owners
    routing = (ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml").read_text(encoding="utf-8")
    assert "blank_issues_enabled" in routing
    assert "security" in routing.lower()


def test_proofline_is_explained_with_an_evidence_summary():
    text = (ROOT / "docs" / "PROOFLINE.md").read_text(encoding="utf-8")
    assert "proofline.json" in text
    assert "gate" in text.lower()
    assert "evidence" in text.lower()
    assert "verified" in text.lower()
