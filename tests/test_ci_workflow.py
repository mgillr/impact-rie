# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def test_ci_installs_from_the_committed_lockfile():
    assert "uv sync --locked" in WORKFLOW
    assert "uv run pytest" in WORKFLOW
    assert "pip install -e" not in WORKFLOW


def test_uv_action_is_sha_pinned():
    references = re.findall(r"^\s*-?\s*uses:\s*(\S+)", WORKFLOW, flags=re.MULTILINE)
    assert references, "workflow has no uses entries"
    for reference in references:
        assert re.search(r"@[0-9a-f]{40}$", reference), reference
    assert any(reference.startswith("astral-sh/setup-uv@") for reference in references)


def test_matrix_is_unchanged():
    for version in ('"3.10"', '"3.11"', '"3.12"'):
        assert version in WORKFLOW
