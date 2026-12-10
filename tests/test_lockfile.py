# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_lockfile_pins_the_project_and_its_development_dependencies():
    text = (ROOT / "uv.lock").read_text(encoding="utf-8")
    assert re.search(r"^version = 1$", text, flags=re.MULTILINE)
    names = {name.lower() for name in re.findall(r'^name = "([^"]+)"$', text, flags=re.MULTILINE)}
    for required in ("impact-rie", "cryptography", "pytest"):
        assert required in names, required


def test_the_lockfile_is_consistent_with_the_declared_dependencies():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    dev = pyproject.split("[project.optional-dependencies]", 1)[1]
    assert "cryptography>=41" in dev
    assert 'name = "cryptography"' in lock
    assert 'name = "pytest"' in lock


def test_release_documentation_explains_locked_installs():
    text = (ROOT / "docs" / "RELEASE.md").read_text(encoding="utf-8")
    assert "uv sync --locked" in text
