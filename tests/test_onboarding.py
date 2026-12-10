# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "quickstart"


def test_readme_has_install_and_runnable_quickstart():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "pip install" in text
    assert "examples/quickstart" in text
    assert "affected=1" in text
    assert "revalidated=1" in text


def test_docs_index_links_major_documents():
    text = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
    for document in (
        "PROOF.md",
        "POLICY.md",
        "GITHUB.md",
        "CONFORMANCE.md",
        "CLIENTS.md",
        "E2E.md",
        "DOD.md",
    ):
        assert document in text


def test_quickstart_inputs_run_and_show_the_withdrawal():
    result = subprocess.run(
        ["bash", "run.sh"],
        cwd=EXAMPLES,
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "IMPACT": str(ROOT / ".venv" / "bin" / "impact")},
    )
    assert result.returncode == 0, result.stderr
    assert "affected=1" in result.stdout
    assert "revalidated=1" in result.stdout
    assert "VERIFIED" in result.stdout


def test_missing_input_error_suggests_how_to_generate_it(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", "verify", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 1
    assert "hint:" in result.stderr
    assert "impact sbom" in result.stderr
