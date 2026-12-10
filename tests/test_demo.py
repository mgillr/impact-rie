# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_withdrawal_demo_runs_and_records_the_cone():
    result = subprocess.run(
        [sys.executable, "scripts/withdrawal_demo.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    output = result.stdout
    assert "[1] initial observe" in output
    assert "affected=1" in output
    assert "[2] advisory withdrawn" in output
    assert "changed=1" in output and "revalidated=1" in output and "reused=1" in output
    assert "[3] retained receipts=2" in output
    assert "[4] report equals fresh impact: true" in output
    assert "DEMO PASS" in output


def test_demo_documentation_shows_the_recorded_output():
    text = (ROOT / "docs" / "DEMO.md").read_text(encoding="utf-8")
    assert "python scripts/withdrawal_demo.py" in text
    assert "DEMO PASS" in text
    assert "revalidated=1" in text
