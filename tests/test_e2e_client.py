# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_client_rig_installs_and_exercises_the_product():
    result = subprocess.run(
        [sys.executable, "scripts/e2e_client.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "E2E CLIENT PASS" in result.stdout
    for step in (
        "install",
        "sbom",
        "fetch-osv",
        "scan",
        "verify",
        "policy",
        "plan",
        "conformance",
        "clients",
    ):
        assert f"[ok] {step}" in result.stdout, (step, result.stdout)
