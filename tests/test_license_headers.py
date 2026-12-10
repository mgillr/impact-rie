# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE_SUFFIXES = {".py", ".sh", ".yml", ".yaml", ".js", ".ts", ".tsx", ".mjs"}


def code_files():
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
    ).decode("utf-8").split("\0")
    return sorted(
        path
        for path in tracked
        if path and (Path(path).suffix.lower() in CODE_SUFFIXES or path == "pyproject.toml")
    )


def test_every_tracked_code_file_has_mit_and_copyright_attribution():
    files = code_files()
    assert files
    for relative in files:
        text = (ROOT / relative).read_text(encoding="utf-8")
        header = "\n".join(text.splitlines()[:8])
        assert "SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer" in header, relative
        assert "SPDX-License-Identifier: MIT" in header, relative
