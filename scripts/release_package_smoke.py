#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Build and install-check the wheel and sdist without publishing either."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command: list[str], *, cwd: Path = ROOT) -> None:
    subprocess.run(command, cwd=cwd, check=True, timeout=300)


def main() -> int:
    temp_root = Path(os.environ.get("TMPDIR", tempfile.gettempdir()))
    with tempfile.TemporaryDirectory(
        prefix="impact-rie-release-", dir=temp_root
    ) as temporary:
        work = Path(temporary)
        dist = work / "dist"
        dist.mkdir()
        run(["uv", "build", "--out-dir", str(dist)])

        wheels = sorted(dist.glob("*.whl"))
        sdists = sorted(dist.glob("*.tar.gz"))
        if len(wheels) != 1 or len(sdists) != 1:
            raise RuntimeError(
                f"expected one wheel and one sdist; got {wheels!r}, {sdists!r}"
            )

        run(
            [
                "uv",
                "tool",
                "run",
                "--from",
                "twine",
                "twine",
                "check",
                str(wheels[0]),
                str(sdists[0]),
            ]
        )

        for label, artifact in (("wheel", wheels[0]), ("sdist", sdists[0])):
            environment = work / f"{label}-venv"
            run(["uv", "venv", str(environment), "--python", "3.12"])
            python = environment / "bin" / "python"
            impact = environment / "bin" / "impact"
            run(["uv", "pip", "install", "--python", str(python), str(artifact)])
            run([str(impact), "--help"])

        print(
            "wheel and sdist build, twine-check, and install successfully: "
            f"{wheels[0].name}, {sdists[0].name}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
