#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Install this checkout into a fresh client virtualenv and exercise it end to end.

Nothing is faked: a new venv is created, the package is installed from the
checkout under test, and every command runs through that venv's own `impact`
entry point against a local stub OSV endpoint.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]

ADVISORY = {
    "id": "GHSA-e2e-django",
    "aliases": ["CVE-2026-9999"],
    "summary": "E2E stub advisory for django",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"name": "django", "ecosystem": "PyPI"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.2"}]}
            ],
        }
    ],
}


def step(name: str) -> None:
    print(f"[ok] {name}", flush=True)


def run(command: list[object], cwd: Path, expect: int = 0) -> subprocess.CompletedProcess:
    result = subprocess.run(
        [str(item) for item in command], cwd=cwd, capture_output=True, text=True
    )
    if result.returncode != expect:
        raise SystemExit(
            f"command failed ({result.returncode} != {expect}): {' '.join(map(str, command))}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


class StubOsv:
    """A local OSV-compatible endpoint; no external network is used."""

    def __enter__(self) -> str:
        advisory = ADVISORY

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                body = json.dumps({"vulns": [advisory]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_address[1]}/v1/query"

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="impact-e2e-"))
    venv = work / "client-venv"
    impact = venv / "bin" / "impact"

    run(["uv", "venv", str(venv), "--python", "3.12"], work)
    run(["uv", "pip", "install", "--python", venv / "bin" / "python", PROJECT], work)
    assert impact.exists(), "the client venv must expose its own impact entry point"
    step("install")

    (work / "requirements.txt").write_text(
        "django==4.2.1\nrequests==2.31.0\n# unpinned below\nflask\n"
    )
    generated = run(
        [impact, "sbom", "--requirements", "requirements.txt", "--out", "sbom.json"], work
    )
    assert "components=2" in generated.stdout and "skipped=1" in generated.stdout
    run([impact, "sbom", "--installed", "--out", "env-sbom.json"], work)
    step("sbom")

    with StubOsv() as endpoint:
        fetched = run(
            [
                impact, "fetch-osv", "--sbom", "sbom.json", "--endpoint", endpoint,
                "--cache", "cache.json", "--out", "advisories.json",
            ],
            work,
        )
        assert "advisories=1" in fetched.stdout
    assert json.loads((work / "advisories.json").read_text())["vulns"][0]["id"] == "GHSA-e2e-django"
    step("fetch-osv")

    scanned = run(
        [impact, "scan", "--sbom", "sbom.json", "--advisories", "advisories.json", "--out", "bundle.json"],
        work,
    )
    assert "affected=1" in scanned.stdout
    step("scan")

    verified = run([impact, "verify", "bundle.json"], work)
    assert "VERIFIED" in verified.stdout
    step("verify")

    breached = run(
        [impact, "scan", "--sbom", "sbom.json", "--advisories", "advisories.json",
         "--out", "ignored.json", "--fail-on", "high"],
        work,
        expect=1,
    )
    assert "policy" in breached.stderr.lower()
    run(
        [impact, "scan", "--sbom", "sbom.json", "--advisories", "advisories.json",
         "--out", "ignored.json", "--fail-on", "critical"],
        work,
    )
    step("policy")

    planned = run(
        [impact, "plan", "bundle.json", "--out", "plan.json",
         "--payload", "payload.json", "--pr-body", "pr.md"],
        work,
    )
    assert "actions=1" in planned.stdout and "auto_merge=false" in planned.stdout
    payload = json.loads((work / "payload.json").read_text())
    assert payload["client_payload"]["auto_merge"] is False
    step("plan")

    conformance = run(
        [impact, "conformance", "--corpus", PROJECT / "conformance" / "corpus.json"], work
    )
    assert "failed=0" in conformance.stdout
    step("conformance")

    cases = sorted(path for path in (PROJECT / "clients").iterdir() if path.is_dir())
    assert len(cases) >= 5
    for case in cases:
        bundle = work / f"{case.name}-bundle.json"
        arguments = [
            impact, "scan", "--sbom", case / "sbom.json",
            "--advisories", case / "advisories.json", "--out", bundle,
        ]
        if (case / "vex.json").exists():
            arguments += ["--vex", case / "vex.json"]
        run(arguments, work)
        run([impact, "verify", bundle], work)
    step("clients")

    print("E2E CLIENT PASS", flush=True)


if __name__ == "__main__":
    main()
