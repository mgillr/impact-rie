# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import re
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION_FILES = [
    ROOT / "action.yml",
    ROOT / ".github" / "workflows" / "impact-watch.yml",
    ROOT / ".github" / "workflows" / "impact-remediate.yml",
]
PIN_FILES = [
    *ACTION_FILES,
    ROOT / ".github" / "workflows" / "ci.yml",
    ROOT / "docs" / "GITHUB.md",
]


def test_every_third_party_use_is_sha_pinned():
    for path in ACTION_FILES:
        for line in path.read_text(encoding="utf-8").splitlines():
            match = re.match(r"^\s*-?\s*uses:\s*(\S+)", line)
            if match:
                reference = match.group(1)
                if reference.startswith("./"):
                    continue
                assert re.search(r"@[0-9a-f]{40}$", reference), (path.name, reference)


def test_pinned_actions_use_the_verified_node24_release_labels():
    text = "\n".join(path.read_text(encoding="utf-8") for path in PIN_FILES)
    expected = {
        "actions/checkout": "v7.0.1",
        "actions/setup-python": "v7.1.0",
        "actions/cache": "v6.1.0",
        "actions/upload-artifact": "v7.0.2",
        "github/codeql-action/upload-sarif": "v4",
        "peter-evans/create-pull-request": "v8.1.3",
        "astral-sh/setup-uv": "v10.4.2",
        "anchore/sbom-action": "v0.24.4",
    }
    for action, release in expected.items():
        assert re.search(
            rf"uses:\s+{re.escape(action)}@[0-9a-f]{{40}}\s+#\s+{re.escape(release)}(?:\s|$)",
            text,
        ), action


def test_action_uses_strict_exit_codes():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert text.count("--exit-codes strict") >= 1
    assert "status == 10" in text or "status == \"10\"" in text or "10)" in text


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=120,
    )


def write_inputs(tmp_path):
    sbom = tmp_path / "sbom.json"
    osv = tmp_path / "osv.json"
    sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "product-a", "version": "1.0.0"}},
                "components": [
                    {"type": "library", "name": "django", "version": "4.2.1", "purl": "pkg:pypi/django@4.2.1"}
                ],
            }
        )
    )
    osv.write_text(
        json.dumps(
            {
                "id": "GHSA-1",
                "aliases": ["CVE-2026-1"],
                "affected": [
                    {
                        "package": {"name": "django", "ecosystem": "PyPI"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.2"}]}],
                    }
                ],
            }
        )
    )
    return sbom, osv


def test_strict_exit_codes_separate_breach_from_error(tmp_path):
    sbom, osv = write_inputs(tmp_path)
    out = tmp_path / "bundle.json"
    breach = run(
        "--exit-codes", "strict", "scan",
        "--sbom", sbom, "--advisories", osv, "--out", out, "--fail-on", "affected",
    )
    assert breach.returncode == 10, breach.stderr
    error = run("--exit-codes", "strict", "verify", tmp_path / "missing.json")
    assert error.returncode == 20
    legacy = run("scan", "--sbom", sbom, "--advisories", osv, "--out", out, "--fail-on", "affected")
    assert legacy.returncode == 1
    ok = run("--exit-codes", "strict", "scan", "--sbom", sbom, "--advisories", osv, "--out", out)
    assert ok.returncode == 0


def test_http_proxy_environment_is_honoured(monkeypatch):
    seen = []

    class Proxy(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            seen.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = b'{"vulns": []}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{server.server_address[1]}")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        request = urllib.request.Request(
            "http://example.invalid/v1/query",
            data=b'{"package": {"name": "x", "ecosystem": "npm"}}',
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            assert json.loads(response.read()) == {"vulns": []}
        assert seen and seen[0].startswith("http://example.invalid/v1/query")
    finally:
        server.shutdown()
        server.server_close()
