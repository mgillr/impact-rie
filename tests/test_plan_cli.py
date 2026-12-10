# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys

from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
    commitment,
)
from impact_rie.receipt import make_bundle, save_bundle

DJANGO = Purl.parse("pkg:pypi/django@4.2.1")
RELEASES = [ProductRelease("product-a", "1.0.0", frozenset({DJANGO}))]
ADVISORIES = [
    Advisory("GHSA-1", ("CVE-2026-1",), (AffectedPackage("PyPI", "django", ranges=(VersionRange("0", fixed="4.2.2"),)),))
]


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=120,
    )


def paths(tmp_path):
    return (
        tmp_path / "plan.json",
        tmp_path / "payload.json",
        tmp_path / "body.md",
    )


def test_plan_writes_action_payload_and_body(tmp_path):
    bundle = tmp_path / "bundle.json"
    save_bundle(bundle, make_bundle(RELEASES, ADVISORIES))
    out, payload, body = paths(tmp_path)
    result = run("plan", bundle, "--out", out, "--payload", payload, "--pr-body", body)
    assert result.returncode == 0, result.stderr
    assert "actions=1" in result.stdout and "certain=1" in result.stdout
    assert "auto_merge=false" in result.stdout

    plan = json.loads(out.read_text())
    assert plan["auto_merge"] is False
    assert plan["actions"][0]["proposed_version"] == "4.2.2"
    workflow = json.loads(payload.read_text())
    assert workflow["client_payload"]["auto_merge"] is False
    assert workflow["client_payload"]["plan_digest"] == commitment(plan)
    text = body.read_text()
    assert "GHSA-1" in text and "4.2.2" in text and "auto-merge" in text.lower()


def test_plan_is_byte_deterministic(tmp_path):
    bundle = tmp_path / "bundle.json"
    save_bundle(bundle, make_bundle(RELEASES, ADVISORIES))
    outputs = []
    for index in range(2):
        folder = tmp_path / f"run-{index}"
        folder.mkdir()
        out, payload, body = paths(folder)
        assert run("plan", bundle, "--out", out, "--payload", payload, "--pr-body", body).returncode == 0
        outputs.append((out.read_bytes(), payload.read_bytes(), body.read_bytes()))
    assert outputs[0] == outputs[1]


def test_empty_plan_is_allowed_and_explicit(tmp_path):
    bundle = tmp_path / "bundle.json"
    save_bundle(bundle, make_bundle([ProductRelease("p", "1.0.0", frozenset({DJANGO}))], [Advisory("NO-1", (), (AffectedPackage("PyPI", "flask", versions=frozenset({"9"})),))]))
    out, payload, body = paths(tmp_path)
    result = run("plan", bundle, "--out", out, "--payload", payload, "--pr-body", body)
    assert result.returncode == 0, result.stderr
    assert "actions=0" in result.stdout
    assert "No remediation actions" in body.read_text()


def test_tampered_bundle_refuses_to_plan(tmp_path):
    bundle = tmp_path / "bundle.json"
    document = make_bundle(RELEASES, ADVISORIES).to_dict()
    document["report"]["findings"] = []
    bundle.write_text(json.dumps(document))
    out, payload, body = paths(tmp_path)
    result = run("plan", bundle, "--out", out, "--payload", payload, "--pr-body", body)
    assert result.returncode == 1
    assert "error" in result.stderr
    assert not out.exists() and not payload.exists() and not body.exists()
