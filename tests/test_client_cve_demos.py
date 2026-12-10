import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO_ROOT = ROOT / "examples" / "client-projects"
sys.path.insert(0, str(ROOT / "scripts"))
from check_cve_demo import affected_advisories


def test_demo_packages_are_real_pinned_manifests():
    npm = json.loads((DEMO_ROOT / "npm-lodash" / "package.json.in").read_text())
    lock = json.loads(
        (DEMO_ROOT / "npm-lodash" / "package-lock.json.in").read_text()
    )
    python_requirements = (
        DEMO_ROOT / "python-django" / "requirements.txt.in"
    ).read_text()
    pom = (DEMO_ROOT / "java-log4j" / "pom.xml.in").read_text()
    go_mod = (DEMO_ROOT / "go-xnet" / "go.mod.in").read_text()

    assert npm["dependencies"]["lodash"] == "4.17.20"
    assert lock["packages"]["node_modules/lodash"]["version"] == "4.17.20"
    assert "Django==4.2.1" in python_requirements
    assert "<artifactId>log4j-core</artifactId>" in pom
    assert "<version>2.14.1</version>" in pom
    assert "golang.org/x/net v0.7.0" in go_mod


def test_live_cve_checker_accepts_affected_alias_and_rejects_missing_or_unknown():
    bundle = {
        "advisories": [
            {"advisory_id": "GHSA-example", "aliases": ["CVE-2021-23337"]}
        ],
        "report": {
            "findings": [
                {"advisory_id": "GHSA-example", "status": "affected"}
            ]
        },
    }
    assert affected_advisories(bundle, "cve-2021-23337") == ("GHSA-example",)

    with pytest.raises(ValueError, match="no advisory alias"):
        affected_advisories(bundle, "CVE-2020-0000")
    bundle["report"]["findings"][0]["status"] = "unknown"
    with pytest.raises(ValueError, match="no affected finding"):
        affected_advisories(bundle, "CVE-2021-23337")


def test_checker_cli_reports_the_real_cve_alias(tmp_path):
    bundle = tmp_path / "bundle.json"
    bundle.write_text(
        json.dumps(
            {
                "advisories": [
                    {"advisory_id": "GHSA-example", "aliases": ["CVE-2021-23337"]}
                ],
                "report": {
                    "findings": [
                        {"advisory_id": "GHSA-example", "status": "affected"}
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "check_cve_demo.py"),
            str(bundle),
            "CVE-2021-23337",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "verified CVE-2021-23337 as affected" in result.stdout
