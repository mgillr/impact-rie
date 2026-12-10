# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
WATCH = (ROOT / ".github" / "workflows" / "impact-watch.yml").read_text(
    encoding="utf-8"
)


def test_composite_action_generates_a_sbom_when_none_is_supplied():
    sbom_input = re.search(
        r"(?ms)^  sbom:\n((?:^    .*\n)+)",
        ACTION,
    )
    assert sbom_input
    assert re.search(r"(?m)^    required: false$", sbom_input.group(1))
    assert re.search(r"(?m)^    default: \"\"$", sbom_input.group(1))
    assert "anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56" in ACTION
    assert "format: cyclonedx-json" in ACTION
    assert 'upload-artifact: "false"' in ACTION
    assert 'upload-release-assets: "false"' in ACTION
    assert "if: ${{ inputs.sbom == '' }}" in ACTION
    assert "SYFT_SOURCE_NAME: ${{ github.repository }}" in ACTION
    assert "SYFT_SOURCE_VERSION: ${{ github.sha }}" in ACTION
    assert "SYFT_SOURCE_NAME: ${{ github.repository }}" in ACTION
    assert "SYFT_SOURCE_VERSION: ${{ github.sha }}" in ACTION


def test_action_shell_scripts_do_not_interpolate_user_inputs():
    scripts = re.findall(
        r"(?m)^      run: \|\n((?:        [^\n]*\n|[ ]*\n)*)",
        ACTION,
    )
    assert scripts
    assert all("${{ inputs." not in script for script in scripts)
    assert "IMPACT_OUT_DIR:" in ACTION
    assert "IMPACT_OSV_ENDPOINT:" in ACTION
    assert "IMPACT_FAIL_ON:" in ACTION


def test_action_status_output_matches_strict_cli_exit_codes():
    assert re.search(
        r"status:\n\s+description:.*0.*10.*20",
        ACTION,
        flags=re.IGNORECASE,
    )
    assert "10) echo" in ACTION
    assert "20) echo" in ACTION


def test_hidden_evidence_directory_is_retained_as_an_artifact():
    upload = ACTION.split("name: Upload evidence", 1)[1]
    assert "include-hidden-files: true" in upload


def test_included_watch_workflow_uses_the_action_without_a_prebuilt_sbom():
    assert "uses: ./" in WATCH
    assert "sbom_path" not in WATCH
    assert (
        "upload-sarif: ${{ github.event.repository.private == false "
        "&& github.event_name != 'pull_request' }}"
    ) in WATCH
    assert "anchore/sbom-action@" not in WATCH
    assert "referenced by tag above" not in WATCH


def test_user_guidance_is_current_and_actionable():
    github = (ROOT / "docs" / "GITHUB.md").read_text(encoding="utf-8")
    generate = (ROOT / "docs" / "GENERATE.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "your-org/impact-rie" not in github
    assert "uv.lock is not committed" not in github
    assert "input is optional" in github.lower()
    assert "`sbom`" in github
    assert "mgillr/impact-rie@" in github
    assert "40-character" in github.lower() or "40-hex" in github.lower()
    release_ref = re.search(
        r"uses:\s+mgillr/impact-rie@([0-9a-f]{40})",
        github,
    )
    assert release_ref
    assert release_ref.group(1) == "d1b1bd1819f821eea7cdaac4d4dc7724d5afb366"
    assert "current Python environment" in generate
    assert "lockfile parser" in generate
    assert "Syft" in readme


def test_older_audits_are_explicitly_historical():
    audit = (ROOT / "docs" / "AUDIT.md").read_text(encoding="utf-8")
    panel = (ROOT / "docs" / "PANEL.md").read_text(encoding="utf-8")
    assert "historical" in audit.lower()
    assert "status at the time" in audit.lower()
    assert "historical" in panel.lower()
    assert "not interviews with real end users" in panel.lower()


def test_remote_action_smoke_uses_the_same_immutable_consumer_reference():
    smoke = (
        ROOT / ".github" / "workflows" / "action-consumer-smoke.yml"
    ).read_text(encoding="utf-8")
    assert "workflow_dispatch:" in smoke
    assert (
        "uses: mgillr/impact-rie@d1b1bd1819f821eea7cdaac4d4dc7724d5afb366"
        in smoke
    )
    assert "sbom:" not in smoke
    assert 'upload-sarif: "false"' in smoke
    assert "contents: read" in smoke


def test_client_cve_workflow_pins_the_action_and_names_real_advisories():
    smoke = (
        ROOT / ".github" / "workflows" / "client-cve-smoke.yml"
    ).read_text(encoding="utf-8")
    assert "uses: mgillr/impact-rie@d1b1bd1819f821eea7cdaac4d4dc7724d5afb366" in smoke
    for cve in (
        "CVE-2021-23337",
        "CVE-2023-43665",
        "CVE-2021-44228",
        "CVE-2023-3978",
    ):
        assert cve in smoke
