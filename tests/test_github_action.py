# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
WATCH = ROOT / ".github" / "workflows" / "impact-watch.yml"
REMEDIATE = ROOT / ".github" / "workflows" / "impact-remediate.yml"
GUIDE = ROOT / "docs" / "GITHUB.md"


def test_composite_action_runs_the_scan_and_uploads_evidence():
    text = ACTION.read_text(encoding="utf-8")
    assert 'using: "composite"' in text
    assert "inputs:" in text and "outputs:" in text
    assert "impact fetch-osv" in text
    assert "impact scan" in text
    assert "--fail-on" in text
    assert "upload-sarif" in text
    assert "upload-artifact" in text
    assert "auto_merge: true" not in text
    assert "pull_request_target" not in text


def test_scheduled_workflow_is_least_privilege_and_cached():
    text = WATCH.read_text(encoding="utf-8")
    action = ACTION.read_text(encoding="utf-8")
    assert "schedule:" in text and "cron:" in text
    assert "workflow_dispatch:" in text
    assert "push:" in text and "pull_request:" in text
    assert "contents: read" in text
    assert "actions/cache" in text
    assert "uses: ./" in text
    assert "cache: .impact/osv-cache.json" in text
    assert "upload-sarif" in text
    assert "impact fetch-osv" in action
    assert "impact scan" in action
    assert "upload-artifact" in action


def test_remediation_workflow_requires_human_approval_and_never_merges():
    text = REMEDIATE.read_text(encoding="utf-8")
    assert "workflow_dispatch:" in text
    assert "environment:" in text  # required reviewer gate
    assert "pull-requests: write" in text
    assert "impact plan" in text
    assert "create-pull-request" in text
    assert "auto_merge" not in text
    assert "gh pr merge" not in text


def test_guide_documents_human_in_the_loop_and_forks():
    text = GUIDE.read_text(encoding="utf-8")
    assert "human" in text.lower()
    assert "fork" in text.lower()
    assert "permissions" in text.lower()
    assert "auto-merge" in text.lower() or "auto merge" in text.lower()
    assert "not" in text.lower()
