# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
from pathlib import Path

import pytest

from impact_rie.conformance import ConformanceError, load_corpus, run_corpus

CORPUS = Path(__file__).resolve().parents[1] / "conformance" / "corpus.json"


def test_bundled_corpus_is_complete_and_passes():
    cases = load_corpus(CORPUS)
    assert len(cases) >= 5
    results = run_corpus(CORPUS)
    assert all(result.passed for result in results), [
        result.message for result in results if not result.passed
    ]


def test_case_order_does_not_change_results(tmp_path):
    document = json.loads(CORPUS.read_text(encoding="utf-8"))
    document["cases"] = list(reversed(document["cases"]))
    path = tmp_path / "reversed.json"
    path.write_text(json.dumps(document))
    assert {result.case_id: result for result in run_corpus(path)} == {
        result.case_id: result for result in run_corpus(CORPUS)
    }


def test_a_wrong_expectation_names_the_mismatching_section(tmp_path):
    document = json.loads(CORPUS.read_text(encoding="utf-8"))
    document["cases"][0]["expected"]["findings"][0]["status"] = "unaffected"
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(document))
    results = run_corpus(path)
    failed = [result for result in results if not result.passed]
    assert len(failed) == 1
    assert "findings" in failed[0].message
    assert "status" in failed[0].message or "unaffected" in failed[0].message


def test_malformed_corpora_are_rejected(tmp_path):
    with pytest.raises(ConformanceError):
        load_corpus(tmp_path / "missing.json")
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"schema": "wrong", "cases": []}))
    with pytest.raises(ConformanceError):
        load_corpus(wrong)
    document = json.loads(CORPUS.read_text(encoding="utf-8"))
    document["cases"].append(document["cases"][0])
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text(json.dumps(document))
    with pytest.raises(ConformanceError, match="duplicate"):
        load_corpus(duplicate)


def test_cli_reports_and_exits_on_failure(tmp_path):
    ok = subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", "conformance", "--corpus", str(CORPUS)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert ok.returncode == 0, ok.stderr
    assert "failed=0" in ok.stdout

    bad = subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", "conformance", "--corpus", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert bad.returncode == 1
    assert "error" in bad.stderr
