# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Executable conformance profile for the impact status algebra.

A corpus case is self-contained: one SBOM, advisory documents, optional VEX
documents and hand-computed expectations. Any implementation can run it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .advisory import parse_openvex, parse_osv
from .engine import Finding, impact
from .model import ValidationError
from .sbom import parse_sbom

SCHEMA = "impact-conformance/1"
SECTIONS = ("findings", "counts", "coverage")


class ConformanceError(ValidationError):
    """The corpus is malformed or cannot be read."""


def _finding_summary(finding: Finding) -> dict[str, str]:
    return {
        "release_key": finding.release_key,
        "advisory_id": finding.advisory_id,
        "status": finding.status,
        "reason": finding.reason,
    }


@dataclass(frozen=True)
class ConformanceCase:
    case_id: str
    sbom: Mapping[str, Any]
    advisories: tuple[Mapping[str, Any], ...]
    vex: tuple[Mapping[str, Any], ...]
    expected: Mapping[str, Any]


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    passed: bool
    message: str


def _case(document: Any) -> ConformanceCase:
    if not isinstance(document, Mapping):
        raise ConformanceError("each case must be an object")
    case_id = document.get("id")
    if not isinstance(case_id, str) or not case_id:
        raise ConformanceError("each case needs a non-empty id")
    sbom = document.get("sbom")
    advisories = document.get("advisories")
    vex = document.get("vex", [])
    expected = document.get("expected")
    if not isinstance(sbom, Mapping):
        raise ConformanceError(f"{case_id}: sbom must be an object")
    if not isinstance(advisories, list) or not advisories:
        raise ConformanceError(f"{case_id}: advisories must be a non-empty list")
    if not isinstance(vex, list):
        raise ConformanceError(f"{case_id}: vex must be a list")
    if not isinstance(expected, Mapping) or any(section not in expected for section in SECTIONS):
        raise ConformanceError(
            f"{case_id}: expected must define {', '.join(SECTIONS)}"
        )
    return ConformanceCase(
        case_id,
        sbom,
        tuple(advisories),
        tuple(vex),
        expected,
    )


def load_corpus(path: str | Path) -> tuple[ConformanceCase, ...]:
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ConformanceError(f"cannot read corpus {path}: {error}") from error
    if not isinstance(document, Mapping) or document.get("schema") != SCHEMA:
        raise ConformanceError(f"expected schema {SCHEMA}")
    raw_cases = document.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ConformanceError("corpus needs a non-empty cases list")
    cases = tuple(_case(item) for item in raw_cases)
    identifiers = [case.case_id for case in cases]
    if len(identifiers) != len(set(identifiers)):
        raise ConformanceError("duplicate case id in corpus")
    return cases


def run_case(case: ConformanceCase) -> CaseResult:
    """Execute one case and name the first mismatching section."""

    try:
        release = parse_sbom(case.sbom).release
        advisories = tuple(parse_osv(item) for item in case.advisories)
        statements = tuple(
            statement for item in case.vex for statement in parse_openvex(item)
        )
        report = impact([release], advisories, statements)
    except ValidationError as error:
        return CaseResult(case.case_id, False, f"could not execute: {error}")

    actual = {
        "findings": [_finding_summary(finding) for finding in report.findings],
        "counts": report.counts(),
        "coverage": report.coverage(),
    }
    for section in SECTIONS:
        if actual[section] != case.expected[section]:
            return CaseResult(
                case.case_id,
                False,
                f"{section} mismatch: expected {case.expected[section]!r}, got {actual[section]!r}",
            )
    return CaseResult(case.case_id, True, "ok")


def run_corpus(path: str | Path) -> tuple[CaseResult, ...]:
    return tuple(run_case(case) for case in load_corpus(path))
