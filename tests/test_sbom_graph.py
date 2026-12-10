# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import random

from impact_rie.model import Purl
from impact_rie.sbom import parse_sbom, transitive_dependencies

APP = Purl.parse("pkg:pypi/demo-app@1.0.0")
A = Purl.parse("pkg:pypi/lib-a@1.0.0")
B = Purl.parse("pkg:pypi/lib-b@2.0.0")
C = Purl.parse("pkg:pypi/lib-c@3.0.0")

CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {
        "component": {"bom-ref": "app", "type": "application", "name": "demo-app", "version": "1.0.0", "purl": "pkg:pypi/demo-app@1.0.0"}
    },
    "components": [
        {"bom-ref": "a", "type": "library", "name": "lib-a", "version": "1.0.0", "purl": "pkg:pypi/lib-a@1.0.0"},
        {"bom-ref": "b", "type": "library", "name": "lib-b", "version": "2.0.0", "purl": "pkg:pypi/lib-b@2.0.0"},
        {"bom-ref": "c", "type": "library", "name": "lib-c", "version": "3.0.0", "purl": "pkg:pypi/lib-c@3.0.0"},
    ],
    "dependencies": [
        {"ref": "app", "dependsOn": ["a", "a", "missing-ref"]},
        {"ref": "a", "dependsOn": ["b", "a"]},
        {"ref": "b", "dependsOn": ["c"]},
        {"ref": "c", "dependsOn": ["a"]},
    ],
}

SPDX = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "demo",
    "documentNamespace": "https://example.test/graph",
    "packages": [
        {"SPDXID": "SPDXRef-App", "name": "demo-app", "versionInfo": "1.0.0"},
        {"SPDXID": "SPDXRef-A", "name": "lib-a", "versionInfo": "1.0.0",
         "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/lib-a@1.0.0"}]},
        {"SPDXID": "SPDXRef-B", "name": "lib-b", "versionInfo": "2.0.0",
         "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/lib-b@2.0.0"}]},
    ],
    "relationships": [
        {"spdxElementId": "SPDXRef-A", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-B"},
        {"spdxElementId": "SPDXRef-B", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-App"},
    ],
}


def test_cyclonedx_dependency_graph_is_canonical_and_keeps_inventory():
    report = parse_sbom(CYCLONEDX)
    graph = dict(report.dependencies)
    assert graph == {
        APP: (A,),
        A: (B,),
        B: (C,),
        C: (A,),
    }
    assert report.unresolved_references == ("missing-ref",)
    assert report.release.components == frozenset({A, B, C})


def test_transitive_closure_is_cycle_safe():
    report = parse_sbom(CYCLONEDX)
    assert transitive_dependencies(report.dependencies, [APP]) == frozenset({A, B, C})
    assert transitive_dependencies(report.dependencies, [C]) == frozenset({A, B, C})
    assert transitive_dependencies(report.dependencies, []) == frozenset()


def test_spdx_only_depends_on_relationships_are_ingested():
    report = parse_sbom(SPDX)
    assert dict(report.dependencies) == {A: (B,)}
    # The DESCRIBES relationship is not a dependency, so the product package
    # (which has no purl here) never enters the graph.
    assert report.unresolved_references == ()


def test_graph_is_order_independent():
    first = parse_sbom(CYCLONEDX)
    shuffled = dict(CYCLONEDX)
    dependencies = list(CYCLONEDX["dependencies"])
    components = list(CYCLONEDX["components"])
    rng = random.Random(5)
    rng.shuffle(dependencies)
    rng.shuffle(components)
    shuffled["dependencies"] = dependencies
    shuffled["components"] = components
    second = parse_sbom(shuffled)
    assert first.dependencies == second.dependencies
    assert first.unresolved_references == second.unresolved_references
