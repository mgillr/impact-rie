# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import pytest

from impact_rie.model import Purl
from impact_rie.sbom import SbomError, load_sbom, parse_sbom_xml

XML = """<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <metadata>
    <component type="application" bom-ref="app">
      <name>xml-product</name>
      <version>2.1.0</version>
    </component>
  </metadata>
  <components>
    <component type="library" bom-ref="a">
      <name>django</name>
      <version>4.2.1</version>
      <purl>pkg:pypi/django@4.2.1</purl>
    </component>
    <component type="library" bom-ref="b">
      <name>nested-parent</name>
      <version>1.0.0</version>
      <purl>pkg:npm/parent@1.0.0</purl>
      <components>
        <component type="library">
          <name>nested-child</name>
          <version>2.0.0</version>
          <purl>pkg:npm/child@2.0.0</purl>
        </component>
        <component type="library">
          <name>no-purl</name>
          <version>0</version>
        </component>
      </components>
    </component>
  </components>
</bom>
"""


def test_xml_is_parsed_into_the_same_canonical_report():
    report = parse_sbom_xml(XML)
    assert report.format == "cyclonedx"
    assert report.release.product_id == "xml-product"
    assert report.release.release_id == "2.1.0"
    assert report.release.components == frozenset(
        {
            Purl.parse("pkg:pypi/django@4.2.1"),
            Purl.parse("pkg:npm/parent@1.0.0"),
            Purl.parse("pkg:npm/child@2.0.0"),
        }
    )
    assert report.skipped_components == ("no-purl",)


def test_xml_without_namespace_is_accepted():
    plain = XML.replace(' xmlns="http://cyclonedx.org/schema/bom/1.6"', "")
    assert parse_sbom_xml(plain).release.components == parse_sbom_xml(XML).release.components


@pytest.mark.parametrize(
    "document",
    [
        "<bom><components></components></bom>",
        "<bom><components><component><name>x</name></component></components></bom>",
        "not xml at all",
        "<bom><metadata><component><name>app</name></component></metadata></bom>",
        "<html><body/></html>",
    ],
)
def test_malformed_or_empty_xml_is_refused(document):
    with pytest.raises(SbomError):
        parse_sbom_xml(document)


def test_load_sbom_dispatches_xml_files(tmp_path):
    path = tmp_path / "bom.xml"
    path.write_text(XML)
    assert load_sbom(path).release.product_id == "xml-product"
    bad = tmp_path / "bad.xml"
    bad.write_text("<bom>")
    with pytest.raises(SbomError):
        load_sbom(bad)
