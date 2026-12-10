# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Component-to-release index for output-sensitive cone queries.

Given a changed advisory, the index returns only releases that contain one of
its affected packages, instead of scanning every release.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .model import Advisory, ProductRelease, Purl, ValidationError


class IndexError(ValidationError):
    """The release set cannot be indexed consistently."""


def _package_key(ecosystem: str, name: str) -> str:
    return f"{ecosystem.lower()}:{name.lower()}"


def _component_key(component: Purl) -> str | None:
    if component.ecosystem is None:
        return None
    name = f"{component.namespace}/{component.name}" if component.namespace else component.name
    return _package_key(component.ecosystem, name)


@dataclass(frozen=True)
class ReleaseIndex:
    _by_package: tuple[tuple[str, tuple[str, ...]], ...]
    _release_keys: tuple[str, ...]

    @classmethod
    def from_releases(cls, releases: Iterable[ProductRelease]) -> "ReleaseIndex":
        mapping: dict[str, set[str]] = {}
        keys: set[str] = set()
        for release in releases:
            if not isinstance(release, ProductRelease):
                raise IndexError("the index needs ProductRelease records")
            if release.key in keys:
                raise IndexError(f"duplicate release key: {release.key}")
            keys.add(release.key)
            for component in release.components:
                package = _component_key(component)
                if package is not None:
                    mapping.setdefault(package, set()).add(release.key)
        return cls(
            tuple((key, tuple(sorted(values))) for key, values in sorted(mapping.items())),
            tuple(sorted(keys)),
        )

    def releases(self) -> tuple[str, ...]:
        return self._release_keys

    def releases_for_package(self, ecosystem: str, name: str) -> tuple[str, ...]:
        wanted = _package_key(ecosystem, name)
        for package, values in self._by_package:
            if package == wanted:
                return values
        return ()

    def cone_for_advisory(self, advisory: Advisory) -> tuple[str, ...]:
        found: set[str] = set()
        for affected in advisory.affected:
            found.update(self.releases_for_package(affected.ecosystem, affected.name))
        return tuple(sorted(found))
