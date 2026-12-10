#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Print a CycloneDX SBOM of this tool's own installed dependencies.

The component list is sorted, so the output is byte-stable for a fixed
environment. It inventories what is installed, not what was shipped.
"""

from __future__ import annotations

import json
import sys

from impact_rie.generate import sbom_from_installed


def main() -> None:
    json.dump(sbom_from_installed(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
